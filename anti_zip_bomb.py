#!/usr/bin/env python3
"""Safely inspect and extract ZIP archives with resource limits."""

from __future__ import annotations

import argparse
import io
import math
import os
import shutil
import stat
import sys
import tempfile
import zipfile
import zlib
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


class ZipBombError(Exception):
    """Raised when an archive is unsafe or exceeds configured limits."""


@dataclass(frozen=True)
class Limits:
    max_entries: int = 1_000
    max_file_size: int = 25 * 1024 * 1024
    max_total_size: int = 100 * 1024 * 1024
    max_compression_ratio: float = 100.0

    def __post_init__(self) -> None:
        if self.max_entries <= 0 or self.max_file_size <= 0 or self.max_total_size <= 0:
            raise ValueError("Les limites doivent être strictement positives")
        if not math.isfinite(self.max_compression_ratio) or self.max_compression_ratio <= 0:
            raise ValueError("Le taux de compression maximal doit être strictement positif")


@dataclass(frozen=True)
class ArchiveReport:
    files: int
    expanded_bytes: int
    nested_archives: int = 0


@dataclass
class _ScanBudget:
    maximum: int
    used: int = 0

    def add(self, amount: int) -> None:
        self.used += amount
        if self.used > self.maximum:
            raise ZipBombError(
                f"Décompression cumulée trop importante (maximum {self.maximum} octets)"
            )


def _safe_member_path(info: zipfile.ZipInfo) -> PurePosixPath:
    name = info.filename.replace("\\", "/")
    if not name or "\x00" in name or name.startswith("/"):
        raise ZipBombError(f"Chemin interdit dans l’archive : {info.filename!r}")

    is_directory = info.is_dir()
    parts = name.split("/")
    if is_directory and parts[-1] == "":
        parts.pop()
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ZipBombError(f"Chemin interdit dans l’archive : {info.filename!r}")
    if any(":" in part for part in parts):
        raise ZipBombError(f"Chemin absolu ou spécial interdit : {info.filename!r}")

    mode = info.external_attr >> 16
    kind = stat.S_IFMT(mode)
    if stat.S_ISLNK(mode):
        raise ZipBombError(f"Les liens symboliques sont interdits : {info.filename!r}")
    if kind and kind != (stat.S_IFDIR if is_directory else stat.S_IFREG):
        raise ZipBombError(f"Type de fichier interdit : {info.filename!r}")

    return PurePosixPath(*parts)


def _inspect(
    archive: zipfile.ZipFile, limits: Limits
) -> list[tuple[zipfile.ZipInfo, PurePosixPath]]:
    infos = archive.infolist()
    if len(infos) > limits.max_entries:
        raise ZipBombError(f"Trop d’entrées : {len(infos)} (maximum {limits.max_entries})")

    entries = []
    seen: set[str] = set()
    files: set[str] = set()
    declared_total = 0

    for info in infos:
        path = _safe_member_path(info)
        key = path.as_posix().casefold()
        if key in seen:
            raise ZipBombError(f"Entrée dupliquée : {info.filename!r}")
        seen.add(key)

        if info.flag_bits & 0x1:
            raise ZipBombError(f"Les fichiers chiffrés ne sont pas pris en charge : {info.filename!r}")
        if info.is_dir():
            if info.file_size != 0:
                raise ZipBombError(f"Entrée de dossier invalide : {info.filename!r}")
        else:
            if info.file_size < 0 or info.compress_size < 0:
                raise ZipBombError(f"Taille invalide : {info.filename!r}")
            if info.file_size > limits.max_file_size:
                raise ZipBombError(
                    f"Fichier trop volumineux : {info.filename!r} "
                    f"({info.file_size} octets, maximum {limits.max_file_size})"
                )
            if info.file_size and (
                info.compress_size == 0
                or info.file_size / info.compress_size > limits.max_compression_ratio
            ):
                raise ZipBombError(f"Taux de compression suspect : {info.filename!r}")

            declared_total += info.file_size
            if declared_total > limits.max_total_size:
                raise ZipBombError(
                    f"Taille totale trop importante (maximum {limits.max_total_size} octets)"
                )
            files.add(key)
        entries.append((info, path))

    for key in seen:
        parts = key.split("/")
        if any("/".join(parts[:index]) in files for index in range(1, len(parts))):
            raise ZipBombError(f"Conflit fichier/dossier dans l’archive : {key!r}")
    return entries


def _scan_archive(
    source: Path | bytes,
    limits: Limits,
    *,
    scan_nested: bool,
    max_depth: int,
    depth: int,
    budget: _ScanBudget,
    output_root: Path | None = None,
) -> ArchiveReport:
    archive_source = io.BytesIO(source) if isinstance(source, bytes) else source
    try:
        with zipfile.ZipFile(archive_source) as archive:
            entries = _inspect(archive, limits)
            file_count = 0
            expanded_bytes = 0
            nested_count = 0

            for info, relative_path in entries:
                output_path = output_root.joinpath(*relative_path.parts) if output_root else None
                if info.is_dir():
                    if output_path:
                        output_path.mkdir(parents=True, exist_ok=True)
                    continue

                if output_path:
                    output_path.parent.mkdir(parents=True, exist_ok=True)
                collect_nested = scan_nested and info.filename.lower().endswith(".zip")
                nested_parts: list[bytes] | None = [] if collect_nested else None
                prefix = bytearray()
                actual_file_size = 0

                with archive.open(info) as member:
                    target_context = output_path.open("xb") if output_path else nullcontext(None)
                    with target_context as target:
                        while chunk := member.read(64 * 1024):
                            actual_file_size += len(chunk)
                            expanded_bytes += len(chunk)
                            budget.add(len(chunk))
                            if actual_file_size > limits.max_file_size:
                                raise ZipBombError(
                                    f"Fichier décompressé trop volumineux : {info.filename!r}"
                                )
                            if expanded_bytes > limits.max_total_size:
                                raise ZipBombError("La taille décompressée totale dépasse la limite")
                            if target:
                                target.write(chunk)

                            if scan_nested:
                                if nested_parts is not None:
                                    nested_parts.append(chunk)
                                elif len(prefix) < 4:
                                    needed = 4 - len(prefix)
                                    prefix.extend(chunk[:needed])
                                    remainder = chunk[needed:]
                                    if len(prefix) == 4 and bytes(prefix) in (
                                        b"PK\x03\x04",
                                        b"PK\x05\x06",
                                        b"PK\x07\x08",
                                    ):
                                        nested_parts = [bytes(prefix)]
                                        if remainder:
                                            nested_parts.append(remainder)
                                    elif len(prefix) == 4:
                                        prefix.clear()

                if actual_file_size != info.file_size:
                    raise ZipBombError(f"Taille incohérente : {info.filename!r}")
                file_count += 1

                if nested_parts:
                    nested_data = b"".join(nested_parts)
                    nested_stream = io.BytesIO(nested_data)
                    if zipfile.is_zipfile(nested_stream):
                        if depth >= max_depth:
                            raise ZipBombError(
                                f"Profondeur maximale des ZIP imbriqués dépassée "
                                f"({max_depth}) : {info.filename!r}"
                            )
                        nested_report = _scan_archive(
                            nested_data,
                            limits,
                            scan_nested=True,
                            max_depth=max_depth,
                            depth=depth + 1,
                            budget=budget,
                        )
                        file_count += nested_report.files
                        expanded_bytes += nested_report.expanded_bytes
                        nested_count += 1 + nested_report.nested_archives

            return ArchiveReport(file_count, expanded_bytes, nested_count)
    except zipfile.BadZipFile as error:
        raise ZipBombError(f"Archive ZIP invalide : {error}") from error
    except (NotImplementedError, RuntimeError, EOFError, zlib.error) as error:
        raise ZipBombError(f"Impossible de décompresser l’archive : {error}") from error


def verify_archive(
    archive_path: Path,
    limits: Limits = Limits(),
    *,
    scan_nested: bool = False,
    max_depth: int = 3,
) -> ArchiveReport:
    """Validate an archive without writing extracted files."""
    if max_depth < 0:
        raise ValueError("max_depth doit être positif ou nul")
    return _scan_archive(
        archive_path,
        limits,
        scan_nested=scan_nested,
        max_depth=max_depth,
        depth=0,
        budget=_ScanBudget(limits.max_total_size),
    )


def safe_extract(
    archive_path: Path,
    destination: Path,
    limits: Limits = Limits(),
    *,
    scan_nested: bool = False,
    max_depth: int = 3,
) -> ArchiveReport:
    """Validate and extract an archive into a new destination directory."""
    if max_depth < 0:
        raise ValueError("max_depth doit être positif ou nul")
    destination = destination.resolve()
    if destination.exists():
        raise ZipBombError(f"La destination existe déjà : {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".anti-zip-bomb-", dir=destination.parent))
    try:
        report = _scan_archive(
            archive_path,
            limits,
            scan_nested=scan_nested,
            max_depth=max_depth,
            depth=0,
            budget=_ScanBudget(limits.max_total_size),
            output_root=staging,
        )
        os.replace(staging, destination)
        return report
    except Exception:
        shutil.rmtree(staging)
        raise


def _print_report(report: ArchiveReport, *, extracted_to: Path | None = None) -> None:
    summary = (
        f"Vérification réussie : {report.files} fichier(s), "
        f"{report.expanded_bytes / (1024 * 1024):.2f} Mio décompressés"
    )
    if report.nested_archives:
        summary += f", {report.nested_archives} archive(s) imbriquée(s) analysée(s)"
    if extracted_to:
        summary += f". Extraction dans : {extracted_to}"
    else:
        summary += "."
    print(summary)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Vérifie les limites d’une archive ZIP avant de l’extraire."
    )
    parser.add_argument("archive", type=Path, help="fichier ZIP à traiter")
    parser.add_argument(
        "destination",
        type=Path,
        nargs="?",
        help="nouveau dossier de destination (omis avec --check)",
    )
    parser.add_argument("--check", action="store_true", help="vérifie sans extraire")
    parser.add_argument(
        "--scan-nested",
        action="store_true",
        help="analyse aussi les archives ZIP imbriquées",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=3,
        help="profondeur maximale des ZIP imbriqués (défaut : 3)",
    )
    parser.add_argument("--max-entries", type=int, default=Limits.max_entries)
    parser.add_argument("--max-file-mb", type=float, default=25)
    parser.add_argument("--max-total-mb", type=float, default=100)
    parser.add_argument("--max-ratio", type=float, default=Limits.max_compression_ratio)
    args = parser.parse_args(argv)

    if args.check and args.destination is not None:
        parser.error("ne donnez pas de destination avec --check")
    if not args.check and args.destination is None:
        parser.error("une destination est requise, sauf avec --check")
    numeric_limits = (args.max_file_mb, args.max_total_mb, args.max_ratio)
    if (
        args.max_entries <= 0
        or args.max_depth < 0
        or any(
            not math.isfinite(value) or value <= 0 or not math.isfinite(value * 1024 * 1024)
            for value in numeric_limits
        )
    ):
        parser.error("les limites doivent être positives et la profondeur ne peut pas être négative")

    limits = Limits(
        max_entries=args.max_entries,
        max_file_size=int(args.max_file_mb * 1024 * 1024),
        max_total_size=int(args.max_total_mb * 1024 * 1024),
        max_compression_ratio=args.max_ratio,
    )
    try:
        if args.check:
            report = verify_archive(
                args.archive,
                limits,
                scan_nested=args.scan_nested,
                max_depth=args.max_depth,
            )
            _print_report(report)
        else:
            report = safe_extract(
                args.archive,
                args.destination,
                limits,
                scan_nested=args.scan_nested,
                max_depth=args.max_depth,
            )
            _print_report(report, extracted_to=args.destination)
    except (OSError, ValueError, ZipBombError, zipfile.LargeZipFile) as error:
        print(f"Erreur : {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
