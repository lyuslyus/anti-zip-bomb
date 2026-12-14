#!/usr/bin/env python3
"""Safely inspect and extract ZIP archives with resource limits."""

from __future__ import annotations

import argparse
import math
import os
import shutil
import stat
import sys
import tempfile
import zipfile
import zlib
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
    if ":" in parts[0]:
        raise ZipBombError(f"Chemin absolu interdit : {info.filename!r}")

    mode = info.external_attr >> 16
    kind = stat.S_IFMT(mode)
    if stat.S_ISLNK(mode):
        raise ZipBombError(f"Les liens symboliques sont interdits : {info.filename!r}")
    if kind and kind != (stat.S_IFDIR if is_directory else stat.S_IFREG):
        raise ZipBombError(f"Type de fichier interdit : {info.filename!r}")

    return PurePosixPath(*parts)


def _inspect(archive: zipfile.ZipFile, limits: Limits) -> list[tuple[zipfile.ZipInfo, PurePosixPath]]:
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
            continue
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

    for key in files:
        parts = key.split("/")
        if any("/".join(parts[:index]) in files for index in range(1, len(parts))):
            raise ZipBombError(f"Conflit fichier/dossier dans l’archive : {key!r}")
    return entries


def safe_extract(archive_path: Path, destination: Path, limits: Limits = Limits()) -> None:
    """Validate and extract an archive into a new destination directory."""
    destination = destination.resolve()
    if destination.exists():
        raise ZipBombError(f"La destination existe déjà : {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)

    try:
        with zipfile.ZipFile(archive_path) as archive:
            entries = _inspect(archive, limits)
            staging = Path(tempfile.mkdtemp(prefix=".anti-zip-bomb-", dir=destination.parent))
            try:
                actual_total = 0
                for info, relative_path in entries:
                    output_path = staging.joinpath(*relative_path.parts)
                    output_path.parent.mkdir(parents=True, exist_ok=True)
                    actual_file_size = 0
                    with archive.open(info) as source, output_path.open("xb") as target:
                        while chunk := source.read(64 * 1024):
                            actual_file_size += len(chunk)
                            actual_total += len(chunk)
                            if actual_file_size > limits.max_file_size:
                                raise ZipBombError(f"Fichier décompressé trop volumineux : {info.filename!r}")
                            if actual_total > limits.max_total_size:
                                raise ZipBombError("La taille décompressée totale dépasse la limite")
                            target.write(chunk)
                    if actual_file_size != info.file_size:
                        raise ZipBombError(f"Taille incohérente : {info.filename!r}")

                os.replace(staging, destination)
            except Exception:
                shutil.rmtree(staging)
                raise
    except zipfile.BadZipFile as error:
        raise ZipBombError(f"Archive ZIP invalide : {error}") from error
    except (NotImplementedError, RuntimeError, EOFError, zlib.error) as error:
        raise ZipBombError(f"Impossible de décompresser l’archive : {error}") from error


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Vérifie les limites d’une archive ZIP avant de l’extraire."
    )
    parser.add_argument("archive", type=Path, help="fichier ZIP à traiter")
    parser.add_argument("destination", type=Path, help="nouveau dossier de destination")
    parser.add_argument("--max-entries", type=int, default=Limits.max_entries)
    parser.add_argument("--max-file-mb", type=float, default=25)
    parser.add_argument("--max-total-mb", type=float, default=100)
    parser.add_argument("--max-ratio", type=float, default=Limits.max_compression_ratio)
    args = parser.parse_args(argv)

    numeric_limits = (args.max_file_mb, args.max_total_mb, args.max_ratio)
    if args.max_entries <= 0 or any(not math.isfinite(value) or value <= 0 for value in numeric_limits):
        parser.error("toutes les limites doivent être strictement positives")

    limits = Limits(
        max_entries=args.max_entries,
        max_file_size=int(args.max_file_mb * 1024 * 1024),
        max_total_size=int(args.max_total_mb * 1024 * 1024),
        max_compression_ratio=args.max_ratio,
    )
    try:
        safe_extract(args.archive, args.destination, limits)
    except (OSError, ZipBombError, zipfile.LargeZipFile) as error:
        print(f"Erreur : {error}", file=sys.stderr)
        return 1
    print(f"Archive vérifiée et extraite dans : {args.destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
