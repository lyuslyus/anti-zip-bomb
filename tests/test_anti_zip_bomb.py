import io
import stat
import tempfile
import unittest
import warnings
import zipfile
from contextlib import redirect_stdout
from pathlib import Path

from anti_zip_bomb import Limits, ZipBombError, main, safe_extract, verify_archive


class SafeExtractTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def make_archive(self, entries, name="sample.zip"):
        archive_path = self.root / name
        with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as archive:
            for entry_name, contents in entries:
                archive.writestr(entry_name, contents)
        return archive_path

    @staticmethod
    def archive_bytes(entries):
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, contents in entries:
                archive.writestr(name, contents)
        return output.getvalue()

    def test_extracts_valid_archive(self):
        archive = self.make_archive([("folder/hello.txt", b"hello")])
        destination = self.root / "output"

        safe_extract(archive, destination)

        self.assertEqual((destination / "folder/hello.txt").read_bytes(), b"hello")

    def test_check_mode_verifies_without_extracting(self):
        archive = self.make_archive([("hello.txt", b"hello")])
        output = io.StringIO()

        with redirect_stdout(output):
            result = main([str(archive), "--check"])

        self.assertEqual(result, 0)
        self.assertIn("Vérification réussie", output.getvalue())
        self.assertEqual(list(self.root.iterdir()), [archive])

    def test_rejects_path_traversal_without_creating_destination(self):
        archive = self.make_archive([("../outside.txt", b"nope")])
        destination = self.root / "output"

        with self.assertRaises(ZipBombError):
            safe_extract(archive, destination)

        self.assertFalse(destination.exists())
        self.assertFalse((self.root / "outside.txt").exists())

    def test_rejects_excessive_compression_ratio(self):
        archive = self.make_archive([("large.txt", b"A" * 10_000)])

        with self.assertRaisesRegex(ZipBombError, "compression"):
            safe_extract(archive, self.root / "output", Limits(max_compression_ratio=2))

    def test_rejects_file_size_and_entry_count_limits(self):
        archive = self.make_archive([("one.txt", b"12345"), ("two.txt", b"ok")])

        with self.assertRaisesRegex(ZipBombError, "volumineux"):
            verify_archive(archive, Limits(max_file_size=4))
        with self.assertRaisesRegex(ZipBombError, "Trop d’entrées"):
            verify_archive(archive, Limits(max_entries=1))

    def test_rejects_symbolic_links(self):
        archive_path = self.root / "symlink.zip"
        link = zipfile.ZipInfo("link")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        with zipfile.ZipFile(archive_path, "w") as archive:
            archive.writestr(link, "target")

        with self.assertRaisesRegex(ZipBombError, "symboliques"):
            verify_archive(archive_path)

    def test_rejects_duplicate_entries(self):
        archive_path = self.root / "duplicate.zip"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("same.txt", "first")
                archive.writestr("same.txt", "second")

        with self.assertRaisesRegex(ZipBombError, "dupliquée"):
            verify_archive(archive_path)

    def test_rejects_file_directory_prefix_conflict(self):
        archive = self.make_archive(
            [("parent/child.txt", b"file"), ("parent/child.txt/grandchild/", b"")]
        )

        with self.assertRaisesRegex(ZipBombError, "Conflit fichier/dossier"):
            verify_archive(archive)

    def test_scans_nested_archives_and_rejects_unsafe_contents(self):
        inner = self.archive_bytes([("inside.txt", b"safe")])
        archive = self.make_archive([("inner.zip", inner)])

        report = verify_archive(archive, scan_nested=True)

        self.assertEqual(report.nested_archives, 1)
        self.assertEqual(report.files, 2)

        unsafe_inner = self.archive_bytes([("../escape.txt", b"unsafe")])
        unsafe_outer = self.make_archive([("inner.zip", unsafe_inner)], "unsafe.zip")
        with self.assertRaises(ZipBombError):
            verify_archive(unsafe_outer, scan_nested=True)
        destination = self.root / "unsafe-output"
        with self.assertRaises(ZipBombError):
            safe_extract(unsafe_outer, destination, scan_nested=True)
        self.assertFalse(destination.exists())

    def test_enforces_nested_archive_depth(self):
        innermost = self.archive_bytes([("file.txt", b"data")])
        middle = self.archive_bytes([("inner.zip", innermost)])
        outer = self.make_archive([("middle.zip", middle)])

        with self.assertRaisesRegex(ZipBombError, "Profondeur maximale"):
            verify_archive(outer, scan_nested=True, max_depth=1)

    def test_rejects_existing_destination(self):
        archive = self.make_archive([("hello.txt", b"hello")])
        destination = self.root / "output"
        destination.mkdir()

        with self.assertRaises(ZipBombError):
            safe_extract(archive, destination)


if __name__ == "__main__":
    unittest.main()
