import tempfile
import unittest
import zipfile
from pathlib import Path

from anti_zip_bomb import Limits, ZipBombError, safe_extract


class SafeExtractTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def make_archive(self, entries):
        archive_path = self.root / "sample.zip"
        with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, contents in entries:
                archive.writestr(name, contents)
        return archive_path

    def test_extracts_valid_archive(self):
        archive = self.make_archive([("folder/hello.txt", b"hello")])
        destination = self.root / "output"

        safe_extract(archive, destination)

        self.assertEqual((destination / "folder/hello.txt").read_bytes(), b"hello")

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

    def test_rejects_existing_destination(self):
        archive = self.make_archive([("hello.txt", b"hello")])
        destination = self.root / "output"
        destination.mkdir()

        with self.assertRaises(ZipBombError):
            safe_extract(archive, destination)


if __name__ == "__main__":
    unittest.main()
