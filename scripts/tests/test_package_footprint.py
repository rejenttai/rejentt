import runpy
import tempfile
import unittest
from pathlib import Path
import tarfile
from zipfile import ZipFile

evidence = runpy.run_path(str(Path(__file__).resolve().parents[1] / "package-footprint.py"))["evidence"]


class PackageFootprintTests(unittest.TestCase):
    def test_verified_installed_members_exclude_sentinel(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            prefix = root / "installed"
            prefix.mkdir()
            (prefix / "SOURCE_COMMIT").write_text("abc\n")
            (prefix / "binary").write_bytes(b"hello")
            (prefix / "sentinel").write_bytes(b"not packaged")
            for extension in ("zip", "tar.gz"):
                archive = root / f"bundle.{extension}"
                names = ("SOURCE_COMMIT", "binary")
                if extension == "zip":
                    with ZipFile(archive, "w") as package:
                        for name in names:
                            package.write(prefix / name, name)
                else:
                    with tarfile.open(archive, "w:gz") as package:
                        for name in names:
                            package.add(prefix / name, arcname=name)
                report = evidence(archive, prefix, "abc", True)
                self.assertEqual(report["payload_file_bytes"], 9)
                self.assertEqual(report["payload_file_count"], 2)
                self.assertEqual(report["archive"]["bytes"], archive.stat().st_size)
                self.assertEqual(report["members"]["binary"]["sha256"],
                                 "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
                with self.assertRaises(ValueError):
                    evidence(archive, prefix, "wrong", True)
