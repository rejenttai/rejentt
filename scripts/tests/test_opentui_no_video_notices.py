import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "opentui_no_video_notices.py"
spec = importlib.util.spec_from_file_location("opentui_no_video_notices", SCRIPT)
notices = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notices)


class NoticeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.upstream = self.root / "source"
        self.out = self.root / "output"
        self.clause = b"Copyright 2025 David Reid\r\n\r\nPermission text.\r\n"
        for name, relative in (notices.COMMON | notices.WINDOWS).items():
            source = self.upstream / relative
            source.parent.mkdir(parents=True, exist_ok=True)
            content = name.encode() + b"\r\n"
            if name == "LICENSE-MINIAUDIO":
                content = (
                    b"/*\r\nALTERNATIVE 1 - Public Domain\r\n"
                    b"ALTERNATIVE 2 - MIT No Attribution\r\n===================\r\n"
                    + self.clause + b"*/\r\n"
                )
            source.write_bytes(content)

        ghostty_notice = self.upstream / (notices.NATIVE + "zig-deps/uucode-ghostty/LICENSE.md")
        ghostty_notice.parent.mkdir(parents=True)
        ghostty_notice.write_bytes((self.upstream / notices.COMMON["LICENSE-UUCODE"]).read_bytes())

    def extract(self, *, target="x86_64-unknown-linux-gnu", commit=notices.SOURCE, confirmed=None):
        return notices.extract_notices(
            self.upstream, self.out, source_commit=commit, target=target, confirmed=confirmed
        )

    def test_copies_bytes_and_distinguishes_attested_links(self):
        result = self.extract(confirmed={"LICENSE-LLVM": "link map section 3"})
        self.assertEqual(result, json.loads((self.out / "NOTICE-INVENTORY.json").read_text()))
        self.assertEqual((self.out / "LICENSE-MINIAUDIO").read_bytes(), self.clause)
        self.assertEqual((self.out / "LICENSE-STB").read_bytes(), b"LICENSE-STB\r\n")
        rows = {item["file"]: item for item in result["notices"]}
        self.assertEqual(rows["LICENSE-LLVM"]["classification"], "confirmed")
        self.assertEqual(rows["LICENSE-ZIG"]["classification"], "conservative-extra")
        self.assertFalse((self.out / "LICENSE-MINGW-W64").exists())
        self.assertFalse((self.out / "LICENSE-FFMPEG").exists())

    def test_windows_copies_runtime_notices(self):
        self.extract(target="x86_64-pc-windows-msvc")
        self.assertTrue((self.out / "LICENSE-MINGW-W64").is_file())
        self.assertTrue((self.out / "LICENSE-GDTOA").is_file())

    def test_unverified_provenance_does_not_create_package(self):
        for kwargs in ({"commit": "wrong"}, {"target": "bad"}, {"confirmed": {"LICENSE-LLVM": " "}}):
            with self.assertRaises(ValueError):
                self.extract(**kwargs)
            self.assertFalse(self.out.exists())

    def test_missing_input_or_stale_destination_fails_closed(self):
        path = self.upstream / notices.COMMON["LICENSE"]
        path.unlink()
        with self.assertRaisesRegex(ValueError, "missing pinned notice"):
            self.extract()
        self.assertFalse(self.out.exists())
        path.write_bytes(b"upstream")
        self.out.mkdir()
        with self.assertRaises(FileExistsError):
            self.extract()
        self.assertEqual(list(self.out.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
