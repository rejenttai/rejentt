import pathlib
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from opentui_elf_link_evidence import bind_packaged_binary, darwin_live_rows, inspect_darwin


class DarwinMap(unittest.TestCase):
    def test_live_text_only(self):
        report = """# Arch: arm64
# Object files:
[ 1] /test/library.a(YGNode.cpp.o)
# Sections:
0x100000000 0x10 __TEXT __text
# Symbols:
0x100000004 0x4 [ 1] _YGNodeNewWithConfig
0x100000008 0x0 [ 1] _zeroSized
0x10000000f 0x2 [ 1] _outsideRange
0x100000004 0x4 [ 2] _unknownOwner
# Dead Stripped Symbols:
0x100000008 0x4 [ 1] _YGNodeFree
"""
        self.assertEqual(darwin_live_rows(report), [
            (0x100000004, "_YGNodeNewWithConfig", ("/test/library.a", "YGNode.cpp.o")),
        ])
        with self.assertRaisesRegex(ValueError, "missing"):
            darwin_live_rows(report.replace("# Symbols:", "# Missing:"))
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            darwin_live_rows(report.replace("# Sections:", "[ 1] /other.a(YGNode.cpp.o)\n# Sections:"))

    @unittest.skipUnless(platform.system() == "Darwin" and platform.machine() == "arm64" and
                         all(shutil.which(tool) for tool in ("cc", "c++", "ar", "nm", "otool", "strip", "codesign")),
                         "requires native macOS arm64 Apple linker and tools")
    def test_real_apple_link_and_member_hash(self):
        with tempfile.TemporaryDirectory() as work:
            root = pathlib.Path(work)
            (root / "YGNode.cpp").write_text(
                'extern "C" int YGNodeNewWithConfig() { return 7; }\n'
                'extern "C" void YGNodeFree() {}\n'
            )
            (root / "main.c").write_text(
                "extern int YGNodeNewWithConfig(void); int main(void) { return YGNodeNewWithConfig() != 7; }\n"
            )

            def run(*args):
                subprocess.run(args, cwd=root, check=True, capture_output=True)

            run("c++", "-c", "YGNode.cpp", "-o", "YGNode.cpp.o")
            run("ar", "rcs", "libopentui.a", "YGNode.cpp.o")
            rlib = "librejentt_opentui_sys_no_video-0123abcd.rlib"
            run("ar", "rcs", rlib, "YGNode.cpp.o")
            run("cc", "main.c", rlib, "-Wl,-dead_strip,-map,renderer.map", "-o", "renderer")
            run("./renderer")

            def inspect():
                return inspect_darwin(root / "renderer.map", root / "libopentui.a",
                                      root / "renderer", link_cwd=root)

            report = inspect()
            packaged = root / "packaged"
            shutil.copyfile(root / "renderer", packaged)
            run("strip", "-S", "packaged")
            run("codesign", "--force", "--sign", "-", "packaged")
            bind_packaged_binary(report, root / "renderer", packaged, "Darwin")
            self.assertIn("executable_text_sha256", report)
            self.assertEqual([item["defined_text_symbol"] for item in report["witnesses"]],
                             ["YGNodeNewWithConfig"])
            self.assertNotIn(str(root), str(report))
            (root / "YGNode.cpp").write_text('extern "C" int YGNodeNewWithConfig() { return 99; }\n')
            run("c++", "-c", "YGNode.cpp", "-o", "YGNode.cpp.o")
            run("ar", "rcs", "libopentui.a", "YGNode.cpp.o")
            self.assertEqual(inspect()["witnesses"], [])
