import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from opentui_elf_link_evidence import bind_packaged_binary, digest, inspect


@unittest.skipUnless(sys.platform.startswith("linux") and all(shutil.which(tool) for tool in
                     ("cc", "ar", "nm", "ld.bfd")), "requires GNU Linux linker tools")
class LinkWitness(unittest.TestCase):
    def test_live_discarded_and_mismatched_members(self):
        with tempfile.TemporaryDirectory() as work:
            root = pathlib.Path(work)

            def run(*args):
                subprocess.run(args, cwd=root, check=True, capture_output=True)

            (root / "webp_dec.c").write_text("int WebPGetInfo(void) { return 42; }\n")
            (root / "main.c").write_text("extern int WebPGetInfo(void); int main(void) { return WebPGetInfo() != 42; }\n")
            run("cc", "-ffunction-sections", "-c", "webp_dec.c")
            run("ar", "rcs", "libopentui.a", "webp_dec.o")
            rlib = "librejentt_opentui_sys_no_video-0123abcd.rlib"
            run("ar", "rcs", rlib, "webp_dec.o")
            run("cc", "-fuse-ld=bfd", "main.c", rlib, "-Wl,--gc-sections,-Map,live.map", "-o", "live")

            def witnesses(stem):
                return inspect(root / (stem + ".map"), root / "libopentui.a", root / stem,
                               link_cwd=root)["witnesses"]

            self.assertEqual([w["notice"] for w in witnesses("live")], ["LICENSE-LIBWEBP"])

            (root / "dead.c").write_text("int main(void) { return 0; }\n")
            run("cc", "-fuse-ld=bfd", "dead.c", "-Wl,--whole-archive", rlib,
                "-Wl,--no-whole-archive,--gc-sections,-Map,dead.map", "-o", "dead")
            self.assertEqual(witnesses("dead"), [])

            (root / "webp_dec.c").write_text("int WebPGetInfo(void) { return 13; }\n")
            run("cc", "-ffunction-sections", "-c", "webp_dec.c")
            run("ar", "rcs", "libopentui.a", "webp_dec.o")
            self.assertEqual(witnesses("live"), [])

            (root / "live.map").write_text("not a GNU map\n")
            with self.assertRaisesRegex(ValueError, "GNU ld"):
                witnesses("live")

    @unittest.skipUnless(shutil.which("c++"), "requires a C++ compiler")
    def test_yoga_suffix_witness_and_bounded_diagnostics(self):
        with tempfile.TemporaryDirectory() as work:
            root = pathlib.Path(work)
            (root / "YGNode.cpp").write_text('extern "C" int YGNodeNewWithConfig() { return 7; }\n')
            (root / "main.c").write_text("extern int YGNodeNewWithConfig(void); int main(void) { return YGNodeNewWithConfig() != 7; }\n")

            def run(*args):
                subprocess.run(args, cwd=root, check=True, capture_output=True)

            run("c++", "-c", "YGNode.cpp", "-o", "YGNode.cpp.o")
            run("ar", "rcs", "libopentui.a", "YGNode.cpp.o")
            run("cc", "-fuse-ld=bfd", "main.c", "libopentui.a", "-Wl,-Map,live.map", "-o", "live")
            report = inspect(root / "live.map", root / "libopentui.a", root / "live", link_cwd=root)
            self.assertEqual([w["notice"] for w in report["witnesses"]], ["LICENSE-YOGA"])
            metric = report["symbol_diagnostics"]["YGNodeNewWithConfig"]
            self.assertEqual(metric["source_member_names"], ["YGNode.cpp.o"])
            self.assertEqual(metric["matching_archive_members"], 1)
            self.assertNotIn(str(root), str(report))

    def test_generated_member_names_are_joined_by_unique_symbol_and_bytes(self):
        with tempfile.TemporaryDirectory() as work:
            root = pathlib.Path(work)
            (root / "webp.c").write_text("int WebPGetInfo(void) { return 42; }\n")
            (root / "main.c").write_text("extern int WebPGetInfo(void); int main(void) { return WebPGetInfo() != 42; }\n")

            def run(*args):
                subprocess.run(args, cwd=root, check=True, capture_output=True)

            run("cc", "-c", "webp.c", "-o", "generated-Zig-f68a.o")
            shutil.copyfile(root / "generated-Zig-f68a.o", root / "generated-Rust-8516.o")
            zig_object = pathlib.Path(".zig-cache/o/generated-Zig-f68a.o")
            (root / zig_object).parent.mkdir(parents=True)
            (root / "generated-Zig-f68a.o").rename(root / zig_object)
            run("ar", "rcsP", "libopentui.a", str(zig_object))
            rlib = "librejentt_opentui_sys_no_video-0123abcd.rlib"
            run("ar", "rcs", rlib, "generated-Rust-8516.o")
            run("cc", "-fuse-ld=bfd", "main.c", rlib, "-Wl,-Map,live.map", "-o", "live")

            def witness():
                return inspect(root / "live.map", root / "libopentui.a", root / "live", link_cwd=root)

            report = witness()
            self.assertEqual([w["notice"] for w in report["witnesses"]], ["LICENSE-LIBWEBP"])
            self.assertEqual(report["witnesses"][0]["archive_member"], "generated-name")
            self.assertNotIn("generated-Zig", str(report))
            self.assertNotIn("generated-Rust", str(report))
            run("ar", "rcsP", "libopentui.a", "generated-Rust-8516.o")
            self.assertEqual(witness()["witnesses"], [])

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("readelf", "strip")), "requires GNU binutils")
    def test_stripped_package_preserves_executable_text(self):
        with tempfile.TemporaryDirectory() as work:
            root = pathlib.Path(work)
            source = root / "main.c"
            source.write_text("int main(void) { return 7; }\n")
            built, packaged = root / "built", root / "packaged"
            subprocess.run(["cc", "-g", str(source), "-o", str(built)], check=True)
            shutil.copyfile(built, packaged)
            subprocess.run(["strip", "--strip-debug", str(packaged)], check=True)
            report = {"binary_sha256": digest(built), "witnesses": []}
            self.assertNotEqual(digest(built), digest(packaged))
            bind_packaged_binary(report, built, packaged, "Linux")
            self.assertIn("executable_text_sha256", report)
            source.write_text("int main(void) { return 9; }\n")
            subprocess.run(["cc", "-g", str(source), "-o", str(packaged)], check=True)
            with self.assertRaisesRegex(ValueError, "text differs"):
                bind_packaged_binary(report, built, packaged, "Linux")
