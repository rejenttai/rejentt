import hashlib
import json
import pathlib
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from opentui_msvc_link_evidence import actual_archive_input, msvc_public_diagnostics, verified_member


class MsvcDiagnostics(unittest.TestCase):
    def test_bounded_map_diagnostics(self):
        with tempfile.TemporaryDirectory() as work:
            renderer = pathlib.Path(work) / "renderer.exe"
            dos = bytearray(64)
            dos[:2] = b"MZ"
            struct.pack_into("<I", dos, 60, 64)
            header = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 32, 0)
            opt = bytearray(32)
            struct.pack_into("<H", opt, 0, 0x20B)
            struct.pack_into("<Q", opt, 24, 0x140000000)
            section = struct.pack("<8sIIIIIIHHI", b".text", 0x100, 0x1000, 0x100,
                                  0x200, 0, 0, 0, 0, 0x60000020)
            renderer.write_bytes((dos + header + opt + section).ljust(0x300, b"\x90"))
            sha = "a" * 64
            owner = r"C:\private\rejentt_opentui_novideo_" + sha + ".lib:webp_dec.o"
            text = f""" Preferred load address is 0000000140000000
 Address Publics by Value Rva+Base Lib:Object
 0001:00000020 WebPGetInfo 0000000140001020 f {owner}
 0001:00000028 cmsOpenProfileFromMem 0000000140001028 f    i import.obj
 0001:00000030 YGNodeFree 0000000140001030 f lib.rlib:node.o
 0001:00000030 IcfAlias 0000000140001030 f other.obj
 entry point at 0001:00000000
 Static symbols
 0001:00000040 YGNodeNewWithConfig 0000000140001040 f lib.rlib:node.o
"""
            report = msvc_public_diagnostics(text, renderer, archive_sha256=sha)
            self.assertEqual(report["WebPGetInfo"]["owner_format"], "pinned-archive-name-sha")
            self.assertTrue(report["WebPGetInfo"]["live_unique_text"])
            for name in ("cmsOpenProfileFromMem", "YGNodeFree", "YGNodeNewWithConfig"):
                self.assertFalse(report[name]["live_unique_text"])
            self.assertNotIn(owner, str(report))
            badbase = text.replace("0000000140000000", "0000000140010000")
            self.assertFalse(msvc_public_diagnostics(badbase, renderer, archive_sha256=sha)["WebPGetInfo"]["live_unique_text"])

    def test_exact_digest_named_path_and_member_are_required(self):
        with tempfile.TemporaryDirectory() as work:
            root = pathlib.Path(work)
            target = root / "target"
            target.mkdir()
            staged = root / "opentui-static.lib"
            staged.write_bytes(b"example native archive")
            digest = hashlib.sha256(staged.read_bytes()).hexdigest()
            linked = target / f"rejentt_opentui_novideo_{digest}.lib"
            linked.write_bytes(staged.read_bytes())

            def output(args, **unused):
                if args[:2] == ["llvm-ar", "t"]:
                    return b"webp_dec.obj\n"
                if args[:2] == ["llvm-ar", "p"]:
                    return b"exact coff object"
                if args[:3] == ["llvm-nm", "-P", "--defined-only"]:
                    return b"WebPGetInfo T 0 10\n"
                raise AssertionError(args[0])

            verify = lambda owner: verified_member(owner, "WebPGetInfo", native_archive=staged,
                                                    target_dir=target, archive_sha256=digest)
            with patch("opentui_msvc_link_evidence.shutil.which", side_effect=lambda name: name), \
                 patch("opentui_msvc_link_evidence.subprocess.check_output", side_effect=output):
                member = verify(f"{linked}:webp_dec.obj")
                self.assertEqual(member, hashlib.sha256(b"exact coff object").hexdigest())
                self.assertIsNone(verify(f"{linked.name}:webp_dec.obj"))
                self.assertIsNone(verify(f"{linked}:../webp_dec.obj"))
                linked.write_bytes(b"different native archive")
                self.assertIsNone(verify(f"{linked}:webp_dec.obj"))

    def test_trace_resolves_unique_explicit_input_without_guessing(self):
        link = r"C:\VS Tools\link.exe"
        lib = r"C:\Build Files\target\librejentt_opentui_sys_no_video-0123456789abcdef.rlib"
        owner = "librejentt_opentui_sys_no_video-0123456789abcdef:candidate.obj"

        def trace(*args):
            return " ".join(json.dumps(arg) for arg in (link, *args))

        self.assertEqual(actual_archive_input(trace("/NOLOGO", lib), owner), (lib, "candidate.obj"))
        for args in (
            (lib, lib),
            (lib, r"C:\Other\librejentt_opentui_sys_no_video-0123456789abcdef.rlib"),
            (lib, "/DEFAULTLIB:librejentt_opentui_sys_no_video-0123456789abcdef"),
            ("librejentt_opentui_sys_no_video-0123456789abcdef.rlib",),
            (lib, "@hidden.rsp"),
        ):
            self.assertIsNone(actual_archive_input(trace(*args), owner))
        self.assertIsNone(actual_archive_input(trace(lib) + " unrecognized", owner))

    def test_bundled_archive_requires_matching_native_member_and_symbol(self):
        with tempfile.TemporaryDirectory() as work:
            root = pathlib.Path(work)
            native = root / "opentui-static.lib"
            native.write_bytes(b"native source archive")
            wrapped = root / "librejentt_opentui_sys_no_video-0123456789abcdef.rlib"
            wrapped.write_bytes(b"different archive format, same native object")
            digest = hashlib.sha256(native.read_bytes()).hexdigest()
            owner = wrapped.stem + ":candidate.obj"
            matching = True

            def output(args, **unused):
                if args[:2] == ["llvm-ar", "t"]:
                    return b"candidate.obj\n"
                if args[:2] == ["llvm-ar", "p"]:
                    return b"same object" if matching or args[2] == str(native) else b"modified object"
                if args[:3] == ["llvm-nm", "-P", "--defined-only"]:
                    return b"WebPGetInfo T 0 10\n"
                raise AssertionError(args[0])

            with patch("opentui_msvc_link_evidence.shutil.which", side_effect=lambda name: name), \
                 patch("opentui_msvc_link_evidence.subprocess.check_output", side_effect=output), \
                 patch("opentui_msvc_link_evidence.actual_archive_input",
                       return_value=(str(wrapped), "candidate.obj")):
                def verify():
                    return verified_member(owner, "WebPGetInfo", native_archive=native,
                                           target_dir=root, archive_sha256=digest, trace="captured")
                self.assertEqual(verify(), hashlib.sha256(b"same object").hexdigest())
                matching = False
                self.assertIsNone(verify())
