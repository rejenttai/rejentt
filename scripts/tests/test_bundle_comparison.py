import hashlib
from pathlib import Path
import runpy
import shutil
import sys
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
graphs = runpy.run_path(str(SCRIPTS / "compare-cargo-inventory.py"))
benchmark = runpy.run_path(str(SCRIPTS / "benchmark-opentui-bundle.py"))


class GraphTests(unittest.TestCase):
    def test_ansi_repeat_and_checkout_paths_preserve_source_identity(self):
        with tempfile.TemporaryDirectory() as left, tempfile.TemporaryDirectory() as right:
            def tree(root):
                return (
                    f"example v1.0.0 ({root}/crates/example)\n"
                    f"\x1b[32mexample v1.0.0\x1b[0m ({root}/crates/example) \x1b[36m(*)\x1b[0m\n"
                    "example v1.0.0\n"
                    "example v1.0.0 (https://example.invalid/repo?rev=f00#f00) (*)\n"
                    "\x1b[1mderive v2.0.0 (proc-macro)\x1b[0m\n"
                    "derive v2.0.0 (proc-macro) (*)\n"
                )

            left_set = graphs["normalize_tree"](tree(left), Path(left))
            right_set = graphs["normalize_tree"](tree(right), Path(right))
            self.assertEqual(left_set, right_set)
            self.assertEqual(left_set, {
                "example v1.0.0 (path:crates/example)",
                "example v1.0.0",
                "example v1.0.0 (https://example.invalid/repo?rev=f00#f00)",
                "derive v2.0.0",
            })
            self.assertEqual(graphs["compare"](left_set, right_set), {
                "stock_unique_packages": 4, "candidate_unique_packages": 4,
                "stock_only": [], "candidate_only": [],
            })

    def test_malformed_or_empty_inventory_cannot_report_zero(self):
        for raw in ("", "error: missing package", "not a package"):
            with self.assertRaises(ValueError):
                graphs["normalize_tree"](raw, SCRIPTS)

    def test_path_outside_checkout_cannot_be_silently_conflated(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
            with self.assertRaises(ValueError):
                graphs["normalize_tree"](f"example v1.0.0 ({outside})", Path(root))


class ElfTests(unittest.TestCase):
    def test_sections_distinguish_stored_and_nobits(self):
        rows = """
  [ 0]                   NULL            0000000000000000 000000 000000 00      0   0  0
  [ 1] .text             PROGBITS        0000000000001000 001000 000020 00 AX   0   0  4
  [ 2] .bss              NOBITS          0000000000002000 002000 001318 00 WA   0   0  8
"""
        sections = benchmark["elf_sections"](rows)
        self.assertEqual(sections[".text"]["file_payload_bytes"], 32)
        self.assertEqual(sections[".bss"], {
            "type": "NOBITS", "section_bytes": 4888, "file_payload_bytes": 0,
        })
        with self.assertRaises(RuntimeError):
            benchmark["elf_sections"]("not ELF")

    def test_sized_symbol_inventory_does_not_count_unsized_or_sum_aliases(self):
        report = benchmark["sized_symbols"](
            "00000100 00000003 t small\n00000300 00000050 T large symbol\n00000400 T no_size\n"
        )
        self.assertEqual(report["defined_sized_symbol_count"], 2)
        self.assertEqual(report["largest_defined_sized_symbols"][0], {
            "name": "large symbol", "type": "T", "bytes": 50,
        })
        self.assertEqual(benchmark["sized_symbols"]("")["defined_sized_symbol_count"], 0)

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("readelf") and shutil.which("nm"),
                         "requires native ELF tools")
    def test_actual_local_elf(self):
        binary = Path(sys.executable).resolve()
        report = benchmark["elf_inventory"](binary)
        self.assertGreater(report["sections"][".text"]["section_bytes"], 0)
        self.assertEqual(report["sha256"], hashlib.sha256(binary.read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
