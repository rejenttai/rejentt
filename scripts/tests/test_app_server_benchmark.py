import runpy
import hashlib
import tempfile
import unittest
from pathlib import Path

api = runpy.run_path(str(Path(__file__).resolve().parents[1] / "benchmark-app-server.py"))
tree_bytes = api["tree_bytes"]


class TreeTests(unittest.TestCase):
    def test_includes_only_server_and_descendants(self):
        self.assertEqual(tree_bytes([(1, 0, 10), (4, 1, 20), (3, 4, 30), (2, 0, 400)], 1),
                         {"process_count": 3, "sum_resident_bytes": 60})

    def test_missing_server_is_not_zero_rss(self):
        with self.assertRaises(RuntimeError):
            tree_bytes([(2, 0, 10)], 1)

    def test_streaming_hash_over_multiple_chunks(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "binary"
            content = b"z" * (1024 * 1024 + 1)
            binary.write_bytes(content)
            self.assertEqual(api["binary_sha256"](binary), hashlib.sha256(content).hexdigest())
