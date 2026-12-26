"""Exercise the locked notice collector without fetching or executing dependencies."""

import hashlib
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "bundle-rust-notices.py"
SPEC = importlib.util.spec_from_file_location("bundle_rust_notices", SCRIPT)
NOTICES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NOTICES)
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


class NoticeBuildPythonTest(unittest.TestCase):
    def test_unsupported_python_fails_before_loading_tomllib(self):
        # Exercise the start of the actual script with a simulated 3.10
        # version. The guard must run before importing the unavailable module.
        code = "import sys; sys.version_info = (3, 10, 0); import runpy; runpy.run_path(sys.argv[1])"
        result = subprocess.run([sys.executable, "-c", code, str(SCRIPT)],
                                capture_output=True, text=True, check=False, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Binary bundle packaging requires Python 3.11 or newer", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("ModuleNotFoundError", result.stderr)


class LockedNoticesTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.cache = self.root / "cargo"
        self.archive = self.cache / "registry/cache/pinned/fixture-1.2.3.crate"
        self.archive.parent.mkdir(parents=True)

    def make_archive(self, *, explicit="legal/custom.txt", extra=None):
        files = {
            "Cargo.toml": (f'[package]\nname="fixture"\nversion="1.2.3"\n'
                           f'license-file="{explicit}"\n').encode(),
            "LICENSE-other-bits": b"ISC copyright\r\nOriginal text\r\n",
            "src/polyfill/once_cell/LICENSE-MIT": b"MIT original nested text\n",
            "third_party/fiat/LICENSE": b"FIAT upstream\n",
            "LICENSES/Apache-2.0.txt": b"Apache original text\n",
            "legal/custom.txt": b"custom original file\n",
            "src/lib.rs": b"code should not be emitted",
        }
        with tarfile.open(self.archive, "w:gz") as archive:
            for path, data in files.items():
                member = tarfile.TarInfo("fixture-1.2.3/" + path)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
            if extra:
                archive.addfile(extra)
        return ("fixture", "1.2.3", REGISTRY, hashlib.sha256(self.archive.read_bytes()).hexdigest())

    def test_original_recursive_and_declared_files_are_kept_verbatim(self):
        identity = self.make_archive()
        expression, files = NOTICES.registry_notices(self.cache, identity)
        self.assertIsNone(expression)
        self.assertEqual(files, {
            "LICENSE-other-bits": b"ISC copyright\r\nOriginal text\r\n",
            "src/polyfill/once_cell/LICENSE-MIT": b"MIT original nested text\n",
            "third_party/fiat/LICENSE": b"FIAT upstream\n",
            "LICENSES/Apache-2.0.txt": b"Apache original text\n",
            "legal/custom.txt": b"custom original file\n",
        })
        packages = {identity: {"renderer", "cli"}}
        first = NOTICES.render_report(self.root, "x86_64-unknown-linux-gnu", "opentui", packages, self.cache)
        self.assertEqual(first, NOTICES.render_report(self.root, "x86_64-unknown-linux-gnu", "opentui", packages, self.cache))
        self.assertIn(b'"graphs": ["cli", "renderer"]', first)
        self.assertIn(identity[3].encode(), first)
        for data in files.values():
            self.assertIn(data, first)
            self.assertIn(hashlib.sha256(data).hexdigest().encode(), first)
        self.assertNotIn(b"code should not be emitted", first)
        self.assertNotIn(str(self.root).encode(), first)

    def test_changed_cached_archive_is_rejected_against_lock(self):
        identity = self.make_archive()
        self.archive.write_bytes(self.archive.read_bytes() + b"changed")
        with self.assertRaisesRegex(ValueError, "no checksum-matching"):
            NOTICES.registry_notices(self.cache, identity)

    def test_missing_or_escaping_declared_license_is_refused(self):
        identity = self.make_archive(explicit="unavailable.txt")
        with self.assertRaisesRegex(ValueError, "declared license file missing"):
            NOTICES.registry_notices(self.cache, identity)
        identity = self.make_archive(explicit="../escape.txt")
        with self.assertRaisesRegex(ValueError, "escapes the package"):
            NOTICES.registry_notices(self.cache, identity)

    def test_nonregular_and_duplicate_license_paths_are_refused(self):
        link = tarfile.TarInfo("fixture-1.2.3/LICENSE-link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../external"
        with self.assertRaisesRegex(ValueError, "invalid locked notice member"):
            NOTICES.registry_notices(self.cache, self.make_archive(extra=link))
        duplicate = tarfile.TarInfo("fixture-1.2.3/LICENSE-other-bits")
        with self.assertRaisesRegex(ValueError, "duplicate locked archive member"):
            NOTICES.registry_notices(self.cache, self.make_archive(extra=duplicate))

    def test_exact_graph_selection_deduplicates_and_excludes_unselected_lock_entries(self):
        identity = self.make_archive()
        lock = [dict(zip(("name", "version", "source", "checksum"), identity)),
                {"name": "dev-only", "version": "1.0.0", "source": REGISTRY, "checksum": "0" * 64}]
        tree = "fixture v1.2.3\nfixture v1.2.3 (proc-macro) (*)\n"
        self.assertEqual(NOTICES.resolve_tree(tree, self.root, lock), {identity})
        with self.assertRaisesRegex(ValueError, "ambiguous or unlocked"):
            NOTICES.resolve_tree(tree, self.root, lock + [{**lock[0], "source": "registry+https://other.invalid"}])
        with self.assertRaisesRegex(ValueError, "ambiguous or unlocked"):
            NOTICES.resolve_tree("fixture v9.0.0\n", self.root, lock)
        commands = NOTICES.graph_specs("opentui", "x86_64-unknown-linux-gnu")
        self.assertEqual([row[0] for row in commands], ["cli", "renderer", "bubblewrap"])
        self.assertIn("opentui-launcher", commands[0][3])
        self.assertIn("runtime-host", commands[1][3])
        self.assertEqual([row[0] for row in NOTICES.graph_specs("opentui", "x86_64-pc-windows-msvc")], ["cli", "renderer", "windows-helpers"])
        self.assertEqual([row[0] for row in NOTICES.graph_specs("compatibility", "aarch64-apple-darwin")], ["cli-tui"])
        with patch.object(NOTICES.subprocess, "check_output", return_value=tree) as checked:
            NOTICES.cargo_tree(self.root, self.root / "Cargo.toml", "fixture", ["--features", "tui"], "x86_64-unknown-linux-gnu")
        args = checked.call_args.args[0]
        self.assertIn("--locked", args)
        self.assertIn("--offline", args)
        self.assertEqual(args[args.index("--edges") + 1], "normal,build")
        self.assertNotIn("--all-features", args)

    def test_collect_uses_committed_lock_and_exact_graph_with_original_notice_bytes(self):
        identity = self.make_archive()
        checkout = self.root / "project"
        checkout.mkdir()
        subprocess.run(["git", "init", "-q", str(checkout)], check=True)
        (checkout / "Cargo.toml").write_text('[package]\nname="rejentt"\nversion="0.1.0"\n', encoding="utf-8")
        (checkout / "LICENSE").write_bytes(b"root fixture legal text")
        lock = checkout / "Cargo.lock"
        lock.write_text(f'version = 4\n[[package]]\nname = "rejentt"\nversion = "0.1.0"\n'
                        f'[[package]]\nname = "fixture"\nversion = "1.2.3"\nsource = "{REGISTRY}"\nchecksum = "{identity[3]}"\n'
                        f'[[package]]\nname = "unselected"\nversion = "2.0.0"\nsource = "{REGISTRY}"\nchecksum = "{"0" * 64}"\n', encoding="utf-8")
        subprocess.run(["git", "-C", str(checkout), "add", "."], check=True)
        subprocess.run(["git", "-C", str(checkout), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                        "-c", "commit.gpgSign=false", "commit", "-qm", "fixture"], check=True)
        # This test substitutes only Cargo graph stdout, not the lock read,
        # source archive verification, notice collection, or serialization.
        tree = f"rejentt v0.1.0 ({checkout})\nfixture v1.2.3\n"
        with patch.object(NOTICES, "cargo_tree", return_value=tree), patch.object(NOTICES, "supplement_inventory", return_value={}):
            report = NOTICES.collect(checkout, "compatibility", "aarch64-apple-darwin", self.cache)
            self.assertIn(b"root fixture legal text", report)
            self.assertIn(b"ISC copyright\r\nOriginal text\r\n", report)
            self.assertNotIn(b"unselected", report)
            lock.write_bytes(lock.read_bytes().replace(b"\n", b"\r\n"))
            self.assertEqual(NOTICES.collect(checkout, "compatibility", "aarch64-apple-darwin", self.cache), report)
            lock.write_bytes(lock.read_bytes() + b"\n# drift")
            with self.assertRaisesRegex(ValueError, "lock differs from the committed source"):
                NOTICES.collect(checkout, "compatibility", "aarch64-apple-darwin", self.cache)

    def test_supplement_validates_original_text_source_witness_and_partial_header(self):
        import json
        from types import SimpleNamespace
        revision = "a" * 40
        vcs = {"git": {"sha1": revision, "dirty": True}}
        source = b"/* copyright and original notice */\nfn main() {}\n"
        header = source.split(b"\n", 1)[0] + b"\n"
        text = b"original license text\r\n"
        digest = hashlib.sha256(text).hexdigest()
        record = {"archive_repository": "https://github.com/owner/repo", "archive_vcs": vcs,
                  "upstream_repository": "https://github.com/owner/repo", "upstream_revision": revision,
                  "witnesses": [{"archive_path": "src/lib.rs", "upstream_path": "src/lib.rs",
                                  "sha256": hashlib.sha256(source).hexdigest()}],
                  "notices": [{"upstream_path": "LICENSE", "sha256": digest}],
                  "headers": [{"archive_path": "src/lib.rs", "bytes": len(header),
                               "sha256": hashlib.sha256(header).hexdigest()}]}
        members = {name: SimpleNamespace(isfile=lambda: True) for name in (".cargo_vcs_info.json", "src/lib.rs")}
        content = {".cargo_vcs_info.json": json.dumps(vcs).encode(), "src/lib.rs": source}
        with patch.object(NOTICES, "git_read", return_value=text):
            notices = NOTICES.apply_supplement(self.root, record, {"repository": record["archive_repository"]}, members, content.__getitem__)
        self.assertEqual(notices[f"upstream:https://github.com/owner/repo@{revision}/LICENSE"], text)
        self.assertEqual(notices["archive-header:src/lib.rs"], header)
        with patch.object(NOTICES, "git_read", return_value=b"changed"):
            with self.assertRaisesRegex(ValueError, "original notice content mismatch"):
                NOTICES.apply_supplement(self.root, record, {"repository": record["archive_repository"]}, members, content.__getitem__)
        with self.assertRaisesRegex(ValueError, "provenance changed"):
            NOTICES.apply_supplement(self.root, record, {"repository": "https://github.com/other/repo"}, members, content.__getitem__)
        members["src/other.rs"] = SimpleNamespace(isfile=lambda: True)
        with self.assertRaisesRegex(ValueError, "source equivalence is incomplete"):
            NOTICES.apply_supplement(self.root, record, {"repository": record["archive_repository"]}, members, content.__getitem__)

    def test_related_upstream_terms_keep_original_notice_unresolved(self):
        identity = self.make_archive()
        source = b"code should not be emitted"
        text = b"referenced license text\r\n"
        digest = hashlib.sha256(text).hexdigest()
        revision = "b" * 40
        url = "https://github.com/other/upstream"
        record = {
            "archive_repository": None, "archive_vcs": None, "notices": [], "headers": [],
            "witnesses": [{"archive_path": "src/lib.rs", "sha256": hashlib.sha256(source).hexdigest()}],
            "unresolved": "Original package notice missing.",
            "related_notices": [{"upstream_repository": url, "upstream_revision": revision,
                                 "upstream_path": "LICENSE", "sha256": digest}],
        }

        def report():
            return NOTICES.render_report(self.root, "x86_64-unknown-linux-gnu", "opentui",
                                         {identity: {"cli"}}, self.cache, {identity: record})

        with patch.object(NOTICES, "git_read", return_value=text) as read_notice:
            data = report()
            read_notice.assert_called_once_with(
                self.root, "show", f"HEAD:vendor/registry-notices/{digest}.txt")
            self.assertIn(f"related-upstream:{url}@{revision}/LICENSE".encode(), data)
            self.assertIn(text, data)
            self.assertIn(b"UNRESOLVED: Original package notice missing.", data)
            self.assertNotIn(source, data)
        with patch.object(NOTICES, "git_read", return_value=b"changed"):
            with self.assertRaisesRegex(ValueError, "related upstream notice content mismatch"):
                report()
        with patch.object(NOTICES, "git_read", return_value=text):
            record["witnesses"][0]["sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "source witness mismatch"):
                report()
            record["witnesses"][0]["sha256"] = hashlib.sha256(source).hexdigest()
            record["unresolved"] = ""
            with self.assertRaisesRegex(ValueError, "requires source witness and unresolved"):
                report()
            record["unresolved"] = "Original package notice missing."
            record["related_notices"] *= 2
            with self.assertRaisesRegex(ValueError, "duplicate related upstream notice"):
                report()

    def test_git_notice_source_uses_full_locked_revision_and_original_object(self):
        checkout = self.cache / "git/checkouts/source-1/abc1234"
        checkout.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(checkout)], check=True)
        (checkout / "LICENSE").write_bytes(b"original pinned git license")
        subprocess.run(["git", "-C", str(checkout), "add", "."], check=True)
        subprocess.run(["git", "-C", str(checkout), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                        "-c", "commit.gpgSign=false", "commit", "-qm", "fixture"], check=True)
        revision = subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip()
        source = f"git+https://example.invalid/source?rev={revision}#{revision}"
        lock = [{"name": "git-crate", "version": "1.0.0", "source": source}]
        display = f"git-crate v1.0.0 (https://example.invalid/source?rev={revision}#{revision[:8]})"
        self.assertEqual(NOTICES.resolve_tree(display, self.root, lock), {("git-crate", "1.0.0", source, "")})
        self.assertEqual(NOTICES.resolve_tree(display.replace(f"?rev={revision}", ""), self.root, lock),
                         {("git-crate", "1.0.0", source, "")})
        (checkout / "LICENSE").write_bytes(b"changed working copy")
        self.assertEqual(NOTICES.git_notices(self.cache, source), {"LICENSE": b"original pinned git license"})
        with self.assertRaisesRegex(ValueError, "checkout unavailable"):
            NOTICES.git_notices(self.cache, source.rsplit("#", 1)[0] + "#" + "0" * 40)

    def test_tracked_source_notices_use_original_object_and_skip_nested_root_packages(self):
        checkout = self.root / "checkout"
        checkout.mkdir()
        subprocess.run(["git", "init", "-q", str(checkout)], check=True)
        (checkout / "LICENSE").write_bytes(b"actual root license")
        (checkout / "crate").mkdir()
        (checkout / "crate/LICENSE").write_bytes(b"actual crate license")
        subprocess.run(["git", "-C", str(checkout), "add", "."], check=True)
        subprocess.run(["git", "-C", str(checkout), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
                        "-c", "commit.gpgSign=false", "commit", "-qm", "fixture"], check=True)
        (checkout / "LICENSE").write_bytes(b"changed working copy")
        self.assertEqual(NOTICES.tracked_notices(checkout, "HEAD", ".", recurse=False), {"LICENSE": b"actual root license"})
        self.assertEqual(NOTICES.tracked_notices(checkout, "HEAD", "crate", recurse=True), {"LICENSE": b"actual crate license"})
