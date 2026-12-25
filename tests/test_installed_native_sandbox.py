"""The installed read-only fixture requires actual payload denial evidence."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "smoke-installed-native-sandbox.py"
sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location("installed_native_sandbox", SCRIPT)
SMOKE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SMOKE)


class InstalledNativeSandboxEvidenceTest(unittest.TestCase):
    def observation(self, payload):
        return ("Observation 1: sandboxed command Exited(1); cleanup=true recovery_hold=false\n"
                + "output: " + json.dumps(payload) + "\n")

    def test_actual_payload_denial(self):
        payload = f"touch: cannot touch '{SMOKE.OUTPUT_NAME}': Read-only file system\n"
        self.assertTrue(SMOKE.read_only_effect_verified(1, False, self.observation(payload)))
        self.assertFalse(SMOKE.read_only_effect_verified(1, True, self.observation(payload)))
        self.assertFalse(SMOKE.read_only_effect_verified(0, False, self.observation(payload)))
        mac_payload = f"touch: {SMOKE.OUTPUT_NAME}: Operation not permitted\n"
        separate = self.observation(mac_payload).replace("output: ", "stderr: ")
        self.assertTrue(SMOKE.read_only_effect_verified(1, False, separate))

    def test_namespace_failure_cannot_pass_as_read_only_payload_denial(self):
        for payload in (
            "bwrap: loopback: Failed to create NETLINK_ROUTE socket: Operation not permitted\n",
            "bwrap: Can't mount /proc: Permission denied\n",
            f"bwrap: command failed before starting touch {SMOKE.OUTPUT_NAME}\n",
            f"touch: {SMOKE.OUTPUT_NAME}: No such file or directory\n",
        ):
            with self.subTest(payload=payload):
                self.assertFalse(SMOKE.read_only_effect_verified(1, False, self.observation(payload)))

    def test_marker_in_unrelated_cli_text_is_not_payload_evidence(self):
        text = self.observation("unexpected failure") + f"touch: {SMOKE.OUTPUT_NAME}\n"
        self.assertFalse(SMOKE.read_only_effect_verified(1, False, text))


    def test_reference_home_is_private_fresh_and_cleaned_after_exception(self):
        with patch.dict(SMOKE.os.environ, {"RUNNER_TEMP": str(SCRIPT.parent)}):
            with self.assertRaisesRegex(RuntimeError, "controlled"):
                with SMOKE.isolated_reference_home() as home:
                    self.assertTrue(home.is_dir())
                    self.assertEqual(home.parent, SCRIPT.parent.resolve())
                    self.assertEqual(home.stat().st_mode & 0o777, 0o700)
                    with SMOKE.isolated_reference_home() as other:
                        self.assertNotEqual(home, other)
                    self.assertFalse(other.exists())
                    (home / "config.toml").write_text("fixture")
                    raise RuntimeError("controlled")
            self.assertFalse(home.exists())

    def test_reference_home_rejects_system_temp_and_its_alias(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            with tempfile.TemporaryDirectory(dir=SCRIPT.parent) as local:
                alias = Path(local) / "alias"
                alias.symlink_to(directory, target_is_directory=True)
                for parent in (directory, str(alias)):
                    with self.subTest(parent=parent), patch.dict(
                        SMOKE.os.environ, {"RUNNER_TEMP": parent}
                    ):
                        with self.assertRaisesRegex(RuntimeError, "non-system-temp"):
                            with SMOKE.isolated_reference_home():
                                self.fail("system-temp reference home accepted")

    def test_bundled_reference_uses_private_empty_search_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env = SMOKE.reference_environment(root, root / "home", True)
            path = Path(env["PATH"])
            self.assertEqual(path.parent, root)
            self.assertTrue(path.is_dir())
            self.assertEqual(list(path.iterdir()), [])
            self.assertNotEqual(env["PATH"], SMOKE.os.defpath)

    def test_reference_pin_check_requires_digest_specific_payload_denial(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "codex"
            binary.write_bytes(b"reference")
            resources = root / "codex-resources"
            resources.mkdir()
            helper = resources / "bwrap"
            helper.write_bytes(b"original")

            def run(args, **kwargs):
                self.assertNotEqual(Path(args[0]), binary)
                private = Path(args[0]).parent / "codex-resources" / "bwrap"
                self.assertEqual(private.read_bytes(), b"original\0")
                self.assertEqual(list(Path(kwargs["env"]["PATH"]).iterdir()), [])
                return SMOKE.subprocess.CompletedProcess(args, 8, "", "bundled bubblewrap digest mismatch")

            with patch.object(SMOKE.subprocess, "run", side_effect=run):
                SMOKE.verify_bundled_reference_pin(binary)
            self.assertEqual(helper.read_bytes(), b"original")
            for code, diagnostic in ((1, "Permission denied"), (1, "bundled bubblewrap digest mismatch"),
                                     (0, "bundled bubblewrap digest mismatch")):
                with patch.object(SMOKE.subprocess, "run", return_value=SMOKE.subprocess.CompletedProcess([], code, "", diagnostic)):
                    with self.assertRaisesRegex(RuntimeError, "not rejected"):
                        SMOKE.verify_bundled_reference_pin(binary)
