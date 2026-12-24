"""The installed read-only fixture requires actual payload denial evidence."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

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
