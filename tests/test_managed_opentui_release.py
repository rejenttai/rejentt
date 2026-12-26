"""Offline controls for the strict managed-release PTY fixture's acceptance."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("smoke_opentui_entrypoint", SCRIPTS / "smoke-opentui-entrypoint.py")
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)


def payload(**change):
    result = {
        "profile": "sandboxed_exec_command_v1",
        "outcome": {"exited": 0},
        "cleanup_confirmed": True,
        "stdout": "MANAGED_RENDERER_OWNER_DENIED",
    }
    result.update(change)
    return request([{"result": result}])


def request(observations):
    return {"messages": [
        {"role": "user", "content": "Prior workspace observations (JSON):\n" + json.dumps(observations)}
    ]}


class ManagedRendererAcceptanceTests(unittest.TestCase):
    def test_accepts_exact_native_denial_and_cleanup(self):
        smoke.validate_managed_observation(1, payload())

    def test_rejects_success_without_cleanup(self):
        with self.assertRaises(ValueError):
            smoke.validate_managed_observation(1, payload(cleanup_confirmed=False))

    def test_rejects_wrong_profile_or_exit(self):
        for change in ({"profile": "full_access"}, {"outcome": {"exited": 1}}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                smoke.validate_managed_observation(1, payload(**change))

    def test_rejects_no_denial_marker(self):
        with self.assertRaises(ValueError):
            smoke.validate_managed_observation(1, payload(stdout="ordinary task"))

    def test_rejects_empty_or_multiple_observed_actions(self):
        for observations in ([], [{"result": {}}, {"result": {}}]):
            with self.subTest(observations=observations), self.assertRaises(ValueError):
                smoke.validate_managed_observation(1, request(observations))


if __name__ == "__main__":
    unittest.main()
