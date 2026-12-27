"""Verify expected release and TUI steps cannot silently disappear."""

import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
CHECK_PATH = ROOT / "scripts/check-ci-step-selection.py"
SPEC = importlib.util.spec_from_file_location("ci_step_selection", CHECK_PATH)
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


class SelectedStepTests(unittest.TestCase):
    def test_selected_release_step_must_succeed(self):
        failures = CHECK.validate(
            "Linux",
            run_tui=False,
            run_release=True,
            release_qualification=False,
            outcomes={
                "linux_release_bundle": "success",
                "linux_release_native_prepare": "success",
                "linux_release_native_fs": "success",
                "linux_release_native_network": "success",
                "linux_release_package_smoke": "skipped",
            },
        )

        self.assertIn("linux_release_package_smoke", failures)


if __name__ == "__main__":
    unittest.main()
