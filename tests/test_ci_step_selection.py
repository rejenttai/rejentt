"""Verify split runtime and release lanes cannot silently skip selected steps."""

import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
CHECK_PATH = ROOT / "scripts/check-ci-step-selection.py"
SPEC = importlib.util.spec_from_file_location("ci_step_selection", CHECK_PATH)
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


class SelectedStepTests(unittest.TestCase):
    def test_windows_runtime_and_release_have_independent_builds_and_smokes(self):
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        runtime = workflow.split("  verify-tui-runtime:\n", 1)[1].split(
            "  build-release-package:\n", 1
        )[0]
        producer = workflow.split("  build-release-package:\n", 1)[1].split("  verify-release-package:\n", 1)[0]
        release = workflow.split("  verify-release-package:\n", 1)[1].split(
            "  verify-scoped-network-native:\n", 1
        )[0]
        debug_producer = workflow.split("  build-tui-debug:\n", 1)[1].split("  verify-tui-runtime:\n", 1)[0]
        self.assertIn("id: windows_debug_bundle_build", debug_producer)
        self.assertNotIn("windows_debug_bundle_build", runtime)
        self.assertIn("restore_tui_debug_build", runtime)
        self.assertIn("windows_tui_preview", runtime)
        self.assertNotIn("windows_release_bundle_build", runtime)
        self.assertIn("id: windows_release_bundle_build", producer)
        self.assertNotIn("windows_release_bundle_build", release)
        self.assertIn("restore_release_build", release)
        self.assertIn("windows_release_bundle", release)
        self.assertNotIn("windows_tui_preview", release)

    def test_each_component_requires_its_platform_specific_checks(self):
        contract = {
            "tui_dependency_boundary": "success",
            "tui_interactive_host": "success",
        }
        tui = {
            "restore_tui_debug_build": "success",
            "windows_tui_preview": "success",
        }
        release = {
            "tui_dependency_boundary": "success",
            "restore_release_build": "success",
            "windows_release_bundle": "success",
        }
        self.assertEqual(CHECK.validate(
            "Windows", component="tui", run_tui=True, run_release=False,
            release_qualification=False, outcomes=tui,
        ), [])
        self.assertEqual(CHECK.validate(
            "Windows", component="release", run_tui=False, run_release=True,
            release_qualification=False, outcomes=release,
        ), [])
        for component, outcomes in (("tui", tui), ("tui-contract", contract), ("release", release)):
            with self.subTest(component=component):
                for name in outcomes:
                    broken = {**outcomes, name: "skipped"}
                    self.assertIn(name, CHECK.validate(
                        "Windows", component=component,
                        run_tui=True, run_release=True,
                        release_qualification=False, outcomes=broken,
                    ))

    def test_release_qualification_checks_only_run_in_the_release_lane(self):
        outcomes = {
            "tui_dependency_boundary": "success",
            "restore_release_build": "success",
            "linux_release_native_fs": "success",
            "linux_release_native_network": "success",
            "linux_release_package_smoke": "success",
            "linux_system_bwrap": "success",
        }
        self.assertEqual(CHECK.validate(
            "Linux", component="release", run_tui=False, run_release=True,
            release_qualification=True, outcomes=outcomes,
        ), [])
        outcomes["linux_system_bwrap"] = "skipped"
        self.assertEqual(CHECK.validate(
            "Linux", component="release", run_tui=False, run_release=True,
            release_qualification=True, outcomes=outcomes,
        ), ["linux_system_bwrap"])

    def test_unselected_component_cannot_be_invoked_as_a_job(self):
        self.assertEqual(CHECK.validate(
            "Linux", component="tui", run_tui=False, run_release=True,
            release_qualification=False, outcomes={},
        ), ["component is not selected by the planner"])


if __name__ == "__main__":
    unittest.main()
