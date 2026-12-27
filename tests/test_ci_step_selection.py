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
    def test_windows_shared_build_does_not_substitute_for_either_smoke(self):
        for tui, release in ((False, False), (True, False), (False, True), (True, True)):
            outcomes = {
                "tui_interactive_host": "success" if tui else "skipped",
                "windows_bundle_build": "success" if tui or release else "skipped",
                "windows_tui_preview": "success" if tui else "skipped",
                "windows_release_bundle": "success" if release else "skipped",
            }
            with self.subTest(tui=tui, release=release):
                self.assertEqual(CHECK.validate(
                    "Windows", run_tui=tui, run_release=release,
                    release_qualification=False, outcomes=outcomes), [])
                for key, value in outcomes.items():
                    if value == "success":
                        broken = {**outcomes, key: "skipped"}
                        self.assertIn(key, CHECK.validate(
                            "Windows", run_tui=tui, run_release=release,
                            release_qualification=False, outcomes=broken))

    def test_windows_paired_build_keeps_distinct_profile_smoke_checks(self):
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        selected = workflow.split("id: windows_bundle_build", 1)[1].split("id: windows_tui_preview", 1)[0]
        self.assertIn("-OutputDirectory $debug -ReleaseOutputDirectory $release", selected)
        self.assertIn("-OutputDirectory $release -Profile release", selected)
        preview = workflow.split("id: windows_tui_preview", 1)[1].split("id: windows_release_bundle", 1)[0]
        release = workflow.split("id: windows_release_bundle", 1)[1].split("id: macos_release_package_smoke", 1)[0]
        self.assertIn("opentui-windows-debug-bundle", preview)
        self.assertIn("--windows-keyboard-probe", preview)
        self.assertIn("opentui-windows-release-bundle", release)
        self.assertIn("--check-workspace-unavailable", release)
        self.assertIn("steps.windows_bundle_build.outcome", workflow)
        builder = (ROOT / "scripts/build-opentui-windows-bundle.ps1").read_text()
        self.assertEqual(builder.count("--stage-native $stage"), 1)
        profile_loop = builder.split("foreach ($bundle in $bundles)", 1)[1]
        self.assertIn("$bundleProfile -eq 'release'", profile_loop)
        self.assertIn("--inspect-binary", profile_loop)
        self.assertGreaterEqual(profile_loop.count("Assert-FreshNativeInputs"), 2)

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
