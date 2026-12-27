#!/usr/bin/env python3
"""Fail when a planner-selected TUI or release check is skipped or missing."""

import json
import os
import sys


def expected_steps(platform, *, run_tui, run_release, release_qualification):
    if platform == "Linux":
        return {
            "tui_headless_cli_build": run_tui,
            "tui_interactive_host": run_tui,
            "linux_tui_runtime": run_tui,
            "unix_release_bundle": run_release,
            "linux_release_native_prepare": run_release,
            "linux_release_native_fs": run_release,
            "linux_release_native_network": run_release,
            "linux_release_package_smoke": run_release,
            "linux_system_bwrap": release_qualification,
        }
    if platform == "Windows":
        return {
            "tui_interactive_host": run_tui,
            "windows_bundle_build": run_tui or run_release,
            "windows_tui_preview": run_tui,
            "windows_release_bundle": run_release,
        }
    if platform == "macOS":
        return {
            "tui_headless_cli_build": run_tui,
            "tui_interactive_host": run_tui,
            "unix_release_bundle": run_release,
            "macos_release_package_smoke": run_release,
            "macos_installed_sandbox": release_qualification,
        }
    return {"unsupported_runner": True}


def validate(platform, *, run_tui, run_release, release_qualification, outcomes):
    failures = []
    for name, required in expected_steps(
        platform,
        run_tui=run_tui,
        run_release=run_release,
        release_qualification=release_qualification,
    ).items():
        expected = "success" if required else "skipped"
        if outcomes.get(name, "") != expected:
            failures.append(name)
    return failures


def main():
    platform = os.environ.get("RUNNER_OS", "")
    outcomes = json.loads(os.environ.get("STEP_OUTCOMES", "{}"))
    failures = validate(
        platform,
        run_tui=os.environ.get("RUN_TUI") == "true",
        run_release=os.environ.get("RUN_RELEASE") == "true",
        release_qualification=os.environ.get("RELEASE_QUALIFICATION") == "true",
        outcomes=outcomes,
    )
    if failures:
        print("Unexpected selected-check outcomes: " + ", ".join(failures), file=sys.stderr)
        return 1
    print(f"Selected CI steps match the plan on {platform}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
