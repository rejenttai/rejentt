#!/usr/bin/env python3
"""Fail when a planner-selected TUI runtime or release check is skipped."""

import json
import os
import sys


def expected_steps(platform, *, component, release_qualification):
    if component == "tui-contract":
        if platform in {"Linux", "Windows", "macOS"}:
            return {"tui_dependency_boundary": True, "tui_interactive_host": True}
    elif component == "tui-build":
        if platform == "Linux":
            return {"tui_headless_cli_build": True, "linux_tui_debug_bundle": True}
        if platform == "Windows":
            return {"windows_debug_bundle_build": True}
    elif component == "tui":
        if platform == "Linux":
            return {
                "restore_tui_debug_build": True,
                "linux_tui_runtime": True,
            }
        if platform == "Windows":
            return {
                "restore_tui_debug_build": True,
                "windows_tui_preview": True,
            }
        if platform == "macOS":
            return {
                "tui_headless_cli_build": True,
            }
    elif component == "release-build":
        if platform == "Linux":
            return {"unix_release_bundle": True, "linux_release_native_prepare": True}
        if platform == "Windows":
            return {"windows_release_bundle_build": True}
        if platform == "macOS":
            return {"unix_release_bundle": True}
    elif component == "release":
        if platform == "Linux":
            return {
                "restore_release_build": True,
                "tui_dependency_boundary": True,
                "linux_release_native_fs": True,
                "linux_release_native_network": True,
                "linux_release_package_smoke": True,
                "linux_system_bwrap": release_qualification,
            }
        if platform == "Windows":
            return {
                "restore_release_build": True,
                "tui_dependency_boundary": True,
                "windows_release_bundle": True,
            }
        if platform == "macOS":
            return {
                "restore_release_build": True,
                "tui_dependency_boundary": True,
                "macos_release_package_smoke": True,
                "macos_installed_sandbox": release_qualification,
            }
    return {"unsupported_runner_or_component": True}


def validate(platform, *, component, run_tui, run_release,
             release_qualification, outcomes):
    failures = []
    requested = run_tui if component in {"tui", "tui-build", "tui-contract"} else run_release if component in {"release", "release-build"} else False
    if not requested:
        return ["component is not selected by the planner"]
    for name, required in expected_steps(
        platform, component=component,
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
        component=os.environ.get("CI_COMPONENT", ""),
        run_tui=os.environ.get("RUN_TUI") == "true",
        run_release=os.environ.get("RUN_RELEASE") == "true",
        release_qualification=os.environ.get("RELEASE_QUALIFICATION") == "true",
        outcomes=outcomes,
    )
    if failures:
        print("Unexpected selected-check outcomes: " + ", ".join(failures), file=sys.stderr)
        return 1
    print(f"Selected CI steps match the plan on {platform} ({os.environ.get('CI_COMPONENT')}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
