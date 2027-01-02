#!/usr/bin/env python3
"""Plan CI from the verified changed paths in an exact pull-request diff."""

from __future__ import annotations

import argparse
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_job_plan import _matrix_suffix, input_matches, load_registry, plan_jobs


DOCS = {"README.md", "CONTRIBUTING.md", "DEVELOPMENT.md"}
LINUX_PATHS = (
    "crates/rejentt-sandbox/src/linux.rs",
    "crates/rejentt-sandbox/src/linux_exec.rs",
    "crates/rejentt-sandbox/src/linux_metadata.rs",
    "src/tools/process/host/linux_spawn_parent.rs",
)
WINDOWS_PREFIXES = (
    "src/tools/process/host/windows/",
    "crates/rejentt-sandbox/vendor/windows/rejentt-windows-sandbox/src/",
    "crates/rejentt-sandbox/vendor/windows/rejentt-windows-mxc-sandbox/src/",
)
WINDOWS_PATHS = {
    "src/tools/process/host/windows.rs",
    "src/tools/workspace_safety/platform/windows.rs",
}
MACOS_PREFIXES = (
    "crates/rejentt-sandbox/src/macos/",
    "src/tools/process/host/macos/",
    "src/tools/workspace_safety/platform/macos/",
)
MACOS_PATHS = {
    "crates/rejentt-sandbox/src/macos_exec.rs",
    "crates/rejentt-sandbox/src/macos_exec_tests.rs",
}
TUI_PATHS = (
    "src/frontend/",
    "examples/opentui-shell/",
    "vendor/opentui-no-video-",
)
DEPENDENCY_PATHS = (
    "Cargo.toml",
    "Cargo.lock",
    "deny.toml",
    ".cargo/",
    "vendor/",
)


def _safe_path(path: str) -> bool:
    if not path or path.startswith("/") or "\\" in path:
        return False
    parts = PurePosixPath(path).parts
    return bool(parts) and all(part not in ("", ".", "..") for part in parts)


def _component(path: str) -> tuple[str, str | None] | None:
    """Return a conservative component and optional platform for one path."""
    if not _safe_path(path):
        return None
    if path in DOCS or (
        path.startswith("docs/") and path.endswith(".md")
        and path != "docs/third-party-licenses.md"
    ):
        return "docs", None
    if (
        path == "docs/third-party-licenses.md"
        or path.startswith(DEPENDENCY_PATHS)
        or path.endswith("/Cargo.toml")
        or path.endswith("/Cargo.lock")
        or PurePosixPath(path).name in {
            "Cargo.toml", "Cargo.lock", "build.rs", "rust-toolchain", "rust-toolchain.toml",
            "LICENSE", "LICENSE-MIT", "LICENSE-APACHE", "COPYING", "NOTICE", "UPSTREAM.md",
        }
        or path.startswith(("schemas/", "schema/", ".cargo/"))
        or path.endswith((".proto", ".jsonschema"))
    ):
        return "dependencies", None
    if path.startswith(".github/"):
        return "ci", None
    if path in LINUX_PATHS or path.startswith((
        "crates/rejentt-sandbox/src/linux/",
        "src/tools/workspace_safety/platform/linux/",
    )):
        return "sandbox", "linux"
    if path in WINDOWS_PATHS or path.startswith(WINDOWS_PREFIXES):
        return "sandbox", "windows"
    if path in MACOS_PATHS or path.startswith(MACOS_PREFIXES):
        return "sandbox", "macos"
    if path.startswith(TUI_PATHS) or path in {
        "src/frontend.rs",
        "src/cli/tui_reasoning.rs",
        "tests/frontend_host.rs",
        "tests/headless_frontend.rs",
    } or path.startswith(("tests/test_opentui_", "tests/test_smoke_tui_")):
        return "tui", None
    if path.startswith(("src/bin/rejentt-app-server/", "src/app_server/")) or path in {
        "tests/app_server.rs",
        "tests/app_server_history_fixture.rs",
        "tests/app_server_snapshot_fixture.rs",
        "examples/app_server_probe.rs",
    } or path.startswith(("examples/app_server_probe/", "tests/app_server_support/")):
        return "app-server", None
    if path in {
        "src/brain/providers.rs",
        "src/brain/provider_bridge.rs",
        "src/catalog_sources.rs",
        "src/routing.rs",
    } or path.startswith((
        "src/brain/providers/",
        "src/brain/provider_bridge/",
        "src/brain/tests/providers/",
        "src/catalog_sources/",
        "src/routing/",
    )) or path.startswith(
        "snapshots/models-dev/"
    ):
        return "providers", None
    # CLI owns the trusted session host, permission settings, checkpoint/resume
    # and execution entrypoints. Keep unknown CLI paths conservative rather
    # than assuming a new authority-bearing module is presentation-only.
    if path in {"src/cli/help.rs", "src/cli/thread_title.rs"}:
        return "cli", None
    if path.startswith(("src/cli/", "tests/cli")) or path in {
        "src/main.rs", "src/cli.rs", "tests/full_access_cli.rs",
        "tests/full_access_windows_cli.rs",
    }:
        return "sandbox", None
    if path.startswith(("crates/rejentt-sandbox/", "crates/rejentt-bwrap/")) or path.startswith(
        (
            "src/tools/process/",
            "src/tools/workspace_safety/",
            "src/tools/mcp_transport/",
            "src/tools/skills/",
            "src/tools/capability_policy/",
            "src/tools/permission_policy/",
            "src/tools/owner_settings/",
        )
    ) or path == "src/bin/rejentt-sandbox-runner.rs" or path in {
        "src/tools/permission_policy.rs",
        "src/tools/capability_policy.rs",
        "src/tools/owner_settings/exec_policy.rs",
        "scripts/verify-native-test.sh",
        "scripts/check-windows-native-mxc-host-state.ps1",
        "scripts/stage-windows-native-fixture.ps1",
        "tests/native_explicit_proxy_fixture.rs",
        "tests/test_installed_native_sandbox.py",
    }:
        return "sandbox", None
    if path in {
        "scripts/plan-draft-ci.py",
        "scripts/check-ci-step-selection.py",
        "scripts/ci_job_plan.py",
        "scripts/ci_evidence.py",
        "scripts/check_verify_gate.py",
        "scripts/check_ci_aggregate.py",
        "tests/test_ci_impact_plan.py",
        "tests/test_verify_platform_plan.py",
        "tests/test_ci_completion_signal.py",
    } or path.startswith(".github/"):
        return "ci", None
    if path == "scripts/qualify-realtime-workstream.py" or path.startswith("scripts/build-opentui-") or path.startswith(
        ("scripts/opentui_", "scripts/smoke-tui-", "scripts/smoke-portable-bundle.py")
    ):
        return "tui", None
    if path.startswith("tests/") and path.endswith(".py"):
        return "ci", None
    if path.startswith(("src/core/", "src/harness/", "src/contracts/", "src/brain/", "src/tools/")) or path in {
        "src/core.rs", "src/harness.rs", "src/contracts.rs", "src/brain.rs",
        "src/tools.rs", "src/lib.rs",
    }:
        return "sandbox", None
    if path.startswith("src/streaming/") or path == "src/streaming.rs":
        return "runtime", None
    return None


def classify_paths(paths):
    paths = list(paths)
    components: set[str] = set()
    platforms: set[str] = set()
    for path in paths:
        classified = _component(path)
        if classified is None:
            return full_plan("unknown or unsupported changed path")
        component, platform = classified
        components.add(component)
        if platform:
            platforms.add(platform)
    if not paths:
        return full_plan("empty change set")

    docs_only = components == {"docs"}
    # Documentation alongside a known component does not broaden that component.
    code_components = components - {"docs"}
    platform_only = bool(platforms) and all(
        _component(path)[1] is not None or _component(path)[0] == "docs"
        for path in paths
    )
    if docs_only:
        scope = "docs"
        selected_platforms: list[str] = []
    elif platform_only and platforms == {"linux"}:
        scope, selected_platforms = "linux-only", ["ubuntu-22.04"]
    elif platform_only and platforms == {"windows"}:
        scope, selected_platforms = "windows-only", ["windows-latest"]
    elif platform_only and platforms == {"macos"}:
        scope, selected_platforms = "macos-only", ["macos-15"]
    else:
        if len(code_components) == 1 and not code_components.intersection(
            {"dependencies", "ci", "sandbox"}
        ):
            scope = next(iter(code_components))
        else:
            scope = "full"
        selected_platforms = ["ubuntu-22.04", "windows-latest"]

    windows_sandbox_affected = bool(components.intersection({"sandbox", "app-server"})) and (
        not platform_only or "windows" in platforms
    )
    native_mxc = bool(components.intersection({"dependencies", "ci"})) or windows_sandbox_affected
    run_tui = bool(components.intersection({
        "tui",
        "dependencies",
        "ci",
        "sandbox",
        "providers",
        "cli",
        "runtime",
        "app-server",
    })) or any(
        path in {"Cargo.toml", "Cargo.lock"} or path.startswith("vendor/")
        for path in paths
    )
    run_release = bool(components.intersection({"sandbox", "app-server", "dependencies", "tui", "ci"}))
    # Full means full coverage, not an ambiguous label for partial flags.
    # The current macOS pause remains represented separately.
    if scope == "full":
        native_mxc = run_tui = run_release = True

    return {
        "scope": scope,
        "components": sorted(components),
        "platforms": selected_platforms,
        "native_mxc": native_mxc,
        "run_tui": run_tui,
        "run_release": run_release,
        "unverified_platforms": ["macos"] if "macos" in platforms else [],
        "fallback": False,
        "reason": "classified changed paths",
    }


def full_plan(reason: str) -> dict:
    return {
        "scope": "full",
        "components": ["unknown"],
        "platforms": ["ubuntu-22.04", "windows-latest"],
        "native_mxc": True,
        "scoped_network_required": True,
        "run_tui": True,
        "run_release": True,
        "unverified_platforms": ["macos"],
        "fallback": True,
        "reason": reason,
    }


def parse_name_status_z(data: bytes) -> list[str] | None:
    """Return both names for renames and all names for simple file changes."""
    tokens = data.split(b"\0")
    if tokens and tokens[-1] == b"":
        tokens.pop()
    paths: list[str] = []
    index = 0
    try:
        while index < len(tokens):
            status = tokens[index].decode("ascii")
            index += 1
            count = 2 if status.startswith("R") and status[1:].isdigit() else 1
            if status not in {"A", "M", "D"} and count != 2:
                return None
            changed = tokens[index:index + count]
            if len(changed) != count:
                return None
            paths.extend(item.decode("utf-8") for item in changed)
            index += count
    except (UnicodeDecodeError, ValueError):
        return None
    return paths


def _git(repo_root: Path, *arguments: str) -> bytes:
    return subprocess.check_output(
        ["git", *arguments], cwd=repo_root, stderr=subprocess.DEVNULL
    )


def cargo_affected_packages(metadata: list[dict], paths: list[str], repo_root: Path) -> list[str]:
    """Compute transitive consumers of changed local Cargo packages.

    Cargo's no-deps metadata includes declared path dependencies regardless of
    target/feature activation. Conservatively include all of those edges. An
    unrecognized package path is not evidence that a suite is unaffected.
    """
    roots: dict[str, str] = {}
    consumers: dict[str, set[str]] = {}
    root = repo_root.resolve()
    for document in metadata:
        for package in document["packages"]:
            directory = Path(package["manifest_path"]).parent.resolve()
            relative = directory.relative_to(root).as_posix()
            package_name = package["name"]
            if relative in roots and roots[relative] != package_name:
                raise ValueError("ambiguous Cargo package ownership")
            roots[relative] = package_name
            for dependency in package["dependencies"]:
                if dependency.get("path"):
                    dep_root = Path(dependency["path"]).resolve().relative_to(root).as_posix()
                    consumers.setdefault(dep_root, set()).add(relative)
                    roots.setdefault(dep_root, dependency["name"])
    affected = set()
    for path in paths:
        matches = [
            directory for directory in roots
            if directory == "." or path == directory or path.startswith(directory + "/")
        ]
        if not matches:
            raise ValueError(f"missing Cargo ownership for {path}")
        owner = max(matches, key=len)
        if owner == "." and path.startswith(("crates/", "vendor/", "examples/opentui-shell/")):
            raise ValueError(f"unrecognized nested Cargo package: {path}")
        affected.add(owner)
    pending = list(affected)
    while pending:
        for consumer in consumers.get(pending.pop(), ()):
            if consumer not in affected:
                affected.add(consumer)
                pending.append(consumer)
    return sorted(affected)


def cargo_impact(repo_root: Path, paths: list[str]) -> list[str]:
    # No dependency downloads, executable-specific assumptions or build execution.
    # A metadata failure widens verification rather than accepting an incomplete graph.
    documents = []
    for manifest in ("Cargo.toml", "examples/opentui-shell/Cargo.toml"):
        if not (repo_root / manifest).is_file():
            continue
        output = subprocess.check_output(
            ["cargo", "metadata", "--no-deps", "--locked", "--offline",
             "--format-version", "1", "--manifest-path", manifest],
            cwd=repo_root, stderr=subprocess.DEVNULL, timeout=60,
        )
        documents.append(json.loads(output))
    if not documents:
        raise ValueError("no Cargo workspace metadata")
    return cargo_affected_packages(documents, paths, repo_root)


def plan_pull_request(base: str, head: str, *, repo_root: Path | None = None) -> dict:
    """Classify the actual tested merge tree against its exact base parent."""
    repo_root = Path(repo_root or Path.cwd())
    if not all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (base, head)) or base == head:
        return full_plan("invalid or empty pull-request revisions")
    try:
        _git(repo_root, "cat-file", "-e", f"{base}^{{commit}}")
        _git(repo_root, "cat-file", "-e", f"{head}^{{commit}}")
        parents = _git(repo_root, "rev-list", "--parents", "-n", "1", "HEAD").decode().split()
        if parents[1:] != [base, head]:
            return full_plan("checkout is not the exact base/head pull-request merge")
        changed = _git(
            repo_root, "diff", "--name-status", "-z", "--find-renames",
            base, "HEAD",
        )
        paths = parse_name_status_z(changed)
    except (subprocess.CalledProcessError, OSError, UnicodeDecodeError):
        return full_plan("required Git history or diff is unavailable")
    if paths is None:
        return full_plan("Git reported an unsupported or malformed change status")
    classification_paths = paths
    registry = None
    if paths:
        try:
            registry = load_registry(repo_root)
        except FileNotFoundError:
            # Small standalone fixtures exercise only the path classifier.
            registry = None
        except (OSError, ValueError, TypeError, KeyError):
            return full_plan("shared workflow registry is unavailable")
    if registry is not None:
        non_verification = registry.get("non_verification_inputs", [])
        classification_paths = [
            path for path in paths
            if not any(input_matches(pattern, path) for pattern in non_verification)
        ]
    if paths and not classification_paths:
        plan = {
            "scope": "docs",
            "components": [],
            "platforms": [],
            "native_mxc": False,
            "scoped_network_required": False,
            "run_tui": False,
            "run_release": False,
            "unverified_platforms": [],
            "fallback": False,
            "reason": "registered non-verification inputs changed",
        }
    else:
        plan = classify_paths(classification_paths)
    plan["changed_paths"] = paths
    # Documentation and already comprehensive plans need no Cargo invocation.
    # The exact tested merge is used for metadata as well as Git evidence.
    if (not plan["fallback"] and plan["scope"] != "docs"
            and (repo_root / "Cargo.toml").is_file()):
        try:
            plan["affected_cargo_packages"] = cargo_impact(repo_root, classification_paths)
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
            plan = full_plan("Cargo metadata unavailable or ambiguous")
    return plan


def build_plan(
    *, event: str, draft: bool = False, base: str | None = None,
    head: str | None = None, full_platforms: bool = False,
    macos_paused: bool = False, repo_root: Path | None = None,
) -> dict:
    """Plan automatic PR and push verification without weakening Draft checks."""
    registry = None
    if event == "pull_request":
        plan = plan_pull_request(base or "", head or "", repo_root=repo_root)
        changed_paths = plan.pop("changed_paths", [])
        registry_path = Path(repo_root or Path.cwd()) / ".github/ci-workflows.json"
        if registry_path.is_file():
            try:
                registry = load_registry(repo_root or Path.cwd())
                job_plan = plan_jobs(
                    registry,
                    changed_paths,
                    fallback=plan["fallback"],
                    planner_outputs={
                        "run_tui": plan["run_tui"],
                        "run_release": plan["run_release"],
                    },
                )
                lane_platforms = {
                    state["matrix"]["os"]
                    for job_id, state in job_plan["jobs"].items()
                    if job_id.startswith((
                        "verify.yml::verify-platforms[",
                        "verify.yml::verify-tui-runtime[",
                        "verify.yml::verify-release-package[",
                    ))
                    and job_id in job_plan["affected_jobs"]
                }
                affected = set(job_plan["affected_jobs"])
                native_job = registry["workflows"]["verify.yml"]["jobs"]["verify-platform-native"]
                native_prefix = "verify.yml::verify-platform-native"
                plan["native_platforms"] = [
                    lane for lane in native_job["matrix_lanes"]
                    if native_prefix + _matrix_suffix(lane) in affected
                ]
                verify_job = registry["workflows"]["verify.yml"]["jobs"]["verify-platforms"]
                platform_order = [
                    lane["os"] for lane in verify_job["matrix_lanes"]
                ]
                ordered = [platform for platform in platform_order if platform in lane_platforms]
                plan["platforms"] = ordered
                if plan["scope"] != "docs" and ordered:
                    # The per-lane evidence action must be allowed to discover
                    # missing or incompatible prior receipts. Without that
                    # check an unaffected platform could be silently omitted.
                    plan["platforms"] = [lane["os"] for lane in verify_job["matrix_lanes"]]
                plan["registered_affected_jobs"] = job_plan["affected_jobs"]
                plan["native_mxc"] = (
                    "verify.yml::verify-windows-native-mxc" in affected
                )
                plan["scoped_network_required"] = (
                    "verify.yml::verify-scoped-network-native" in affected
                )
                for output_key, job_id in (
                    ("platform_tests", "verify-platform-tests"),
                    ("app_server", "verify-app-server"),
                    ("model_catalog", "verify-model-catalog"),
                    ("integrity", "verify-integrity"),
                ):
                    job_prefix = f"verify.yml::{job_id}"
                    job_selected = any(
                        full_id == job_prefix or full_id.startswith(job_prefix + "[")
                        for full_id in affected
                    )
                    job = registry["workflows"]["verify.yml"]["jobs"][job_id]
                    plan[output_key] = (
                        job["matrix_lanes"] if job_selected else []
                    ) if "matrix_lanes" in job else job_selected
                if plan["model_catalog"] and not plan["platforms"]:
                    plan["scope"] = "model-catalog-only"
                    plan["run_tui"] = False
                    plan["run_release"] = False
            except (OSError, ValueError, KeyError, TypeError):
                plan = full_plan("shared workflow registry or job impact plan is unavailable")
    else:
        plan = full_plan("main push or manual verification")

    # A reusable verification lane is not qualified merely because no declared
    # input changed relative to main. It must authenticate a compatible receipt
    # or execute. Schedule all ordinary reusable Verify lanes so the runner-side
    # evidence service can make that decision; native host/manual gates retain
    # their separate scope and admission policy.
    if registry is not None:
        verify_jobs = registry["workflows"]["verify.yml"]["jobs"]
        plan["platforms"] = [lane["os"] for lane in verify_jobs["verify-platforms"]["matrix_lanes"]]
        plan["run_tui"] = True
        plan["run_release"] = True
        for output_key, job_id in (
            ("platform_tests", "verify-platform-tests"),
            ("app_server", "verify-app-server"),
            ("model_catalog", "verify-model-catalog"),
            ("integrity", "verify-integrity"),
        ):
            spec = verify_jobs[job_id]
            plan[output_key] = spec.get("matrix_lanes", True)

    if "native_platforms" not in plan:
        try:
            registry = load_registry(repo_root or Path.cwd())
            plan["native_platforms"] = registry["workflows"]["verify.yml"]["jobs"][
                "verify-platform-native"
            ]["matrix_lanes"]
        except (OSError, ValueError, KeyError, TypeError):
            plan["native_platforms"] = [
                {"os": "ubuntu-22.04"},
                {"os": "macos-15"},
                {"os": "windows-latest"},
            ]

    plan.setdefault("scoped_network_required", False)

    is_manual_full = event == "workflow_dispatch" and full_platforms
    has_registered_platform_plan = "registered_affected_jobs" in plan
    if is_manual_full:
        if plan["scope"] != "docs":
            plan["platforms"] = ["ubuntu-22.04", "macos-15", "windows-latest"]
        plan["unverified_platforms"] = []
    elif macos_paused:
        macos_was_selected = "macos-15" in plan["platforms"]
        plan["platforms"] = [
            platform for platform in plan["platforms"] if platform != "macos-15"
        ]
        if macos_was_selected:
            plan["unverified_platforms"] = ["macos"]
        else:
            plan["unverified_platforms"] = []
    elif not has_registered_platform_plan:
        if plan["scope"] != "docs":
            plan["platforms"] = ["ubuntu-22.04", "macos-15", "windows-latest"]
        plan["unverified_platforms"] = []
    else:
        plan["unverified_platforms"] = []
    if event != "pull_request":
        plan["run_tui"] = True
        plan["run_release"] = True
        plan["native_mxc"] = True
        plan["scoped_network_required"] = True
    plan["matrix"] = [
        {"os": platform, "run_catalog": platform == "ubuntu-22.04"}
        for platform in plan["platforms"]
    ]
    plan["native_platform_matrix"] = plan["native_platforms"] or [
        {"os": "ubuntu-22.04"}
    ]
    if registry is not None:
        debug_lanes = registry["workflows"]["verify.yml"]["jobs"]["build-tui-debug"]["matrix_lanes"]
    else:
        debug_lanes = [
            {"os": "ubuntu-22.04", "run_catalog": True},
            {"os": "windows-latest", "run_catalog": False},
        ]
    plan["tui_debug_matrix"] = [lane for lane in debug_lanes if lane in plan["matrix"]]
    plan["native_platforms_required"] = bool(plan["native_platforms"])
    if registry is None:
        try:
            registry = load_registry(repo_root or Path.cwd())
        except (OSError, ValueError, KeyError, TypeError):
            registry = None
    for output_key, job_id in (
        ("platform_tests", "verify-platform-tests"),
        ("app_server", "verify-app-server"),
    ):
        if output_key not in plan:
            if registry is not None:
                lanes = registry["workflows"]["verify.yml"]["jobs"][job_id]["matrix_lanes"]
            else:
                lanes = [{"os": "ubuntu-22.04"}, {"os": "macos-15"}]
                for lane in lanes:
                    lane["run_catalog"] = lane["os"] == "ubuntu-22.04"
                if job_id == "verify-app-server":
                    lanes.append({"os": "windows-latest", "run_catalog": False})
            plan[output_key] = lanes
    plan["platform_tests_required"] = bool(plan["platform_tests"])
    plan["app_server_required"] = bool(plan["app_server"])
    plan.setdefault("model_catalog", True)
    plan.setdefault("integrity", True)
    plan["model_catalog_required"] = bool(plan["model_catalog"])
    plan["integrity_required"] = bool(plan["integrity"])
    plan["release_qualification"] = event == "workflow_dispatch" and full_platforms
    return plan


def workflow_contract(repo_root: Path) -> dict:
    """Validate complete workflow and job registration before selecting work."""
    return load_registry(repo_root)["workflows"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", required=True)
    parser.add_argument("--validate-contract", action="store_true")
    parser.add_argument("--base")
    parser.add_argument("--head")
    parser.add_argument("--draft", action="store_true")
    parser.add_argument("--full-platforms", action="store_true")
    parser.add_argument("--macos-paused", choices=("true", "false"), default="false")
    arguments = parser.parse_args(argv)
    entries = None
    if arguments.validate_contract:
        try:
            entries = workflow_contract(Path.cwd())
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
    plan = build_plan(
        event=arguments.event,
        draft=arguments.draft,
        base=arguments.base,
        head=arguments.head,
        full_platforms=arguments.full_platforms,
        macos_paused=arguments.macos_paused == "true",
    )
    if entries is not None:
        plan["workflow_contract"] = entries
    print(json.dumps(plan, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
