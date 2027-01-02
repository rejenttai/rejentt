#!/usr/bin/env python3
"""Shared, fail-closed workflow/job registry and incremental planning rules."""

from __future__ import annotations

import fnmatch
import hashlib
from itertools import product
import json
from pathlib import Path, PurePosixPath
import re
import subprocess


WORKFLOW_ENTRY_KEYS = {"owner", "tier", "selection", "jobs"}
OPTIONAL_WORKFLOW_ENTRY_KEYS = {"gate_job"}
JOB_ENTRY_KEYS = {
    "selection", "inputs", "depends_on", "inputs_from", "runner", "toolchain", "check_name",
}
OPTIONAL_JOB_ENTRY_KEYS = {
    "exclude_inputs", "manual_input", "max_age_hours", "matrix_lanes",
    "matrix_lane_inputs", "matrix_output", "planner_output", "reusable", "build_cache",
}


def _workflow_job_ids(path: Path) -> set[str]:
    """Read job IDs without a YAML dependency; reject syntax the reader cannot prove."""
    jobs: set[str] = set()
    in_jobs = False
    found_jobs = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if not in_jobs:
            if line == "jobs:":
                in_jobs = True
                found_jobs = True
            continue
        if line and not line[0].isspace():
            break
        if line.startswith("  ") and not line.startswith("   "):
            match = re.fullmatch(r"  ([A-Za-z0-9_-]+):", line)
            if match:
                jobs.add(match.group(1))
    if not found_jobs or not jobs:
        raise ValueError(f"workflow has no readable job inventory: {path.name}")
    return jobs


def _workflow_trigger_events(path: Path) -> set[str]:
    """Read top-level GitHub event names and reject an unreadable `on` block."""
    found_on = False
    events: set[str] = set()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not found_on:
            if line == "on:":
                found_on = True
            continue
        if line and not line[0].isspace():
            break
        if line.startswith("  ") and not line.startswith("   "):
            match = re.fullmatch(r"  ([A-Za-z0-9_-]+):", line)
            if match:
                events.add(match.group(1))
    if not found_on or not events:
        raise ValueError(f"workflow event inventory is unreadable: {Path(path).name}")
    return events


def _workflow_job_needs(path: Path, job_id: str) -> set[str]:
    """Read a simple scalar or inline-list `needs` field without guessing YAML."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    in_job = False
    found = None
    for line in lines:
        if line == f"  {job_id}:":
            in_job = True
            continue
        if in_job and line.startswith("  ") and not line.startswith("   "):
            break
        if not in_job:
            continue
        match = re.fullmatch(r"    needs:\s*(.*?)\s*", line)
        if match:
            value = match.group(1)
            if value.startswith("[") and value.endswith("]"):
                values = [item.strip() for item in value[1:-1].split(",") if item.strip()]
            elif re.fullmatch(r"[A-Za-z0-9_-]+", value):
                values = [value]
            else:
                raise ValueError(f"unsupported dependency syntax in {Path(path).name}::{job_id}")
            if len(values) != len(set(values)) or any(
                not re.fullmatch(r"[A-Za-z0-9_-]+", value) for value in values
            ):
                raise ValueError(f"invalid dependencies in {Path(path).name}::{job_id}")
            if found is not None:
                raise ValueError(f"duplicate needs field in {Path(path).name}::{job_id}")
            found = set(values)
    if not in_job:
        raise ValueError(f"job dependency block is unreadable: {Path(path).name}::{job_id}")
    return found or set()


def _validate_build_cache_contract(path: Path, workflow_name: str, job_id: str,
                                   expected_paths: list[str], matrix_expected: str) -> bool:
    """Reject build cache steps that bypass the shared input/environment key."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    start = next((index for index, line in enumerate(lines) if line == f"  {job_id}:"), None)
    if start is None:
        raise ValueError(f"job block is unreadable: {workflow_name}::{job_id}")
    end = next((
        index for index in range(start + 1, len(lines))
        if lines[index].startswith("  ") and not lines[index].startswith("    ")
    ), len(lines))
    block = lines[start:end]
    step_starts = [i for i, line in enumerate(block) if line.startswith("      - ")]
    step_blocks = [
        (start, step_starts[index + 1] if index + 1 < len(step_starts) else len(block))
        for index, start in enumerate(step_starts)
    ]
    cache_steps = [
        (start, end) for start, end in step_blocks
        if any(re.search(r"^\s+uses:\s+actions/cache(?:/(?:restore|save))?@", line)
               for line in block[start:end])
    ]
    if not cache_steps:
        return False
    key_actions = [
        (start, end) for start, end in step_blocks
        if any(line.strip() == "uses: ./.github/actions/ci-build-cache-key"
               for line in block[start:end])
    ]
    if len(key_actions) != 1:
        raise ValueError(
            f"Cargo cache bypasses the shared build fingerprint: {workflow_name}::{job_id}"
        )
    key_action, key_action_end = key_actions[0]
    key_action_block = block[key_action:key_action_end]
    if not any(line.strip() == "id: cargo-cache-key" for line in key_action_block):
        raise ValueError(
            f"Cargo cache key step is missing its stable id: {workflow_name}::{job_id}"
        )
    if (not any(line.strip() == f"workflow: {workflow_name}" for line in key_action_block)
            or not any(line.strip() == f"job: {job_id}" for line in key_action_block)
            or not any(line.strip() == f"matrix-json: {matrix_expected}" for line in key_action_block)):
        raise ValueError(
            f"Cargo cache key is registered to the wrong job or matrix: {workflow_name}::{job_id}"
        )
    for cache_start, cache_end in cache_steps:
        cache_block = block[cache_start:cache_end]
        if key_action > cache_start:
            raise ValueError(
                f"Cargo cache key is computed after cache restore: {workflow_name}::{job_id}"
            )
        if ("key: ${{ steps.cargo-cache-key.outputs.key }}" not in
                {line.strip() for line in cache_block}
                or any(line.strip().startswith("restore-keys:") for line in cache_block)):
            raise ValueError(
                f"Cargo cache bypasses the shared build fingerprint: {workflow_name}::{job_id}"
            )
        if not any("target" in line for line in cache_block):
            raise ValueError(
                f"shared Cargo cache has no build target path: {workflow_name}::{job_id}"
            )
        path_index = next((
            i for i, line in enumerate(cache_block) if line.strip() == "path: |"
        ), None)
        key_index = next((
            i for i, line in enumerate(cache_block) if line.strip().startswith("key:")
        ), None)
        cache_paths = [] if path_index is None or key_index is None else [
            line.strip() for line in cache_block[path_index + 1:key_index]
            if line.startswith("            ") and line.strip()
        ]
        if cache_paths != expected_paths:
            raise ValueError(
                f"Cargo cache paths disagree with the shared archive contract: "
                f"{workflow_name}::{job_id}"
            )
        if not any(
            "steps.cargo-cache-key.outputs.cacheable == 'true'" in line
            for line in cache_block
        ):
            raise ValueError(
                f"Cargo cache is enabled without a complete hosted key: {workflow_name}::{job_id}"
            )
    return True


def _job_has_cargo_build_command(path: Path, job_id: str) -> bool:
    """Detect direct build/test commands so a future job cannot omit cache policy."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    start = next((index for index, line in enumerate(lines) if line == f"  {job_id}:"), None)
    if start is None:
        raise ValueError(f"job block is unreadable: {Path(path).name}::{job_id}")
    end = next((
        index for index in range(start + 1, len(lines))
        if lines[index].startswith("  ") and not lines[index].startswith("    ")
    ), len(lines))
    block = "\n".join(lines[start:end])
    return bool(re.search(
        r"\bcargo\s+(?:build|test|check|run|install|bench|clippy|fmt|fetch|llvm-cov)\b"
        r"|scripts/(?:build-|qualify-native-linux-resources)",
        block,
    ))


def _workflow_job_runner(path: Path, job_id: str) -> str:
    """Read one scalar runner expression; reject ambiguous runner declarations."""
    in_job = False
    found = None
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line == f"  {job_id}:":
            in_job = True
            continue
        if in_job and line.startswith("  ") and not line.startswith("    "):
            break
        if not in_job:
            continue
        match = re.fullmatch(r"    runs-on:\s*(.*?)\s*", line)
        if match:
            if found is not None or not match.group(1):
                raise ValueError(f"duplicate or empty runner in {Path(path).name}::{job_id}")
            found = match.group(1)
    if not in_job or found is None:
        raise ValueError(f"job runner declaration is unreadable: {Path(path).name}::{job_id}")
    return found


def _workflow_job_name(path: Path, job_id: str) -> str | None:
    """Read an explicit job display name, rejecting duplicate declarations."""
    in_job = False
    found = None
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line == f"  {job_id}:":
            in_job = True
            continue
        if in_job and line.startswith("  ") and not line.startswith("    "):
            break
        if not in_job:
            continue
        match = re.fullmatch(r"    name:\s*(.*?)\s*", line)
        if match:
            value = match.group(1)
            if found is not None or not value:
                raise ValueError(f"duplicate or empty job name in {Path(path).name}::{job_id}")
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            found = value
    if not in_job:
        raise ValueError(f"job name block is unreadable: {Path(path).name}::{job_id}")
    return found


def _expected_check_name_template(path: Path, job_id: str, spec: dict) -> str:
    """Derive GitHub's check name from an explicit or default matrix job name."""
    explicit = _workflow_job_name(path, job_id)
    if explicit is not None:
        template = re.sub(
            r"\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}",
            r"{matrix.\1}",
            explicit,
        )
        if "${{" in template:
            raise ValueError(f"unsupported dynamic check identity in {Path(path).name}::{job_id}")
        return template
    lanes = spec.get("matrix_lanes")
    if not lanes:
        return job_id
    fields = list(lanes[0])
    suffix = ", ".join("{matrix." + field + "}" for field in fields)
    return f"{job_id} ({suffix})"


def _workflow_job_matrix(path: Path, job_id: str):
    """Read a supported static matrix or one dynamic matrix expression."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    start = next((index for index, line in enumerate(lines) if line == f"  {job_id}:"), None)
    if start is None:
        raise ValueError(f"job matrix declaration is unreadable: {Path(path).name}::{job_id}")
    end = next((
        index for index in range(start + 1, len(lines))
        if lines[index].startswith("  ") and not lines[index].startswith("    ")
    ), len(lines))
    strategy = next((
        index for index in range(start + 1, end) if lines[index] == "    strategy:"
    ), None)
    if strategy is None:
        return None
    strategy_end = next((
        index for index in range(strategy + 1, end)
        if lines[index].startswith("    ") and not lines[index].startswith("      ")
    ), end)
    matrix_index = next((
        index for index in range(strategy + 1, strategy_end)
        if re.fullmatch(r"      matrix:\s*.*", lines[index])
    ), None)
    if matrix_index is None:
        return None
    expression = lines[matrix_index].removeprefix("      matrix:").strip()
    if expression:
        return {"kind": "dynamic", "expression": expression}
    axes = {}
    for line in lines[matrix_index + 1:strategy_end]:
        if not line.startswith("        "):
            if line.strip() and not line.lstrip().startswith("#"):
                raise ValueError(f"unsupported matrix syntax in {Path(path).name}::{job_id}")
            continue
        match = re.fullmatch(r"        ([A-Za-z0-9_-]+):\s*\[([^]]*)\]\s*", line)
        if not match:
            raise ValueError(f"unsupported matrix syntax in {Path(path).name}::{job_id}")
        values = []
        for raw in match.group(2).split(","):
            value = raw.strip()
            if not value:
                continue
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            elif value not in {"true", "false"} and not re.fullmatch(r"[A-Za-z0-9._-]+", value):
                raise ValueError(f"unsupported matrix value in {Path(path).name}::{job_id}")
            elif value in {"true", "false"}:
                value = value == "true"
            values.append(value)
        if not values or match.group(1) in axes:
            raise ValueError(f"empty or duplicate matrix axis in {Path(path).name}::{job_id}")
        axes[match.group(1)] = values
    if not axes:
        raise ValueError(f"empty matrix in {Path(path).name}::{job_id}")
    return {"kind": "static", "axes": axes}


def _validate_matrix_contract(path: Path, workflow_name: str, job_id: str, spec: dict) -> None:
    full_id = f"{workflow_name}::{job_id}"
    actual = _workflow_job_matrix(path, job_id)
    lanes = spec.get("matrix_lanes")
    matrix_output = spec.get("matrix_output")
    if lanes is None:
        if actual is not None:
            raise ValueError(f"workflow matrix lanes are not registered for {full_id}")
        if matrix_output is not None:
            raise ValueError(f"matrix output requires registered lanes for {full_id}")
        return
    if actual is None:
        raise ValueError(f"registered matrix lanes have no workflow matrix for {full_id}")
    if actual["kind"] == "dynamic":
        if not isinstance(matrix_output, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", matrix_output):
            raise ValueError(f"dynamic matrix output is not registered for {full_id}")
        expected = f"${{{{ fromJSON(needs.plan-platforms.outputs.{matrix_output}) }}}}"
        if actual["expression"] != expected:
            raise ValueError(f"dynamic workflow matrix disagrees with registry for {full_id}")
        return
    if matrix_output is not None:
        raise ValueError(f"static matrix may not declare a dynamic output for {full_id}")
    axes = actual["axes"]
    fields = set(axes)
    if any(not isinstance(lane, dict) or set(lane) != fields for lane in lanes):
        raise ValueError(f"workflow matrix fields disagree with registry for {full_id}")
    actual_lanes = {
        tuple(sorted(zip(axes, values)))
        for values in product(*axes.values())
    }
    registered_lanes = {
        tuple(sorted(lane.items())) for lane in lanes
    }
    if actual_lanes != registered_lanes:
        raise ValueError(f"workflow matrix lanes disagree with registry for {full_id}")


def _workflow_evidence_job_ids(path: Path) -> set[str]:
    """Find job IDs that use the shared fail-closed evidence check action."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    found: set[str] = set()
    for index, line in enumerate(lines):
        if line.strip() != "uses: ./.github/actions/ci-evidence-check":
            continue
        for candidate in lines[index + 1:]:
            if (candidate.startswith("      - name: ")
                    or candidate.startswith("  ") and not candidate.startswith("    ")):
                break
            match = re.fullmatch(r"\s+job:\s*([A-Za-z0-9_-]+)\s*", candidate)
            if match:
                found.add(match.group(1))
                break
    return found


def _safe_input_glob(pattern: object) -> bool:
    if not isinstance(pattern, str) or not pattern or pattern.startswith("/") or "\\" in pattern:
        return False
    parts = PurePosixPath(pattern).parts
    return bool(parts) and all(part not in ("", ".", "..") for part in parts)


def _all_job_ids(workflows: dict) -> set[str]:
    return {
        f"{workflow_name}::{job_id}"
        for workflow_name, workflow in workflows.items()
        for job_id in workflow["jobs"]
    }


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate CI registry key: {key}")
        result[key] = value
    return result


def _validate_dependency_graph(workflows: dict) -> None:
    full_ids = _all_job_ids(workflows)
    edges: dict[str, set[str]] = {}
    for workflow_name, workflow in workflows.items():
        for job_id, spec in workflow["jobs"].items():
            full_id = f"{workflow_name}::{job_id}"
            dependencies = set()
            for dependency in spec["depends_on"]:
                if not isinstance(dependency, str) or not dependency:
                    raise ValueError(f"invalid dependency for {full_id}")
                target = dependency if "::" in dependency else f"{workflow_name}::{dependency}"
                if target not in full_ids:
                    raise ValueError(f"unknown dependency {dependency!r} for {full_id}")
                dependencies.add(target)
            edges[full_id] = dependencies

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(job: str) -> None:
        if job in visiting:
            raise ValueError(f"dependency cycle at {job}")
        if job in visited:
            return
        visiting.add(job)
        for dependency in edges[job]:
            visit(dependency)
        visiting.remove(job)
        visited.add(job)

    for job in sorted(edges):
        visit(job)


def load_registry(repo_root: Path) -> dict:
    """Validate complete workflow and job registration before any selection."""
    root = Path(repo_root)
    manifest_path = root / ".github/ci-workflows.json"
    manifest = json.loads(
        manifest_path.read_text(encoding="utf-8"), object_pairs_hook=_unique_json_object
    )
    if set(manifest) != {
        "version", "shared_inputs", "build_inputs", "build_cache_paths",
        "non_verification_inputs", "workflows",
    }:
        raise ValueError("CI registry has unknown or missing top-level contract fields")
    if manifest.get("version") != 2 or not isinstance(manifest.get("workflows"), dict):
        raise ValueError("invalid CI workflow/job registry")
    shared = manifest.get("shared_inputs")
    if not isinstance(shared, list) or not shared or any(not _safe_input_glob(item) for item in shared):
        raise ValueError("invalid shared CI input declarations")
    build_inputs = manifest.get("build_inputs")
    if (not isinstance(build_inputs, list) or not build_inputs
            or any(not _safe_input_glob(item) for item in build_inputs)):
        raise ValueError("invalid shared build input declarations")
    build_cache_paths = manifest.get("build_cache_paths")
    if (not isinstance(build_cache_paths, list) or not build_cache_paths
            or any(not isinstance(item, str) or not item for item in build_cache_paths)
            or len(build_cache_paths) != len(set(build_cache_paths))):
        raise ValueError("invalid shared build cache path declarations")
    for cache_path in build_cache_paths:
        if cache_path.startswith("${{ runner.temp }}/"):
            relative = cache_path.removeprefix("${{ runner.temp }}/")
        elif cache_path.startswith("~/.cargo/"):
            relative = cache_path.removeprefix("~/")
        else:
            relative = cache_path
        parts = relative.split("/")
        if (cache_path.startswith("/") or "\\" in cache_path
                or any(char in cache_path for char in "*?[]")
                or "${{" in relative or "}}" in relative
                or not parts or any(part in {"", ".", ".."} for part in parts)):
            raise ValueError("unsafe shared build cache path declaration")
    non_verification = manifest.get("non_verification_inputs", [])
    if (not isinstance(non_verification, list)
            or any(not _safe_input_glob(item) for item in non_verification)):
        raise ValueError("invalid explicitly non-verification input declarations")

    workflows = manifest["workflows"]
    workflow_directory = root / ".github/workflows"
    actual_workflows = {
        path.name for path in workflow_directory.iterdir()
        if path.is_file() and path.suffix in {".yml", ".yaml"}
    }
    if actual_workflows != set(workflows):
        raise ValueError(
            f"unregistered/missing workflows: {sorted(actual_workflows ^ set(workflows))}"
        )

    for workflow_name, workflow in workflows.items():
        if (not isinstance(workflow, dict)
                or not WORKFLOW_ENTRY_KEYS.issubset(workflow)
                or set(workflow) - (WORKFLOW_ENTRY_KEYS | OPTIONAL_WORKFLOW_ENTRY_KEYS)):
            raise ValueError(f"invalid contract entry for {workflow_name}")
        if not isinstance(workflow["owner"], str) or not workflow["owner"].strip():
            raise ValueError(f"missing workflow owner: {workflow_name}")
        tier = workflow["tier"]
        selection = workflow["selection"]
        allowed_workflow_selection = {
            "verification": {"platforms", "always", "existing-trigger"},
            "operational": {"existing-trigger"},
            "explicit": {"existing-trigger"},
        }
        if tier not in allowed_workflow_selection or selection not in allowed_workflow_selection[tier]:
            raise ValueError(f"invalid workflow selection: {workflow_name}")

        jobs = workflow["jobs"]
        if not isinstance(jobs, dict):
            raise ValueError(f"missing job registry: {workflow_name}")
        actual_jobs = _workflow_job_ids(workflow_directory / workflow_name)
        if actual_jobs != set(jobs):
            raise ValueError(
                f"unregistered/missing jobs in {workflow_name}: {sorted(actual_jobs ^ set(jobs))}"
            )
        if tier == "verification":
            required_events = {"pull_request", "push"}
            actual_events = _workflow_trigger_events(workflow_directory / workflow_name)
            if not required_events.issubset(actual_events):
                raise ValueError(
                    f"automatic verification workflow must trigger on PRs and pushes: "
                    f"{workflow_name} missing {sorted(required_events - actual_events)}"
                )
        gate_job = workflow.get("gate_job")
        if len(jobs) > 1 and gate_job is None:
            raise ValueError(
                f"multi-job workflow requires a registered aggregate gate: {workflow_name}"
            )
        if gate_job is not None:
            if not isinstance(gate_job, str) or gate_job not in jobs:
                raise ValueError(f"unknown aggregate gate job in {workflow_name}")
        for job_id, spec in jobs.items():
            full_id = f"{workflow_name}::{job_id}"
            if not isinstance(spec, dict) or not JOB_ENTRY_KEYS.issubset(spec):
                raise ValueError(f"invalid job contract for {full_id}")
            if set(spec) - (JOB_ENTRY_KEYS | OPTIONAL_JOB_ENTRY_KEYS):
                raise ValueError(f"unknown job contract field for {full_id}")
            if not isinstance(spec["inputs"], list) or not spec["inputs"]:
                raise ValueError(f"missing input declaration for {full_id}")
            if any(not _safe_input_glob(pattern) for pattern in spec["inputs"]):
                raise ValueError(f"invalid input declaration for {full_id}")
            excluded_inputs = spec.get("exclude_inputs", [])
            if (not isinstance(excluded_inputs, list)
                    or any(not _safe_input_glob(pattern) for pattern in excluded_inputs)):
                raise ValueError(f"invalid excluded input declaration for {full_id}")
            if spec["selection"] not in {"always", "impact", "manual", "existing-trigger"}:
                raise ValueError(f"invalid job selection for {full_id}")
            if workflow_name == "verify.yml" and spec["selection"] == "manual" and (
                not isinstance(spec.get("manual_input"), str)
                or not re.fullmatch(r"[A-Za-z0-9_-]+", spec["manual_input"])
            ):
                raise ValueError(f"manual Verify job must register its authorization input: {full_id}")
            if workflow_name == "verify.yml" and spec["selection"] not in {
                "always", "impact", "manual",
            }:
                raise ValueError(f"Verify job has no supported aggregate gate policy: {full_id}")
            if tier == "operational" and spec["selection"] != "existing-trigger":
                raise ValueError(f"operational job may not be automatically selected: {full_id}")
            if tier == "explicit" and spec["selection"] not in {"manual", "existing-trigger"}:
                raise ValueError(f"explicit job may not be automatically selected: {full_id}")
            if not isinstance(spec["depends_on"], list):
                raise ValueError(f"invalid job dependencies for {full_id}")
            if not isinstance(spec["inputs_from"], list):
                raise ValueError(f"invalid job input dependencies for {full_id}")
            if not set(spec["inputs_from"]).issubset(set(spec["depends_on"])):
                raise ValueError(f"job input dependencies must be declared in depends_on for {full_id}")
            for field in ("runner", "toolchain"):
                if not isinstance(spec[field], str) or not spec[field].strip():
                    raise ValueError(f"missing {field} declaration for {full_id}")
            if not isinstance(spec["check_name"], str) or not spec["check_name"].strip():
                raise ValueError(f"missing stable check identity for {full_id}")
            if "max_age_hours" in spec and (
                not isinstance(spec["max_age_hours"], int) or spec["max_age_hours"] < 1
            ):
                raise ValueError(f"invalid evidence freshness for {full_id}")
            if "reusable" in spec and type(spec["reusable"]) is not bool:
                raise ValueError(f"invalid evidence reuse policy for {full_id}")
            build_cache_policy = spec.get("build_cache")
            if build_cache_policy not in {"none", "shared", "fresh"}:
                raise ValueError(f"missing or invalid build cache policy for {full_id}")
            if "planner_output" in spec and (
                workflow_name != "verify.yml"
                or spec["selection"] != "impact"
                or not isinstance(spec["planner_output"], str)
                or spec["planner_output"] not in {"run_tui", "run_release"}
            ):
                raise ValueError(f"invalid planner-selected Verify component for {full_id}")
            if "matrix_lanes" in spec:
                lanes = spec["matrix_lanes"]
                if (not isinstance(lanes, list) or not lanes
                        or any(not isinstance(lane, dict) or not lane for lane in lanes)
                        or len({json.dumps(lane, sort_keys=True) for lane in lanes}) != len(lanes)):
                    raise ValueError(f"invalid matrix lane registration for {full_id}")
                try:
                    lane_check_names = [_expand_check_name(spec["check_name"], lane) for lane in lanes]
                except ValueError as exc:
                    raise ValueError(f"invalid matrix check identity for {full_id}") from exc
                if len(set(lane_check_names)) != len(lane_check_names):
                    raise ValueError(f"matrix lanes collide on check identity for {full_id}")
            if "matrix_lane_inputs" in spec:
                overrides = spec["matrix_lane_inputs"]
                if not isinstance(overrides, dict) or "matrix_lanes" not in spec:
                    raise ValueError(f"matrix lane inputs require registered lanes for {full_id}")
                lane_keys = {
                    _matrix_suffix(lane)[1:-1] for lane in spec["matrix_lanes"]
                }
                if any(not isinstance(key, str) or key not in lane_keys for key in overrides):
                    raise ValueError(f"unknown matrix lane input override for {full_id}")
                for key, override in overrides.items():
                    if not isinstance(override, dict) or set(override) - {"include", "exclude", "omit_inputs_from"}:
                        raise ValueError(f"invalid matrix lane input override for {full_id}[{key}]")
                    for field in ("include", "exclude"):
                        patterns = override.get(field, [])
                        if (not isinstance(patterns, list)
                                or any(not _safe_input_glob(pattern) for pattern in patterns)):
                            raise ValueError(f"invalid {field} inputs for {full_id}[{key}]")
                    omit = override.get("omit_inputs_from", [])
                    if (not isinstance(omit, list) or any(not isinstance(value, str) for value in omit)
                            or len(omit) != len(set(omit)) or not set(omit).issubset(spec["inputs_from"])):
                        raise ValueError(f"invalid omitted lane inputs for {full_id}[{key}]")
            if "matrix_output" in spec and not isinstance(spec["matrix_output"], str):
                raise ValueError(f"invalid dynamic matrix output for {full_id}")
            _validate_matrix_contract(workflow_directory / workflow_name, workflow_name, job_id, spec)
            if spec["selection"] == "impact":
                try:
                    expected_check_name = _expected_check_name_template(
                        workflow_directory / workflow_name, job_id, spec,
                    )
                except ValueError as exc:
                    raise ValueError(f"invalid reusable check identity for {full_id}") from exc
                if spec["check_name"] != expected_check_name:
                    raise ValueError(
                        f"registered check identity disagrees with workflow job name for {full_id}: "
                        f"expected {expected_check_name!r}"
                    )
            actual_runner = _workflow_job_runner(workflow_directory / workflow_name, job_id)
            registered_runner = spec["runner"]
            if registered_runner.startswith("matrix:"):
                expected_runners = registered_runner.removeprefix("matrix:").split(",")
                lanes = spec.get("matrix_lanes")
                lane_runners = [lane.get("os") for lane in lanes or []]
                if (actual_runner != "${{ matrix.os }}"
                        or any(not isinstance(value, str) or not value for value in expected_runners)
                        or len(expected_runners) != len(set(expected_runners))
                        or set(lane_runners) != set(expected_runners)):
                    raise ValueError(f"invalid matrix runner registration for {full_id}")
            elif actual_runner != registered_runner:
                raise ValueError(
                    f"workflow runner disagrees with registry for {full_id}: "
                    f"workflow={actual_runner!r}, registry={registered_runner!r}"
                )
            has_build_cache = _validate_build_cache_contract(
                workflow_directory / workflow_name, workflow_name, job_id, build_cache_paths,
                "${{ toJSON(matrix) }}" if spec.get("matrix_lanes") else "'{}'",
            )
            if (build_cache_policy == "shared") != has_build_cache:
                raise ValueError(
                    f"build cache policy disagrees with workflow for {full_id}"
                )
            if (build_cache_policy == "none"
                    and _job_has_cargo_build_command(workflow_directory / workflow_name, job_id)):
                raise ValueError(
                    f"Cargo build job must declare shared or fresh cache policy: {full_id}"
                )
    _validate_dependency_graph(workflows)
    for workflow_name, workflow in workflows.items():
        gate_job = workflow.get("gate_job")
        gate_selections = {
            "verification": {"always"},
            "operational": {"existing-trigger"},
            "explicit": {"manual", "existing-trigger"},
        }
        if gate_job is not None and (
            workflow["jobs"][gate_job]["selection"] not in gate_selections[workflow["tier"]]
            or set(workflow["jobs"][gate_job]["depends_on"])
            != set(workflow["jobs"]) - {gate_job}
        ):
            raise ValueError(
                f"aggregate gate must preserve its workflow trigger and depend on every sibling job: "
                f"{workflow_name}::{gate_job}"
            )
    evidence_jobs_by_workflow = {
        workflow_name: _workflow_evidence_job_ids(workflow_directory / workflow_name)
        for workflow_name in workflows
    }
    for workflow_name, workflow in workflows.items():
        for job_id, spec in workflow["jobs"].items():
            declared_needs = _workflow_job_needs(workflow_directory / workflow_name, job_id)
            if declared_needs != set(spec["depends_on"]):
                raise ValueError(
                    f"workflow needs disagree with registered dependencies for "
                    f"{workflow_name}::{job_id}: "
                    f"missing={sorted(set(spec['depends_on']) - declared_needs)}, "
                    f"unregistered={sorted(declared_needs - set(spec['depends_on']))}"
                )
            if (workflow["tier"] == "verification" and spec["selection"] == "impact"
                    and spec.get("reusable", True) is not False
                    and job_id not in evidence_jobs_by_workflow[workflow_name]):
                raise ValueError(
                    f"reusable verification job lacks the shared evidence check: "
                    f"{workflow_name}::{job_id}"
                )
    if workflows.get("verify.yml", {}).get("selection") != "platforms":
        raise ValueError("the existing Verify impact gate must remain registered")
    verify_jobs = workflows["verify.yml"]["jobs"]
    gate_needs = _workflow_job_needs(workflow_directory / "verify.yml", "verify")
    expected_needs = set(verify_jobs) - {"verify"}
    if gate_needs != expected_needs:
        raise ValueError(
            "Verify aggregate needs must cover every registered Verify job: "
            f"missing={sorted(expected_needs - gate_needs)}, "
            f"unknown={sorted(gate_needs - expected_needs)}"
        )
    return manifest


def input_matches(pattern: str, path: str) -> bool:
    """Match one declared repo-relative input glob against a changed path."""
    return fnmatch.fnmatchcase(path, pattern)


def changed_paths_for_event(repo_root: Path, event: str, payload: dict) -> tuple[list[str], bool, str]:
    """Read exact merge/push changes; incomplete Git evidence requests full work."""
    root = Path(repo_root)
    if event == "pull_request":
        pull_request = payload.get("pull_request") if isinstance(payload, dict) else None
        base_info = (pull_request or {}).get("base") if isinstance(pull_request, dict) else None
        head_info = (pull_request or {}).get("head") if isinstance(pull_request, dict) else None
        base = base_info.get("sha") if isinstance(base_info, dict) else None
        head = head_info.get("sha") if isinstance(head_info, dict) else None
        if not isinstance(base, str) or not re.fullmatch(r"[0-9a-f]{40}", base):
            return [], True, "pull-request base revision unavailable"
        if not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{40}", head):
            return [], True, "pull-request head revision unavailable"
        try:
            parents = subprocess.check_output(
                ["git", "rev-list", "--parents", "-n", "1", "HEAD"],
                cwd=root, stderr=subprocess.DEVNULL,
            ).decode("ascii").split()
            if parents[1:] != [base, head]:
                return [], True, "checkout is not the exact pull-request merge"
            left = base
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
            return [], True, "exact pull-request merge parents unavailable"
    elif event == "push":
        before = payload.get("before") if isinstance(payload, dict) else None
        after = payload.get("after") if isinstance(payload, dict) else None
        if (not isinstance(before, str) or not re.fullmatch(r"[0-9a-f]{40}", before)
                or not isinstance(after, str) or not re.fullmatch(r"[0-9a-f]{40}", after)):
            return [], True, "push revisions unavailable"
        try:
            actual = subprocess.check_output(
                ["git", "rev-parse", "--verify", "HEAD"], cwd=root,
                stderr=subprocess.DEVNULL,
            ).decode("ascii").strip()
            if actual != after:
                return [], True, "checkout does not match pushed revision"
        except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
            return [], True, "pushed revision unavailable"
        left = before
    else:
        return [], True, "event has no automatic change base"

    try:
        raw = subprocess.check_output(
            ["git", "diff", "--name-status", "-z", "--find-renames", left, "HEAD"],
            cwd=root, stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return [], True, "changed path diff unavailable"
    tokens = raw.split(b"\0")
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
                return [], True, "unsupported Git change status"
            items = tokens[index:index + count]
            if len(items) != count:
                return [], True, "incomplete Git change record"
            decoded = [item.decode("utf-8") for item in items]
            if any(not _safe_input_glob(path) or any(char in path for char in "*?[]")
                   for path in decoded):
                return [], True, "unsafe changed repository path"
            paths.extend(decoded)
            index += count
    except UnicodeDecodeError:
        return [], True, "changed path is not valid UTF-8"
    return paths, False, "exact event diff"


def input_digest(job_id: str, *, files: dict[str, str], runner: str,
                 toolchain: str, matrix: dict | None = None,
                 dependencies: dict[str, str] | None = None) -> str:
    """Hash the declared file blobs and exact execution contract canonically."""
    body = {
        "schema": 1,
        "job": job_id,
        "files": [[path, files[path]] for path in sorted(files)],
        "runner": runner,
        "toolchain": toolchain,
        "matrix": matrix or {},
        "dependencies": dependencies or {},
    }
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def tracked_tree_files(repo_root: Path, revision: str = "HEAD") -> dict[str, str]:
    """Return exact Git tree object identities without following repository symlinks."""
    output = subprocess.check_output(
        ["git", "ls-tree", "-r", "-z", "--full-tree", revision],
        cwd=repo_root,
        stderr=subprocess.DEVNULL,
    )
    result: dict[str, str] = {}
    for record in output.split(b"\0"):
        if not record:
            continue
        metadata, raw_path = record.split(b"\t", 1)
        mode, kind, object_id = metadata.decode("ascii").split()
        path = raw_path.decode("utf-8")
        result[path] = f"{mode}:{kind}:{object_id}"
    return result


def build_inputs_fingerprint(repo_root: Path, registry: dict, *, revision: str = "HEAD") -> str:
    """Hash every registered source that can affect a reusable Cargo target cache."""
    patterns = registry.get("build_inputs")
    if not isinstance(patterns, list) or not patterns:
        raise ValueError("shared build inputs are unavailable")
    excluded = registry.get("non_verification_inputs", [])
    tree = tracked_tree_files(repo_root, revision)
    files = {
        path: object_id
        for path, object_id in tree.items()
        if (any(input_matches(pattern, path) for pattern in patterns)
            and not any(input_matches(pattern, path) for pattern in excluded))
    }
    if not files:
        raise ValueError("shared build input set matched no tracked files")
    body = {
        "schema": 1,
        "patterns": sorted(patterns),
        "files": [[path, files[path]] for path in sorted(files)],
    }
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _matrix_suffix(matrix: dict | None) -> str:
    if not matrix:
        return ""
    parts = [f"{key}={_matrix_value(matrix[key])}" for key in sorted(matrix)]
    return "[" + ",".join(parts) + "]"


def _matrix_value(value: object) -> str:
    return str(value).lower() if type(value) is bool else str(value)


def _job_instances(registry: dict) -> dict[str, dict]:
    """Expand registered matrix jobs to stable independently evidenced lanes."""
    bases: dict[str, dict] = {}
    instances: dict[str, dict] = {}
    base_instances: dict[str, list[str]] = {}
    for workflow_name, workflow in registry["workflows"].items():
        for job_id, spec in workflow["jobs"].items():
            base_id = f"{workflow_name}::{job_id}"
            bases[base_id] = {"workflow": workflow_name, "id": job_id,
                              "tier": workflow["tier"], "spec": spec}
            lanes = spec.get("matrix_lanes", [None])
            instance_ids = []
            for lane in lanes:
                full_id = base_id + _matrix_suffix(lane)
                lane_key = _matrix_suffix(lane).strip("[]") if lane is not None else ""
                lane_inputs = spec.get("matrix_lane_inputs", {}).get(lane_key, {})
                instance_ids.append(full_id)
                instances[full_id] = {**bases[base_id], "base_id": base_id,
                                      "matrix": lane, "dependencies": set(),
                                      "omit_inputs_from": lane_inputs.get("omit_inputs_from", []),
                                      "effective_inputs": [
                                          *spec["inputs"], *lane_inputs.get("include", []),
                                      ],
                                      "excluded_inputs": [
                                          *spec.get("exclude_inputs", []),
                                          *lane_inputs.get("exclude", []),
                                      ]}
            base_instances[base_id] = instance_ids

    for full_id, job in instances.items():
        for dependency in job["spec"]["depends_on"]:
            target_base = dependency if "::" in dependency else f"{job['workflow']}::{dependency}"
            targets = base_instances[target_base]
            matching_lane = [
                target for target in targets
                if instances[target]["matrix"] == job["matrix"] and job["matrix"] is not None
            ]
            job["dependencies"].update(matching_lane or targets)
        job["input_dependencies"] = set()
        for dependency in job["spec"]["inputs_from"]:
            target_base = dependency if "::" in dependency else f"{job['workflow']}::{dependency}"
            targets = base_instances[target_base]
            matching_lane = [
                target for target in targets
                if instances[target]["matrix"] == job["matrix"] and job["matrix"] is not None
            ]
            if dependency in job["omit_inputs_from"]:
                if matching_lane or any(
                    not isinstance(instances[target]["matrix"], dict)
                    or set(instances[target]["matrix"]) != set(job["matrix"] or {})
                    for target in targets
                ):
                    raise ValueError(f"cannot omit an applicable producer lane for {full_id}")
                continue
            job["input_dependencies"].update(matching_lane or targets)
    return instances


def fingerprint_jobs(repo_root: Path, registry: dict, *, revision: str = "HEAD",
                     matrix_by_job: dict[str, dict] | None = None,
                     authenticated_tree: dict[str, str] | None = None) -> dict[str, str]:
    """Build declared-input fingerprints from local Git or an authenticated origin tree."""
    matrix_by_job = matrix_by_job or {}
    tree = tracked_tree_files(repo_root, revision) if authenticated_tree is None else authenticated_tree
    jobs = _job_instances(registry)
    non_verification = registry.get("non_verification_inputs", [])

    fingerprints: dict[str, str] = {}
    remaining = set(jobs)
    while remaining:
        ready = sorted(
            job_id for job_id in remaining
            if jobs[job_id]["input_dependencies"].issubset(fingerprints)
        )
        if not ready:
            raise ValueError("dependency cycle while fingerprinting registered jobs")
        for full_id in ready:
            job = jobs[full_id]
            spec = job["spec"]
            shared = registry["shared_inputs"]
            specific = job["effective_inputs"]
            excluded = job["excluded_inputs"]
            files = {
                path: object_id
                for path, object_id in tree.items()
                if (not any(input_matches(pattern, path) for pattern in non_verification)
                    and (any(input_matches(pattern, path) for pattern in shared)
                        or (any(input_matches(pattern, path) for pattern in specific)
                            and not any(input_matches(pattern, path) for pattern in excluded))))
            }
            dependency_fingerprints = {
                dependency: fingerprints[dependency]
                for dependency in sorted(job["input_dependencies"])
            }
            fingerprints[full_id] = input_digest(
                full_id,
                files=files,
                runner=spec["runner"],
                toolchain=spec["toolchain"],
                matrix=matrix_by_job.get(full_id, job["matrix"]),
                dependencies=dependency_fingerprints,
            )
            remaining.remove(full_id)
    return fingerprints


def plan_jobs(registry: dict, changed_paths: list[str], *,
              evidence: dict[str, dict] | None = None,
              fingerprints: dict[str, str] | None = None,
              selected_workflows: set[str] | None = None,
              selected_lanes: dict[str, set[str]] | None = None,
              planner_outputs: dict[str, bool] | None = None,
              fallback: bool = False) -> dict:
    """Select affected jobs, close dependencies, and require valid evidence otherwise."""
    evidence = evidence or {}
    fingerprints = fingerprints or {}
    selected_workflows = selected_workflows or set(registry["workflows"])
    selected_lanes = selected_lanes or {}
    planner_outputs = planner_outputs or {}
    if (not isinstance(planner_outputs, dict)
            or any(key not in {"run_tui", "run_release"} or type(value) is not bool
                   for key, value in planner_outputs.items())):
        raise ValueError("invalid Verify planner component outputs")
    jobs = _job_instances(registry)

    changed = set(changed_paths)
    non_verification = registry.get("non_verification_inputs", [])
    explicitly_unaffected = {
        path for path in changed
        if any(input_matches(pattern, path) for pattern in non_verification)
    }
    verification_changes = changed - explicitly_unaffected
    covered: set[str] = set()
    directly_affected: set[str] = set()
    for full_id, job in jobs.items():
        if job["tier"] != "verification":
            continue
        shared = registry["shared_inputs"]
        specific = job["effective_inputs"]
        excluded = job["excluded_inputs"]
        matches = {
            path for path in verification_changes
            if (any(input_matches(pattern, path) for pattern in shared)
                or (any(input_matches(pattern, path) for pattern in specific)
                    and not any(input_matches(pattern, path) for pattern in excluded)))
        }
        covered.update(matches)
        if matches and job["spec"]["selection"] in {"impact", "always"}:
            directly_affected.add(full_id)

    unknown_paths = changed - covered - explicitly_unaffected
    conservative = fallback or bool(unknown_paths)
    if conservative:
        directly_affected = {
            full_id for full_id, job in jobs.items()
            if job["tier"] == "verification"
            and job["spec"]["selection"] in {"impact", "always"}
        }

    # Impact flows from a producer to its dependent jobs. A downstream-only
    # change may still restore and reuse an unchanged producer artifact.
    affected = set(directly_affected)
    dependents: dict[str, set[str]] = {job_id: set() for job_id in jobs}
    for job_id, job in jobs.items():
        for dependency in job["dependencies"]:
            dependents[dependency].add(job_id)
    pending = list(directly_affected)
    while pending:
        current = pending.pop()
        for dependent in dependents[current]:
            if (dependent not in affected
                    and jobs[dependent]["tier"] == "verification"
                    and jobs[dependent]["spec"]["selection"] in {"impact", "always"}):
                affected.add(dependent)
                pending.append(dependent)

    # Evaluate dependencies before dependents. Existing evidence is only a
    # candidate; the runtime evidence adapter must authenticate its run/job.
    states: dict[str, dict] = {}
    remaining = set(jobs)
    while remaining:
        ready = sorted(
            job_id for job_id in remaining
            if jobs[job_id]["dependencies"].issubset(states)
        )
        if not ready:
            raise ValueError("dependency cycle in validated CI registry")
        for full_id in ready:
            job = jobs[full_id]
            spec = job["spec"]
            workflow_selected = job["workflow"] in selected_workflows
            lane_identity = _matrix_suffix(job["matrix"]).strip("[]")
            lane_selected = (
                job["matrix"] is None
                or full_id not in selected_lanes
                and job["base_id"] not in selected_lanes
                or lane_identity in selected_lanes.get(full_id, set())
                or lane_identity in selected_lanes.get(job["base_id"], set())
            )
            auto = job["tier"] == "verification" and spec["selection"] in {"impact", "always"}
            old = evidence.get(full_id)
            fingerprint = fingerprints.get(full_id)
            planner_output = spec.get("planner_output")
            dependencies_ready = all(
                states[dependency]["state"] in {"reused", "unaffected"}
                for dependency in job["input_dependencies"]
            )
            if not workflow_selected or not lane_selected:
                state, reason = "not-applicable", "workflow trigger did not select this workflow"
            elif job["tier"] != "verification" or spec["selection"] in {"manual", "existing-trigger"}:
                state, reason = "not-applicable", "preserved explicit or operational trigger"
            elif (planner_output in planner_outputs
                  and planner_outputs[planner_output] is False):
                state, reason = "skipped", f"registered planner output {planner_output} disabled this component"
            elif spec["selection"] == "always":
                state, reason = "execute", "registered planner or aggregate gate"
            elif conservative:
                state, reason = "execute", "unknown or incomplete inputs require full verification"
            elif spec.get("reusable", True) is False:
                if full_id in affected or not dependencies_ready:
                    state, reason = "execute", "dynamic native host evidence is reacquired for affected inputs or unavailable prerequisites"
                else:
                    state, reason = "unaffected", "dynamic native host evidence is reacquired only when its inputs are in scope"
            elif not dependencies_ready:
                state, reason = "execute", (
                    "required dependency evidence is not reusable after input impact"
                    if full_id in affected else "required dependency evidence is not reusable"
                )
            elif not old:
                state, reason = "execute", (
                    "direct or transitive input impact; previous evidence unavailable"
                    if full_id in affected else "previous valid evidence unavailable"
                )
            elif not fingerprint or old.get("input_fingerprint") != fingerprint:
                state, reason = "execute", (
                    "direct or transitive input impact; evidence fingerprint is missing or stale"
                    if full_id in affected else "evidence fingerprint is missing or stale"
                )
            elif old.get("state") != "success" or old.get("trusted") is not True:
                state, reason = "execute", "evidence is incomplete or untrusted"
            elif old.get("compatible") is not True:
                state, reason = "execute", "runner or evidence compatibility is unavailable"
            else:
                state, reason = "reused", "compatible authenticated evidence"
            states[full_id] = {"state": state, "reason": reason,
                               "input_fingerprint": fingerprint,
                               "matrix": job["matrix"],
                               "check_name": spec["check_name"] if job["matrix"] is None else _expand_check_name(spec["check_name"], job["matrix"])}
            remaining.remove(full_id)

    return {
        "schema": 1,
        "fallback": conservative,
        "unknown_paths": sorted(unknown_paths),
        "affected_jobs": sorted(affected),
        "jobs": states,
    }


def _expand_check_name(template: str, matrix: dict) -> str:
    result = template
    for key, value in matrix.items():
        result = result.replace("{matrix." + key + "}", _matrix_value(value))
    if "{matrix." in result:
        raise ValueError("unresolved matrix placeholder in registered check identity")
    return result
