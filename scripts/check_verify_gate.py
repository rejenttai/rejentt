#!/usr/bin/env python3
"""Require the Verify aggregate to account for every registered job result."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_job_plan import _job_instances, load_registry


def _boolean(value: object, *, field: str) -> bool:
    if value == "true" or value is True:
        return True
    if value == "false" or value is False:
        return False
    raise ValueError(f"{field} must be the string true or false")


def expected_results(registry: dict, plan: dict, *, event: str,
                     manual_inputs: dict[str, bool]) -> dict[str, str]:
    """Derive expected job results from registered policy and planner impact."""
    if event not in {"pull_request", "push", "workflow_dispatch"}:
        raise ValueError("unsupported Verify event")
    if not isinstance(plan, dict):
        raise ValueError("Verify planner output is not an object")
    affected_value = plan.get("registered_affected_jobs")
    if event == "pull_request" and not isinstance(affected_value, list):
        raise ValueError("pull request plan lacks registered affected jobs")
    affected_value = affected_value or []
    if (not isinstance(affected_value, list)
            or any(not isinstance(item, str) for item in affected_value)
            or len(affected_value) != len(set(affected_value))):
        raise ValueError("registered affected job list is malformed")

    instances = _job_instances(registry)
    if not set(affected_value).issubset(instances):
        raise ValueError("planner reported an unregistered job")
    affected_bases = {
        instances[full_id]["base_id"] for full_id in affected_value
        if instances[full_id]["workflow"] == "verify.yml"
    }

    expected: dict[str, str] = {}
    jobs = registry["workflows"]["verify.yml"]["jobs"]
    for job_id, spec in jobs.items():
        if job_id == "verify":
            continue
        selection = spec["selection"]
        if selection == "always":
            state = "success"
        elif selection == "manual":
            input_name = spec.get("manual_input")
            if not isinstance(input_name, str) or input_name not in manual_inputs:
                raise ValueError(f"manual Verify authorization is unavailable for {job_id}")
            state = "success" if manual_inputs[input_name] else "skipped"
        elif selection == "impact":
            # Ordinary reusable checks must execute or validate existing
            # evidence even when their inputs are unaffected by the PR diff.
            selected = (
                spec.get("reusable", True) is not False
                or f"verify.yml::{job_id}" in affected_bases
                or event != "pull_request"
            )
            planner_output = spec.get("planner_output")
            if planner_output is not None and event == "pull_request":
                component_selected = _boolean(
                    plan.get(planner_output), field=planner_output
                )
                if spec.get("reusable", True) is not False and not component_selected:
                    raise ValueError(f"reusable Verify component was omitted: {job_id}")
                selected = selected and component_selected
            state = "success" if selected else "skipped"
        else:
            raise ValueError(f"Verify job has no aggregate gate policy: {job_id}")
        expected[job_id] = state
    return expected


def validate_needs(needs: dict, expected: dict[str, str]) -> list[str]:
    """Return all absent, malformed, failed or unexpected dependency results."""
    if not isinstance(needs, dict):
        return ["Verify needs payload is not an object"]
    issues = []
    if set(needs) != set(expected):
        issues.append(
            "Verify needs inventory mismatch: "
            f"missing={sorted(set(expected) - set(needs))}, "
            f"unknown={sorted(set(needs) - set(expected))}"
        )
    for job_id, expected_result in expected.items():
        entry = needs.get(job_id)
        actual = entry.get("result") if isinstance(entry, dict) else None
        if actual != expected_result:
            issues.append(
                f"{job_id} result was {actual!r}; expected {expected_result!r}"
            )
    return issues


def main() -> int:
    try:
        registry = load_registry(Path.cwd())
        plan = json.loads(os.environ["VERIFY_PLAN_JSON"])
        needs = json.loads(os.environ["VERIFY_NEEDS_JSON"])
        event = os.environ["VERIFY_EVENT"]
        requested = _boolean(os.environ["QUALIFY_MANAGED_CONNECT"],
                             field="qualify_managed_connect")
        expected = expected_results(
            registry, plan, event=event,
            manual_inputs={"qualify_managed_connect": requested},
        )
        issues = validate_needs(needs, expected)
        if issues:
            for issue in issues:
                print(f"::error::{issue}")
            return 1
    except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError) as error:
        print(f"::error::Verify gate could not validate the registered job plan: {error}")
        return 1
    print("Every registered Verify job has the planner-required result.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
