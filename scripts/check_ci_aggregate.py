#!/usr/bin/env python3
"""Fail closed unless every registered aggregate dependency succeeded."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_job_plan import load_registry


def validate_needs(registry: dict, workflow_name: str, gate_job: str,
                   needs: object) -> list[str]:
    """Require exact registration coverage and success for every gate dependency."""
    workflow = registry["workflows"].get(workflow_name)
    if not isinstance(workflow, dict) or workflow.get("gate_job") != gate_job:
        return [f"{workflow_name}::{gate_job} is not the registered aggregate gate"]
    expected = set(workflow["jobs"][gate_job]["depends_on"])
    if not isinstance(needs, dict):
        return ["aggregate needs payload is not an object"]
    issues = []
    if set(needs) != expected:
        issues.append(
            "aggregate dependency inventory mismatch: "
            f"missing={sorted(expected - set(needs))}, "
            f"unknown={sorted(set(needs) - expected)}"
        )
    for job_id in sorted(expected):
        entry = needs.get(job_id)
        result = entry.get("result") if isinstance(entry, dict) else None
        if result != "success":
            issues.append(f"{job_id} result was {result!r}; expected 'success'")
    return issues


def main() -> int:
    try:
        registry = load_registry(Path.cwd())
        workflow = os.environ["CI_AGGREGATE_WORKFLOW"]
        gate = os.environ["CI_AGGREGATE_JOB"]
        needs = json.loads(os.environ["CI_AGGREGATE_NEEDS_JSON"])
        issues = validate_needs(registry, workflow, gate, needs)
        if issues:
            for issue in issues:
                print(f"::error::{issue}")
            return 1
    except (KeyError, OSError, TypeError, ValueError, json.JSONDecodeError) as error:
        print(f"::error::Aggregate gate could not validate registered job results: {error}")
        return 1
    print("Every registered aggregate dependency succeeded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
