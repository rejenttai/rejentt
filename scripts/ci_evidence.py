#!/usr/bin/env python3
"""Create and authenticate reusable GitHub Actions verification evidence."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


SCHEMA = 2
# GitHub documents up to 50 reruns within 30 days of original execution.
MAX_RUN_ATTEMPT = 51
INDEX_RETENTION_DAYS = 60
INDEX_MINIMUM_TTL = timedelta(days=INDEX_RETENTION_DAYS) - timedelta(minutes=1)


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")


def matrix_fingerprint(matrix: dict) -> str:
    return hashlib.sha256(_canonical(matrix or {})).hexdigest()[:16]


def effective_fingerprint(registered_inputs: str, input_artifacts: dict | None = None) -> str:
    input_artifacts = input_artifacts or {}
    if not input_artifacts:
        return registered_inputs
    return hashlib.sha256(_canonical({
        "registered_inputs": registered_inputs,
        "dependency_artifacts": input_artifacts,
    })).hexdigest()


def artifact_name(kind: str, workflow: str, job: str, fingerprint: str,
                  matrix: dict, attempt: int) -> str:
    if kind not in {"attempt", "success"}:
        raise ValueError("unsupported evidence artifact kind")
    if not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
        raise ValueError("invalid input fingerprint")
    if type(attempt) is not int or attempt < 1:
        raise ValueError("invalid workflow attempt")
    return (
        f"ci-{kind}-v2-{_slug(workflow)}-{_slug(job)}-"
        f"{matrix_fingerprint(matrix)}-{fingerprint}-{attempt}"
    )


def index_name(workflow: str, job: str, fingerprint: str, matrix: dict) -> str:
    """One immutable discovery name per matching job and workflow run."""
    attempt = artifact_name("attempt", workflow, job, fingerprint, matrix, 1)
    return attempt.replace("ci-attempt-", "ci-index-", 1).rsplit("-", 1)[0]


def runner_facts(*, runner: str, toolchain: str, matrix: dict,
                 environment: dict | None = None) -> dict:
    """Capture stable hosted-runner and installed compiler identity."""
    environment = environment or os.environ
    facts = {
        "runner": runner,
        "toolchain": toolchain,
        "matrix": matrix or {},
        "runner_os": environment.get("RUNNER_OS"),
        "runner_arch": environment.get("RUNNER_ARCH"),
        "image_os": environment.get("ImageOS"),
        "image_version": environment.get("ImageVersion"),
        "github_actions": environment.get("GITHUB_ACTIONS"),
        "runner_environment": environment.get("RUNNER_ENVIRONMENT"),
    }
    rustc = shutil.which("rustc")
    cargo = shutil.which("cargo")
    python = shutil.which("python3") or shutil.which("python")
    if rustc:
        facts["rustc"] = subprocess.run(
            [rustc, "--version", "--verbose"], capture_output=True,
            text=True, check=True, timeout=15,
        ).stdout.strip()
    if cargo:
        facts["cargo"] = subprocess.run(
            [cargo, "--version"], capture_output=True, text=True,
            check=True, timeout=15,
        ).stdout.strip()
    if python:
        facts["python"] = subprocess.run(
            [python, "--version"], capture_output=True, text=True,
            check=True, timeout=15,
        ).stdout.strip()
    dpkg_query = shutil.which("dpkg-query")
    if facts["runner_os"] == "Linux" and dpkg_query:
        try:
            package_result = subprocess.run(
                [dpkg_query, "-W", "-f=${db:Status-Abbrev} ${binary:Package}=${Version}\\n"],
                capture_output=True, text=True, check=True, timeout=30,
            )
            installed = sorted(
                line[3:].strip() for line in package_result.stdout.splitlines()
                if len(line) > 3 and line[1] == "i" and line[3:].strip()
            )
            if installed:
                facts["system_packages_fingerprint"] = hashlib.sha256(
                    _canonical(installed)
                ).hexdigest()
        except (OSError, subprocess.SubprocessError):
            pass
    return facts


def environment_fingerprint(facts: dict) -> str | None:
    required = ("runner", "toolchain", "runner_os", "runner_arch", "image_os",
                "image_version", "github_actions", "runner_environment")
    if any(not isinstance(facts.get(key), str) or not facts[key] for key in required):
        return None
    if facts["github_actions"] != "true" or facts["runner_environment"] != "github-hosted":
        return None
    toolchain = facts["toolchain"].lower()
    if ("python" in toolchain and not facts.get("python")):
        return None
    if (("rust" in toolchain or "cargo" in toolchain)
            and (not facts.get("rustc") or not facts.get("cargo"))):
        return None
    if facts["runner_os"] == "Linux" and not re.fullmatch(
        r"[a-f0-9]{64}", facts.get("system_packages_fingerprint", ""),
    ):
        return None
    return hashlib.sha256(_canonical(facts)).hexdigest()


def build_cache_key(build_fingerprint: str, facts: dict, cache_paths: list[str]) -> str | None:
    """Namespace Cargo build artifacts by declared build inputs and exact runner facts."""
    if not re.fullmatch(r"[a-f0-9]{64}", build_fingerprint):
        raise ValueError("invalid shared build input fingerprint")
    if (not isinstance(cache_paths, list) or not cache_paths
            or any(not isinstance(path, str) or not path for path in cache_paths)):
        raise ValueError("invalid shared build cache path declaration")
    environment = environment_fingerprint(facts)
    if environment is None:
        return None
    digest = hashlib.sha256(_canonical({
        "schema": 1,
        "build_inputs": build_fingerprint,
        "cache_paths": cache_paths,
        "environment": environment,
    })).hexdigest()
    return f"rejentt-cargo-v1-{digest}"


def evidence_manifest(*, kind: str, job: str, workflow: str, check_name: str,
                      input_fingerprint: str, facts: dict, run_id: int,
                      run_attempt: int, source_sha: str, tested_sha: str | None = None,
                      event: str,
                      repository_id: int, output_artifacts: dict | None = None,
                      input_artifacts: dict | None = None) -> dict:
    if kind not in {"attempt", "success"}:
        raise ValueError("unsupported evidence manifest kind")
    if not re.fullmatch(r"[0-9a-f]{40}", source_sha):
        raise ValueError("invalid tested source revision")
    tested_sha = tested_sha or source_sha
    if not re.fullmatch(r"[0-9a-f]{40}", tested_sha):
        raise ValueError("invalid checked-out test revision")
    if type(run_id) is not int or run_id < 1 or type(run_attempt) is not int or run_attempt < 1:
        raise ValueError("invalid workflow run provenance")
    environment = environment_fingerprint(facts)
    if kind == "success" and environment is None:
        raise ValueError("runner identity unavailable; evidence cannot be reusable")
    return {
        "schema": SCHEMA,
        "kind": kind,
        "job": job,
        "workflow": workflow,
        "check_name": check_name,
        "input_fingerprint": input_fingerprint,
        "environment_fingerprint": environment,
        "facts": facts,
        "run_id": run_id,
        "run_attempt": run_attempt,
        "source_sha": source_sha,
        "tested_sha": tested_sha,
        "event": event,
        "repository_id": repository_id,
        "output_artifacts": output_artifacts or {},
        "input_artifacts": input_artifacts or {},
        "created_at": datetime.now(timezone.utc).isoformat(),
    }


def verify_manifest(manifest: dict, *, expected_job: str, expected_workflow: str,
                    expected_check_name: str, input_fingerprint: str,
                    facts: dict, run_id: int, run_attempt: int,
                    repository_id: int, input_artifacts: dict | None = None,
                    source_sha: str | None = None,
                    kind: str = "success") -> tuple[bool, str]:
    """Validate downloaded receipt against this job's exact current inputs."""
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        return False, "unsupported or malformed evidence receipt"
    expected_fields = {
        "schema", "kind", "job", "workflow", "check_name", "input_fingerprint",
        "environment_fingerprint", "facts", "run_id", "run_attempt", "source_sha",
        "tested_sha",
        "event", "repository_id", "output_artifacts", "input_artifacts", "created_at",
    }
    if set(manifest) != expected_fields:
        return False, "evidence receipt fields are incomplete or unknown"
    if manifest.get("kind") != kind:
        return False, "evidence receipt kind mismatch"
    expected = {
        "job": expected_job,
        "workflow": expected_workflow,
        "check_name": expected_check_name,
        "input_fingerprint": input_fingerprint,
        "environment_fingerprint": environment_fingerprint(facts),
        "facts": facts,
        "run_id": run_id,
        "run_attempt": run_attempt,
        "repository_id": repository_id,
        "input_artifacts": input_artifacts or {},
    }
    for key, value in expected.items():
        if manifest.get(key) != value:
            return False, f"evidence receipt {key} mismatch"
    if source_sha is not None and manifest.get("source_sha") != source_sha:
        return False, "evidence receipt tested revision does not match the authenticated workflow run"
    output_artifacts = manifest.get("output_artifacts")
    if not isinstance(output_artifacts, dict):
        return False, "evidence output artifact identities are malformed"
    for key, value in output_artifacts.items():
        if (not isinstance(key, str) or not key or not isinstance(value, dict)
                or type(value.get("artifact_id")) is not int or value["artifact_id"] < 1
                or any(not isinstance(field, str)
                       or (field != "artifact_id" and type(item) not in (str, int))
                       for field, item in value.items())):
            return False, "evidence output artifact identities are malformed"
    if not isinstance(manifest.get("source_sha"), str) or not re.fullmatch(
        r"[0-9a-f]{40}", manifest["source_sha"]
    ):
        return False, "evidence source revision is unavailable"
    if not isinstance(manifest.get("tested_sha"), str) or not re.fullmatch(
        r"[0-9a-f]{40}", manifest["tested_sha"]
    ):
        return False, "evidence tested revision is unavailable"
    if manifest.get("event") not in {"pull_request", "push", "workflow_dispatch"}:
        return False, "evidence event is unsupported"
    if _parse_utc(manifest.get("created_at")) is None:
        return False, "evidence creation time is unavailable"
    return True, "compatible evidence receipt"


def output_artifacts_available(output_artifacts: dict, artifact_inventory: list[dict], *,
                               run_id: int, repository_id: int) -> tuple[bool, str]:
    """Require every reusable build artifact to remain in its trusted source run."""
    by_id = {
        artifact.get("id"): artifact
        for artifact in artifact_inventory
        if isinstance(artifact, dict)
    }
    for output in output_artifacts.values():
        artifact = by_id.get(output["artifact_id"])
        pointer = artifact.get("workflow_run") if isinstance(artifact, dict) else None
        if (not isinstance(artifact, dict) or artifact.get("expired") is not False
                or not isinstance(pointer, dict) or pointer.get("id") != run_id
                or pointer.get("repository_id") != repository_id
                or pointer.get("head_repository_id") != repository_id):
            return False, "output artifact is expired, missing, or untrusted"
    return True, "all output artifacts remain available"



def verify_origin_tree(api, root: Path, registry: dict, manifest: dict,
                       *, full_id: str, expected_fingerprint: str,
                       input_artifacts: dict, expected_event: str,
                       repository: str) -> tuple[bool, str]:
    """Authenticate tested revision and independently hash its actual Git objects.

    GitHub's PR run head identifies the source head, while checkout uses the
    synthetic merge commit. Bind that merge to its source and the exact current
    base parent. Reuse on a changed base is deliberately conservative.
    """
    from ci_job_plan import fingerprint_jobs
    tested = manifest["tested_sha"]
    source = manifest["source_sha"]
    try:
        if manifest["event"] != expected_event:
            return False, "origin event differs from the authenticated workflow event"
        commit = api.get(f"git/commits/{tested}")
        if commit.get("sha") != tested:
            return False, "origin tested commit is not authenticated"
        if manifest["event"] == "pull_request":
            current = subprocess.check_output(
                ["git", "rev-list", "--parents", "-n", "1", "HEAD"],
                cwd=root, text=True, stderr=subprocess.DEVNULL,
            ).strip().split()
            parents = commit.get("parents")
            if (len(current) != 3 or not isinstance(parents, list)
                    or len(parents) != 2
                    or [parent.get("sha") for parent in parents] != [current[1], source]):
                return False, "origin PR tested merge does not match source and current base"
        elif tested != source:
            return False, "origin tested commit differs from authenticated source"
        tree_sha = commit["tree"]["sha"]
        if not isinstance(tree_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", tree_sha):
            return False, "origin tree identity is malformed"
        if expected_event == "pull_request":
            # Parents alone do not prove a synthetic merge: an arbitrary
            # commit-tree object could have those parents but a different tree.
            # Independently reproduce the clean merge using authenticated Git
            # source and base objects, without checking out or executing code.
            if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
                return False, "origin repository is malformed"
            subprocess.run(
                ["git", "-c", "http.extraheader=", "fetch", "--no-tags",
                 "--depth=128", "--filter=blob:none",
                 f"https://github.com/{repository}.git", current[1], source],
                cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=90, check=True,
            )
            computed = subprocess.check_output(
                ["git", "merge-tree", "--write-tree", current[1], source],
                cwd=root, text=True, stderr=subprocess.DEVNULL, timeout=45,
            ).strip()
            if computed != tree_sha:
                return False, "origin Git tree is not the reproducible PR merge"
        response = api.get(f"git/trees/{tree_sha}?recursive=1")
        if response.get("sha") != tree_sha or response.get("truncated") is not False:
            return False, "origin Git tree is incomplete"
        tree = {}
        for entry in response["tree"]:
            kind, mode, sha, path = (entry[key] for key in ("type", "mode", "sha", "path"))
            if kind == "tree":
                continue
            if (kind not in {"blob", "commit"} or not isinstance(path, str)
                    or not path or path in tree or not isinstance(mode, str)
                    or not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha)):
                return False, "origin Git tree entry is malformed"
            tree[path] = f"{mode}:{kind}:{sha}"
        if not tree:
            return False, "origin Git tree is empty"
        fingerprints = fingerprint_jobs(root, registry, authenticated_tree=tree)
        origin = effective_fingerprint(fingerprints[full_id], input_artifacts)
        if origin != expected_fingerprint:
            return False, "authenticated origin Git inputs differ from current execution inputs"
    except (RuntimeError, ValueError, KeyError, TypeError, AttributeError,
            OSError, subprocess.SubprocessError):
        return False, "origin Git tree verification unavailable"
    return True, "compatible authenticated origin tree"

def _parse_utc(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc)
    except ValueError:
        return None



def latest_job_execution(api, *, run_id: int, attempt: int, check_name: str) -> tuple[int, dict]:
    """Resolve actual execution, not GitHub's copied job ID or rerun attempt label."""
    if type(attempt) is not int or not 1 <= attempt <= MAX_RUN_ATTEMPT:
        raise RuntimeError("GitHub indexed job attempt is invalid")

    def lane(candidate):
        inventory = api.get(f"actions/runs/{run_id}/attempts/{candidate}/jobs?per_page=100")
        jobs = inventory.get("jobs")
        if (not isinstance(jobs, list) or type(inventory.get("total_count")) is not int
                or len(jobs) != inventory["total_count"]
                or not all(isinstance(item, dict) for item in jobs)):
            raise RuntimeError("GitHub indexed job inventory is incomplete")
        matches = [item for item in jobs if item.get("name") == check_name]
        if len(matches) > 1:
            raise RuntimeError("GitHub indexed job identity is ambiguous")
        if not matches:
            return None
        item = matches[0]
        reported = item.get("run_attempt", candidate)
        if type(reported) is not int or not 1 <= reported <= candidate:
            raise RuntimeError("GitHub indexed job attempt is invalid")
        return item

    def execution(item):
        started = _parse_utc(item.get("started_at"))
        completed = _parse_utc(item.get("completed_at"))
        steps = item.get("steps")
        if (item.get("run_id") != run_id or not isinstance(item.get("head_sha"), str)
                or not re.fullmatch(r"[0-9a-f]{40}", item["head_sha"])
                or type(item.get("runner_id")) is not int or item["runner_id"] < 1
                or started is None or completed is None or completed < started
                or not isinstance(steps, list) or not steps):
            raise RuntimeError("GitHub copied job execution identity is incomplete")
        if not all(isinstance(step, dict) and type(step.get("number")) is int
                   and isinstance(step.get("name"), str) for step in steps):
            raise RuntimeError("GitHub copied job step identity is invalid")
        return (item["head_sha"], item["runner_id"], started, completed,
                item.get("status"), item.get("conclusion"), steps)

    latest = None
    resolved = attempt
    for candidate in range(attempt, 0, -1):
        item = lane(candidate)
        if item is None:
            continue
        if latest is None:
            latest, resolved = item, candidate
            if item.get("status") != "completed" or item.get("conclusion") != "success":
                return resolved, latest
            execution(latest)
            continue
        current = execution(latest)
        prior_end = _parse_utc(item.get("completed_at"))
        if (item.get("run_id") == run_id and item.get("head_sha") == current[0]
                and prior_end is not None and current[2] > prior_end):
            break  # A later real execution supersedes even a never-started earlier job.
        prior = execution(item)
        if current == prior:
            latest, resolved = item, candidate
        elif current[0] != prior[0] or current[2] <= prior[3]:
            raise RuntimeError("GitHub copied job execution history is ambiguous")
        else:
            break  # A genuine new execution supersedes the older one.
    if latest is None:
        raise RuntimeError("GitHub discovery index has no authenticated registered job")
    if latest.get("run_attempt", resolved) != resolved:
        raise RuntimeError("GitHub copied job execution origin is ambiguous")
    return resolved, latest


def validate_discovery_index(artifact: dict, *, name: str, run_id: int,
                             repository_id: int, head_repository_id: int,
                             expected_id: int | None = None,
                             minimum_expiry: datetime | None = None) -> None:
    if not isinstance(artifact, dict):
        raise RuntimeError("immutable discovery index is malformed")
    pointer = artifact.get("workflow_run")
    created = _parse_utc(artifact.get("created_at"))
    expires = _parse_utc(artifact.get("expires_at"))
    if (artifact.get("name") != name or artifact.get("expired") is not False
            or type(artifact.get("id")) is not int or artifact["id"] < 1
            or (expected_id is not None and artifact["id"] != expected_id)
            or not isinstance(pointer, dict) or pointer.get("id") != run_id
            or pointer.get("repository_id") != repository_id
            or pointer.get("head_repository_id") != head_repository_id
            or created is None or expires is None or expires - created < INDEX_MINIMUM_TTL
            or (minimum_expiry is not None and expires < minimum_expiry)):
        raise RuntimeError("immutable discovery index identity or retention is insufficient")


def current_discovery_index(api, *, name: str, run_id: int, repository_id: int,
                            head_repository_id: int, expected_id: int | None = None,
                            now: datetime | None = None) -> bool:
    """Find the unique immutable index for the current run, before test effects."""
    result = api.get(f"actions/runs/{run_id}/artifacts?" + urlencode({"name": name}))
    artifacts = result.get("artifacts")
    if (not isinstance(artifacts, list) or type(result.get("total_count")) is not int
            or result["total_count"] != len(artifacts) or len(artifacts) > 1):
        raise RuntimeError("current immutable discovery index inventory is incomplete")
    if not artifacts:
        return False
    validate_discovery_index(
        artifacts[0], name=name, run_id=run_id, repository_id=repository_id,
        head_repository_id=head_repository_id, expected_id=expected_id,
        minimum_expiry=(now or datetime.now(timezone.utc)) + timedelta(days=30),
    )
    return True


class GitHubActionsApi:
    """Read-only GitHub Actions API adapter for authenticated evidence lookup."""

    def __init__(self, repository: str, token: str):
        self.repository = repository
        self.token = token
        self._artifact_cache: dict[str, list[dict]] = {}

    def get(self, resource: str) -> dict:
        url = f"https://api.github.com/repos/{self.repository}/{resource.lstrip('/')}"
        request = Request(url, headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
        })
        try:
            with urlopen(request, timeout=20) as response:
                data = json.loads(response.read())
                if not isinstance(data, dict):
                    raise RuntimeError("GitHub Actions evidence API response is malformed")
                return data
        except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise RuntimeError("GitHub Actions evidence API unavailable") from exc

    def artifacts(self, name: str) -> list[dict]:
        """Fetch exact registered names with a complete, consistent inventory."""
        if name in self._artifact_cache:
            return self._artifact_cache[name]
        result = []
        seen = set()
        total = None
        for page in range(1, 11):
            data = self.get("actions/artifacts?" + urlencode({
                "name": name, "per_page": 100, "page": page,
            }))
            batch = data.get("artifacts")
            count = data.get("total_count")
            if (not isinstance(batch, list) or type(count) is not int
                    or count < 0 or count > 1000 or (total is not None and count != total)
                    or any(not isinstance(item, dict) or item.get("name") != name
                           or type(item.get("id")) is not int or item["id"] < 1
                           for item in batch)):
                raise RuntimeError("GitHub named artifact response is incomplete")
            total = count
            for item in batch:
                if item["id"] in seen:
                    raise RuntimeError("GitHub named artifact inventory contains duplicate IDs")
                seen.add(item["id"])
                result.append(item)
            if len(result) == total:
                self._artifact_cache[name] = result
                return result
            if len(result) > total or len(batch) < 100:
                raise RuntimeError("GitHub named artifact inventory is truncated")
        raise RuntimeError("GitHub named artifact inventory exceeded the safe lookup limit")

    def receipts(self, *, workflow: str, job: str, fingerprint: str,
                 matrix: dict, event: str, since: datetime,
                 repository_id: int, check_name: str) -> list[dict]:
        """Discover exact-input runs without scanning unrelated workflow history.

        The immutable index is admission/discovery only, never a successful
        verification receipt. It precedes verification effects and remains
        available throughout GitHub's possible rerun and receipt lifetime.
        """
        name = index_name(workflow, job, fingerprint, matrix)
        indexes = self.artifacts(name)
        indexed_runs = {}
        discovered_runs = set()
        maximum_attempt = 0
        for index in indexes:
            pointer = index.get("workflow_run")
            if not isinstance(pointer, dict) or type(pointer.get("id")) is not int:
                raise RuntimeError("GitHub discovery index run identity is incomplete")
            if (pointer.get("repository_id") != repository_id
                    or pointer.get("head_repository_id") != repository_id):
                continue  # Fork receipts are never trusted across runs.
            created = _parse_utc(index.get("created_at"))
            if created is None:
                raise RuntimeError("GitHub discovery index creation time is invalid")
            if created < since - timedelta(days=30):
                continue  # Even the latest possible rerun receipt is stale.
            run_id = pointer["id"]
            validate_discovery_index(index, name=name, run_id=run_id,
                                     repository_id=repository_id,
                                     head_repository_id=repository_id)
            if run_id in discovered_runs:
                raise RuntimeError("GitHub discovery index is ambiguous for one workflow run")
            discovered_runs.add(run_id)
            run = self.get(f"actions/runs/{run_id}")
            path = run.get("path")
            head = run.get("head_repository")
            attempt = run.get("run_attempt")
            if (run.get("id") != run_id or not isinstance(path, str)
                    or not any(path == prefix or path.startswith(prefix + "@")
                               for prefix in (workflow, f".github/workflows/{workflow}"))
                    or not isinstance(head, dict) or head.get("id") != repository_id
                    or type(attempt) is not int or not 1 <= attempt <= MAX_RUN_ATTEMPT):
                raise RuntimeError("GitHub discovery index workflow identity is invalid")
            if run.get("event") != event:
                continue
            if run.get("status") != "completed":
                raise RuntimeError("matching indexed workflow attempt is still incomplete")
            indexed_runs[run_id] = run
            maximum_attempt = max(maximum_attempt, attempt)
        receipts = []
        admitted_attempts = set()
        newest_attempt = since
        for attempt in range(1, maximum_attempt + 1):
            for kind in ("attempt", "success"):
                artifact_identities = self.artifacts(
                    artifact_name(kind, workflow, job, fingerprint, matrix, attempt)
                )
                for artifact in artifact_identities:
                    pointer = artifact.get("workflow_run")
                    if not isinstance(pointer, dict) or type(pointer.get("id")) is not int:
                        raise RuntimeError("GitHub receipt run identity is incomplete")
                    if pointer["id"] in indexed_runs:
                        receipts.append(artifact)
                        if kind == "attempt" and artifact.get("expired") is False:
                            created = _parse_utc(artifact.get("created_at"))
                            if created is None:
                                raise RuntimeError("GitHub attempt receipt creation time is invalid")
                            if created >= since:
                                admitted_attempts.add((pointer["id"], attempt))
                                newest_attempt = max(newest_attempt, created)
                    elif pointer["id"] in discovered_runs:
                        continue
                    elif (pointer.get("repository_id") == repository_id
                          and pointer.get("head_repository_id") == repository_id
                          and artifact.get("expired") is False
                          and (_parse_utc(artifact.get("created_at")) or since) >= since):
                        # Receipt without the new pre-execution admission index
                        # cannot authenticate a later outcome. Do not silently
                        # accept an older matching success from another run.
                        raise RuntimeError("unindexed matching receipt prevents safe reuse")
        for run_id, run in indexed_runs.items():
            candidate = run["run_attempt"]
            if (run_id, candidate) in admitted_attempts:
                continue
            # A later rerun may have touched unrelated jobs. Find the actual
            # latest execution of this registered lane and reject a newer
            # missing attempt receipt, even when a prior success exists.
            resolved, latest = latest_job_execution(
                self, run_id=run_id, attempt=candidate, check_name=check_name,
            )
            if (run_id, resolved) not in admitted_attempts:
                actual = (_parse_utc(latest.get("completed_at"))
                          or _parse_utc(latest.get("started_at"))
                          or _parse_utc(run.get("updated_at")))
                if actual is None or actual >= newest_attempt:
                    raise RuntimeError("newest indexed job lacks an immutable attempt receipt")
        return receipts

    def output_artifacts(self, outputs: dict) -> list[dict]:
        """Resolve exact immutable output IDs without a repository-wide scan."""
        return [self.get(f"actions/artifacts/{value['artifact_id']}")
                for value in outputs.values()]


def lookup_evidence(api, *, repository_id: int, workflow: str, job: str,
                    check_name: str, input_fingerprint: str, matrix: dict,
                    event: str, max_age_hours: int | None = None,
                    now: datetime | None = None) -> dict | None:
    """Find newest same-repository successful job receipt for the exact inputs."""
    if type(repository_id) is not int or repository_id < 1:
        raise ValueError("invalid evidence repository identity")
    if event not in {"pull_request", "push"}:
        return None
    now = now or datetime.now(timezone.utc)
    maximum_age = timedelta(hours=max_age_hours) if max_age_hours else timedelta(days=30)
    candidates = []
    # Legacy synthetic API fixtures expose a bounded in-memory inventory.
    # Production lookup uses exact names and trusted workflow attempt counts.
    artifacts = api.receipts(
        workflow=workflow, job=job, fingerprint=input_fingerprint, matrix=matrix,
        event=event, since=now - maximum_age, repository_id=repository_id,
        check_name=check_name,
    ) if hasattr(api, "receipts") else api.artifacts()
    artifacts_by_name: dict[str, list[dict]] = {}
    for candidate in artifacts:
        if isinstance(candidate, dict) and isinstance(candidate.get("name"), str):
            artifacts_by_name.setdefault(candidate["name"], []).append(candidate)
    for artifact in artifacts:
        name = artifact.get("name")
        prefix = artifact_name("attempt", workflow, job, input_fingerprint, matrix, 1).rsplit("-", 1)[0]
        if not isinstance(name, str) or not name.startswith(prefix + "-"):
            continue
        attempt_text = name[len(prefix) + 1:]
        if not attempt_text.isdecimal() or artifact.get("expired") is not False:
            continue
        attempt = int(attempt_text)
        created = _parse_utc(artifact.get("created_at"))
        run_pointer = artifact.get("workflow_run")
        if (created is None or now - created > maximum_age or not isinstance(run_pointer, dict)
                or type(artifact.get("id")) is not int):
            continue
        if (run_pointer.get("repository_id") != repository_id
                or run_pointer.get("head_repository_id") != repository_id
                or type(run_pointer.get("id")) is not int):
            continue
        candidates.append((created, artifact, attempt, run_pointer["id"]))

    candidates.sort(reverse=True, key=lambda row: row[0])
    if len(candidates) > 1 and candidates[0][0] == candidates[1][0]:
        # Ambiguous newest attempt order is not evidence of a later pass.
        return None
    for created, artifact, attempt, run_id in candidates:
        success_name = artifact_name("success", workflow, job, input_fingerprint, matrix, attempt)
        successful_receipts = [candidate for candidate in artifacts_by_name.get(success_name, [])
                               if candidate.get("expired") is False
                               and isinstance(candidate.get("workflow_run"), dict)
                               and candidate["workflow_run"].get("id") == run_id
                               and candidate["workflow_run"].get("repository_id") == repository_id
                               and candidate["workflow_run"].get("head_repository_id") == repository_id
                               and type(candidate.get("id")) is int]
        if len(successful_receipts) != 1:
            return None
        success_artifact = successful_receipts[0]
        try:
            run = api.get(f"actions/runs/{run_id}/attempts/{attempt}")
            inventory = api.get(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
            jobs = inventory.get("jobs")
        except (RuntimeError, AttributeError, TypeError):
            return None
        if (not isinstance(jobs, list) or type(inventory.get("total_count")) is not int
                or len(jobs) != inventory["total_count"]):
            return None
        head_repository = run.get("head_repository")
        workflow_paths = (workflow, f".github/workflows/{workflow}")
        run_path = run.get("path")
        if (run.get("id") != run_id or run.get("status") != "completed" or run.get("event") != event
                or not isinstance(run_path, str)
                or not any(
                    run_path == candidate or run_path.startswith(candidate + "@")
                    for candidate in workflow_paths
                )
                or run.get("run_attempt") != attempt
                or not isinstance(head_repository, dict)
                or head_repository.get("id") != repository_id
                or not isinstance(run.get("head_sha"), str)
                or not re.fullmatch(r"[0-9a-f]{40}", run["head_sha"])):
            # A matching newer failed attempt invalidates older success.
            return None
        matching = [candidate for candidate in jobs if candidate.get("name") == check_name]
        if (len(matching) != 1 or matching[0].get("status") != "completed"
                or matching[0].get("conclusion") != "success"
                or matching[0].get("run_attempt", attempt) != attempt):
            return None
        return {
            "state": "success",
            "trusted": True,
            "compatible": True,
            "input_fingerprint": input_fingerprint,
            "artifact_id": artifact["id"],
            "success_artifact_id": success_artifact["id"],
            "run_id": run_id,
            "run_attempt": attempt,
            "source_sha": run.get("head_sha"),
            "created_at": created.isoformat(),
            "check_name": check_name,
        }
    return None


def _matrix_suffix(matrix: dict) -> str:
    if not matrix:
        return ""
    values = [
        f"{key}={str(matrix[key]).lower() if type(matrix[key]) is bool else matrix[key]}"
        for key in sorted(matrix)
    ]
    return "[" + ",".join(values) + "]"


def _check_name(template: str, matrix: dict) -> str:
    result = template
    for key, value in matrix.items():
        rendered = str(value).lower() if type(value) is bool else str(value)
        result = result.replace("{matrix." + key + "}", rendered)
    if "{matrix." in result:
        raise ValueError("unresolved matrix check identity")
    return result


def decide(root: Path, *, workflow: str, job: str, matrix: dict,
           event: str, event_payload: dict, repository: str,
           repository_id: int, token: str | None,
           input_artifacts: dict | None = None, force_fresh: bool = False) -> dict:
    """Use the one registered graph and authenticated API evidence for this job."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from ci_job_plan import (
        _job_instances, changed_paths_for_event, fingerprint_jobs, load_registry,
        plan_jobs,
    )

    registry = load_registry(root)
    full_id = f"{workflow}::{job}{_matrix_suffix(matrix)}"
    instances = _job_instances(registry)
    if full_id not in instances:
        raise ValueError(f"job is not registered: {full_id}")
    paths, fallback, diff_reason = changed_paths_for_event(root, event, event_payload)
    fingerprints = fingerprint_jobs(root, registry)
    input_artifacts = input_artifacts or {}
    current_fingerprint = effective_fingerprint(fingerprints[full_id], input_artifacts)

    candidates: dict[str, dict] = {}
    api_error = None
    spec = instances[full_id]["spec"]
    if token and not force_fresh and event in {"pull_request", "push"}:
        api = GitHubActionsApi(repository, token)
        needed = {full_id}
        pending = [full_id]
        while pending:
            for dependency in instances[pending.pop()]["input_dependencies"]:
                if dependency not in needed:
                    needed.add(dependency)
                    pending.append(dependency)
        for candidate_id in sorted(needed):
            candidate_job = instances[candidate_id]
            candidate_spec = candidate_job["spec"]
            if (candidate_spec["selection"] not in {"impact", "always"}
                    or candidate_spec.get("reusable", True) is False):
                continue
            candidate_fingerprint = (
                current_fingerprint if candidate_id == full_id else fingerprints[candidate_id]
            )
            candidate_matrix = candidate_job["matrix"] or {}
            try:
                evidence = lookup_evidence(
                    api,
                    repository_id=repository_id,
                    workflow=candidate_job["workflow"],
                    job=candidate_job["id"],
                    check_name=_check_name(candidate_spec["check_name"], candidate_matrix),
                    input_fingerprint=candidate_fingerprint,
                    matrix=candidate_matrix,
                    event=event,
                    max_age_hours=candidate_spec.get("max_age_hours"),
                )
            except RuntimeError as exc:
                api_error = str(exc)
                break
            if evidence:
                candidates[candidate_id] = evidence

    current_workflow = workflow
    lane_selection = {}
    for candidate_id in {full_id, *instances[full_id]["input_dependencies"]}:
        candidate = instances[candidate_id]
        if candidate["matrix"] is not None:
            lane = _matrix_suffix(candidate["matrix"]).strip("[]")
            lane_selection.setdefault(candidate["base_id"], set()).add(lane)
    plan_fingerprints = dict(fingerprints)
    plan_fingerprints[full_id] = current_fingerprint
    plan = plan_jobs(
        registry,
        paths,
        evidence=candidates,
        fingerprints=plan_fingerprints,
        selected_workflows={current_workflow},
        selected_lanes=lane_selection,
        planner_outputs=(
            {spec["planner_output"]: True}
            if spec.get("planner_output") is not None else None
        ),
        fallback=fallback,
    )
    current = plan["jobs"][full_id]
    if force_fresh:
        action = "execute"
        reason = "explicit workflow condition requires fresh qualification"
    elif spec["selection"] in {"manual", "existing-trigger"}:
        action = "execute"
        reason = "explicit workflow trigger authorized this job"
    elif current["state"] == "reused":
        action = "reuse-candidate"
        reason = "authenticated exact-input run and job evidence found"
    elif current["state"] == "unaffected":
        action = "unaffected"
        reason = current["reason"]
    else:
        action = "execute"
        reason = current["reason"]
    if action == "execute" and api_error is not None:
        reason += "; evidence lookup unavailable: " + api_error
    found = candidates.get(full_id) if action == "reuse-candidate" else None
    return {
        "action": action,
        "reason": reason,
        "job": full_id,
        "workflow": workflow,
        "check_name": current["check_name"],
        "matrix": matrix,
        "input_fingerprint": current_fingerprint,
        "changed_paths": paths,
        "fallback": plan["fallback"],
        "diff_reason": diff_reason,
        "evidence_api": "available" if token and event in {"pull_request", "push"} and not api_error else "unavailable",
        "evidence_api_reason": api_error or (None if token else "read-only Actions token unavailable"),
        "evidence_artifact_id": found["success_artifact_id"] if found else None,
        "origin_run_id": found["run_id"] if found else None,
        "origin_run_attempt": found["run_attempt"] if found else None,
        "origin_source_sha": found["source_sha"] if found else None,
    }


def _load_json(path: str) -> dict:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def _write_json(path: str, value: dict) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        json.dump(value, output, sort_keys=True, separators=(",", ":"))
        output.write("\n")
    os.replace(temporary, target)


def _registered_job(root: Path, workflow: str, job: str, matrix: dict):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from ci_job_plan import _job_instances, fingerprint_jobs, load_registry

    registry = load_registry(root)
    full_id = f"{workflow}::{job}{_matrix_suffix(matrix)}"
    instances = _job_instances(registry)
    if full_id not in instances:
        raise ValueError(f"job is not registered: {full_id}")
    return registry, full_id, instances[full_id], fingerprint_jobs(root, registry)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    decide_parser = commands.add_parser("decide")
    decide_parser.add_argument("--root", default=".")
    decide_parser.add_argument("--workflow", required=True)
    decide_parser.add_argument("--job", required=True)
    decide_parser.add_argument("--matrix-json", default="{}")
    decide_parser.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME", ""))
    decide_parser.add_argument("--event-path", default=os.environ.get("GITHUB_EVENT_PATH", ""))
    decide_parser.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY", ""))
    decide_parser.add_argument("--repository-id", type=int, default=int(os.environ.get("GITHUB_REPOSITORY_ID", "0") or "0"))
    decide_parser.add_argument("--token", default=os.environ.get("GITHUB_TOKEN", ""))
    decide_parser.add_argument("--input-artifacts-json", default="{}")
    decide_parser.add_argument("--force-fresh", choices=("true", "false"), default="false")

    index_parser = commands.add_parser("index")
    index_parser.add_argument("--root", default=".")
    index_parser.add_argument("--workflow", required=True)
    index_parser.add_argument("--job", required=True)
    index_parser.add_argument("--matrix-json", default="{}")
    index_parser.add_argument("--input-fingerprint", required=True)
    index_parser.add_argument("--expected-id", type=int)

    record_parser = commands.add_parser("record")
    record_parser.add_argument("--root", default=".")
    record_parser.add_argument("--kind", choices=("attempt", "success"), required=True)
    record_parser.add_argument("--workflow", required=True)
    record_parser.add_argument("--job", required=True)
    record_parser.add_argument("--matrix-json", default="{}")
    record_parser.add_argument("--input-fingerprint", required=True)
    record_parser.add_argument("--output-artifacts-json", default="{}")
    record_parser.add_argument("--input-artifacts-json", default="{}")
    record_parser.add_argument("--output", required=True)

    verify_parser = commands.add_parser("verify")
    verify_parser.add_argument("--root", default=".")
    verify_parser.add_argument("--workflow", required=True)
    verify_parser.add_argument("--job", required=True)
    verify_parser.add_argument("--matrix-json", default="{}")
    verify_parser.add_argument("--input-fingerprint", required=True)
    verify_parser.add_argument("--manifest", required=True)
    verify_parser.add_argument("--origin-run-id", type=int, required=True)
    verify_parser.add_argument("--origin-run-attempt", type=int, required=True)
    verify_parser.add_argument("--origin-source-sha", required=True)
    verify_parser.add_argument("--repository-id", type=int, default=int(os.environ.get("GITHUB_REPOSITORY_ID", "0") or "0"))
    verify_parser.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY", ""))
    verify_parser.add_argument("--token", default=os.environ.get("GITHUB_TOKEN", ""))
    verify_parser.add_argument("--input-artifacts-json", default="{}")

    cache_parser = commands.add_parser("cache-key")
    cache_parser.add_argument("--root", default=".")
    cache_parser.add_argument("--workflow", required=True)
    cache_parser.add_argument("--job", required=True)
    cache_parser.add_argument("--matrix-json", default="{}")

    args = parser.parse_args(argv)
    try:
        root = Path(args.root)
        matrix = json.loads(args.matrix_json)
        if not isinstance(matrix, dict):
            raise ValueError("matrix input must be a JSON object")
        registry, full_id, instance, fingerprints = _registered_job(
            root, args.workflow, args.job, matrix,
        )
        if args.command == "index":
            event = os.environ.get("GITHUB_EVENT_NAME", "")
            spec = instance["spec"]
            if (event not in {"pull_request", "push"} or spec.get("reusable", True) is False
                    or spec["selection"] not in {"impact", "always"}):
                print("required=false")
                return 0
            env = os.environ
            repository_id = int(env["GITHUB_REPOSITORY_ID"])
            run_id = int(env["GITHUB_RUN_ID"])
            payload = _load_json(env["GITHUB_EVENT_PATH"])
            head_repo = payload.get("pull_request", {}).get("head", {}).get("repo", {})
            head_repository_id = int(head_repo.get("id", repository_id))
            name = index_name(args.workflow, args.job, args.input_fingerprint, matrix)
            api = GitHubActionsApi(env["GITHUB_REPOSITORY"], env["GITHUB_TOKEN"])
            # Artifact metadata can be briefly eventually consistent after
            # upload; never proceed to the attempt receipt without proof.
            retries = 5 if args.expected_id is not None else 1
            present = False
            for attempt in range(retries):
                try:
                    present = current_discovery_index(
                        api, name=name, run_id=run_id, repository_id=repository_id,
                        head_repository_id=head_repository_id, expected_id=args.expected_id,
                    )
                except RuntimeError:
                    if attempt == retries - 1:
                        raise
                if present:
                    break
                if attempt + 1 < retries:
                    time.sleep(2)
            if args.expected_id is not None and not present:
                raise RuntimeError("immutable discovery index upload is not confirmed")
            print(f"required=true\npresent={str(present).lower()}\nindex_name={name}")
            return 0
        if args.command == "cache-key":
            from ci_job_plan import build_inputs_fingerprint

            spec = instance["spec"]
            facts = runner_facts(
                runner=spec["runner"], toolchain=spec["toolchain"], matrix=matrix,
            )
            key = build_cache_key(
                build_inputs_fingerprint(root, registry), facts, registry["build_cache_paths"],
            )
            print(json.dumps({
                "cacheable": key is not None,
                "key": key,
                "reason": None if key else "hosted runner identity is incomplete",
            }, sort_keys=True, separators=(",", ":")))
            return 0
        if args.command == "decide":
            payload = _load_json(args.event_path)
            decision = decide(
                root,
                workflow=args.workflow,
                job=args.job,
                matrix=matrix,
                event=args.event,
                event_payload=payload,
                repository=args.repository,
                repository_id=args.repository_id,
                token=args.token or None,
                input_artifacts=json.loads(args.input_artifacts_json),
                force_fresh=args.force_fresh == "true",
            )
            print(json.dumps(decision, sort_keys=True, separators=(",", ":")))
            return 0

        spec = instance["spec"]
        check_name = _check_name(spec["check_name"], matrix)
        fingerprint = fingerprints[full_id]
        facts = runner_facts(runner=spec["runner"], toolchain=spec["toolchain"], matrix=matrix)
        if args.command == "record":
            input_artifacts = json.loads(args.input_artifacts_json)
            if not isinstance(input_artifacts, dict):
                raise ValueError("input artifact identities must be a JSON object")
            effective = effective_fingerprint(fingerprint, input_artifacts)
            if effective != args.input_fingerprint:
                raise ValueError("job inputs changed after planning")
            output_artifacts = json.loads(args.output_artifacts_json)
            if not isinstance(output_artifacts, dict):
                raise ValueError("output artifact identity must be a JSON object")
            tested_sha = subprocess.check_output(
                ["git", "rev-parse", "--verify", "HEAD"], cwd=root,
                stderr=subprocess.DEVNULL, text=True,
            ).strip()
            event_name = os.environ.get("GITHUB_EVENT_NAME", "")
            source_sha = tested_sha
            if event_name == "pull_request":
                payload = _load_json(os.environ.get("GITHUB_EVENT_PATH", ""))
                pull_request = payload.get("pull_request")
                head = pull_request.get("head") if isinstance(pull_request, dict) else None
                source_sha = head.get("sha") if isinstance(head, dict) else ""
            manifest = evidence_manifest(
                kind=args.kind,
                job=full_id,
                workflow=args.workflow,
                check_name=check_name,
                input_fingerprint=effective,
                facts=facts,
                run_id=int(os.environ.get("GITHUB_RUN_ID", "0")),
                run_attempt=int(os.environ.get("GITHUB_RUN_ATTEMPT", "0")),
                source_sha=source_sha,
                tested_sha=tested_sha,
                event=event_name,
                repository_id=int(os.environ.get("GITHUB_REPOSITORY_ID", "0")),
                output_artifacts=output_artifacts,
                input_artifacts=input_artifacts,
            )
            _write_json(args.output, manifest)
            print(artifact_name(
                args.kind, args.workflow, args.job, effective, matrix,
                manifest["run_attempt"],
            ))
            return 0

        manifest = _load_json(args.manifest)
        input_artifacts = json.loads(args.input_artifacts_json)
        if not isinstance(input_artifacts, dict):
            raise ValueError("input artifact identities must be a JSON object")
        effective = effective_fingerprint(fingerprint, input_artifacts)
        if effective != args.input_fingerprint:
            raise ValueError("job inputs changed after planning")
        verified, reason = verify_manifest(
            manifest,
            expected_job=full_id,
            expected_workflow=args.workflow,
            expected_check_name=check_name,
            input_fingerprint=effective,
            facts=facts,
            run_id=args.origin_run_id,
            run_attempt=args.origin_run_attempt,
            repository_id=args.repository_id,
            input_artifacts=input_artifacts,
            source_sha=args.origin_source_sha,
        )
        if verified:
            if not args.repository or not args.token:
                verified, reason = False, "origin Git tree API is unavailable"
            else:
                verified, reason = verify_origin_tree(
                    GitHubActionsApi(args.repository, args.token), root, registry,
                    manifest, full_id=full_id, expected_fingerprint=effective,
                    input_artifacts=input_artifacts,
                    expected_event=os.environ.get("GITHUB_EVENT_NAME", ""),
                    repository=args.repository,
                )
        if verified and manifest["output_artifacts"]:
            if not args.repository or not args.token:
                verified, reason = False, "output artifact inventory is unavailable"
            else:
                try:
                    current_artifacts = GitHubActionsApi(
                        args.repository, args.token
                    ).output_artifacts(manifest["output_artifacts"])
                except RuntimeError:
                    verified, reason = False, "output artifact inventory is unavailable"
                else:
                    verified, reason = output_artifacts_available(
                        manifest["output_artifacts"], current_artifacts,
                        run_id=args.origin_run_id, repository_id=args.repository_id,
                    )
        print(json.dumps({
            "compatible": verified,
            "reason": reason,
            "output_artifacts": manifest.get("output_artifacts", {}) if verified else {},
        }, sort_keys=True, separators=(",", ":")))
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        parser.exit(2, f"ci-evidence: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
