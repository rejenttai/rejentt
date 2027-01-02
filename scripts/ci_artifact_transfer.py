#!/usr/bin/env python3
"""Transfer exact registered build outputs using the shared CI evidence authority."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import subprocess
import sys
import tarfile
from urllib.parse import urlencode

from ci_evidence import (
    GitHubActionsApi, _check_name, _matrix_suffix, environment_fingerprint,
    runner_facts,
)
from ci_job_plan import fingerprint_jobs, load_registry

WORKFLOW = "verify.yml"
PRODUCER = "build-release-package"
PRODUCERS = {
    PRODUCER: ("release-build", "release-candidate"),
    "build-tui-debug": ("tui-debug-build", "tui-debug-candidate"),
}
MAX_ARCHIVE_BYTES = 2 * 1024**3
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")


def digest(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def lane_identity(matrix: dict, producer: str = PRODUCER) -> str:
    if set(matrix) != {"os", "run_catalog"} or matrix["os"] not in {
        "ubuntu-22.04", "windows-latest", "macos-15"
    } or type(matrix["run_catalog"]) is not bool or matrix["run_catalog"] != (
        matrix["os"] == "ubuntu-22.04"
    ):
        raise ValueError("invalid release build lane")
    if producer not in PRODUCERS or (producer == "build-tui-debug" and matrix["os"] == "macos-15"):
        raise ValueError("invalid producer lane")
    return matrix["os"]


def envelope_name(run_id: int, attempt: int, matrix: dict, producer: str = PRODUCER) -> str:
    prefix = PRODUCERS[producer][0]
    return f"{prefix}-envelope-{run_id}-{attempt}-{lane_identity(matrix, producer)}"


def archive_name(run_id: int, attempt: int, matrix: dict, producer: str = PRODUCER) -> str:
    prefix = PRODUCERS[producer][0]
    return f"{prefix}-archive-{run_id}-{attempt}-{lane_identity(matrix, producer)}"


def producer_facts(root: Path, matrix: dict, producer: str = PRODUCER) -> tuple[str, str, str]:
    lane_identity(matrix, producer)
    registry = load_registry(root)
    spec = registry["workflows"][WORKFLOW]["jobs"][producer]
    job_id = f"{WORKFLOW}::{producer}{_matrix_suffix(matrix)}"
    fingerprint = fingerprint_jobs(root, registry)[job_id]
    environment = environment_fingerprint(runner_facts(
        runner=spec["runner"], toolchain=spec["toolchain"], matrix=matrix,
    ))
    if environment is None:
        raise ValueError("complete hosted build environment is unavailable")
    return fingerprint, environment, _check_name(spec["check_name"], matrix)


def exact_artifact(artifact: dict, *, run_id: int, repository_id: int,
                   head_repository_id: int, name: str) -> int:
    pointer = artifact.get("workflow_run")
    if (artifact.get("name") != name or artifact.get("expired") is not False
            or type(artifact.get("id")) is not int or artifact["id"] < 1
            or not isinstance(pointer, dict) or pointer.get("id") != run_id
            or pointer.get("repository_id") != repository_id
            or pointer.get("head_repository_id") != head_repository_id):
        raise ValueError("artifact provenance does not match the successful producer")
    return artifact["id"]


def locate_envelope(api, *, run_id: int, attempt: int, repository_id: int,
                    head_repository_id: int, matrix: dict, check_name: str,
                    producer: str = PRODUCER) -> tuple[int, int]:
    """Find the latest producer attempt; a failed later attempt forbids older reuse."""
    for candidate in range(attempt, 0, -1):
        response = api.get(f"actions/runs/{run_id}/attempts/{candidate}/jobs?per_page=100")
        jobs = response.get("jobs")
        if (not isinstance(jobs, list) or type(response.get("total_count")) is not int
                or len(jobs) != response["total_count"]):
            raise ValueError("current-run job inventory is incomplete")
        matches = [job for job in jobs if job.get("name") == check_name]
        if not matches:
            continue
        if (len(matches) != 1 or matches[0].get("conclusion") != "success"
                or matches[0].get("status") != "completed"):
            raise ValueError("latest release build lane was not successful")
        producer_attempt = matches[0].get("run_attempt", candidate)
        if type(producer_attempt) is not int or not 1 <= producer_attempt <= candidate:
            raise ValueError("producer job attempt is invalid")
        name = envelope_name(run_id, producer_attempt, matrix, producer)
        data = api.get(f"actions/runs/{run_id}/artifacts?" + urlencode({"name": name}))
        artifacts = data.get("artifacts")
        if not isinstance(artifacts, list) or len(artifacts) != 1 or data.get("total_count") != 1:
            raise ValueError("exact successful producer envelope is missing or ambiguous")
        return exact_artifact(
            artifacts[0], run_id=run_id, repository_id=repository_id,
            head_repository_id=head_repository_id, name=name,
        ), producer_attempt
    raise ValueError("no successful producer lane in this workflow run")


def pack(stage: Path, archive: Path) -> str:
    files = []
    total = 0
    for path in sorted(stage.rglob("*")):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError("release transfer accepts only regular files and directories")
        if path.is_file():
            total += path.stat().st_size
            files.append(path)
    if not files or total > MAX_ARCHIVE_BYTES:
        raise ValueError("release candidate is empty or exceeds transfer limit")
    with tarfile.open(archive, "w:gz", compresslevel=3) as output:
        for path in files:
            output.add(path, arcname=path.relative_to(stage).as_posix(), recursive=False)
    if archive.stat().st_size > MAX_ARCHIVE_BYTES:
        raise ValueError("release archive exceeds transfer limit")
    return digest(archive)


def restore(archive: Path, target: Path, expected_sha: str):
    if (not HEX64.fullmatch(expected_sha) or archive.stat().st_size > MAX_ARCHIVE_BYTES
            or digest(archive) != expected_sha):
        raise ValueError("release archive checksum mismatch")
    if target.exists():
        raise ValueError("release transfer target must be fresh")
    with tarfile.open(archive, "r:gz") as source:
        members = []
        size = 0
        seen = set()
        for member in source:
            path = PurePosixPath(member.name)
            normalized = str(path)
            if (not member.isfile() or path.is_absolute() or ".." in path.parts
                    or normalized != member.name or normalized.casefold() in seen
                    or any("\\" in part or ":" in part or part.endswith((".", " "))
                           or PureWindowsPath(part).is_reserved() for part in path.parts)
                    or member.size < 0 or len(members) >= 4096):
                raise ValueError("invalid release archive member")
            seen.add(normalized.casefold())
            members.append(member)
            size += member.size
            if size > MAX_ARCHIVE_BYTES:
                raise ValueError("release archive exceeds extraction limit")
        if not members:
            raise ValueError("release archive is empty")
        target.mkdir()
        source.extractall(target, members=members, filter="data")


def validate_envelope(api, envelope: dict, *, run_id: int, attempt: int,
                      repository_id: int, head_repository_id: int, matrix: dict,
                      source_sha: str, fingerprint: str, environment: str,
                      producer: str = PRODUCER) -> dict:
    lane_identity(matrix, producer)
    output_key = PRODUCERS[producer][1]
    expected = {
        "producer": producer, "run_id": run_id, "run_attempt": attempt, "matrix": matrix,
        "admitted_source_sha": source_sha, "input_fingerprint": fingerprint,
        "repository_id": repository_id, "head_repository_id": head_repository_id,
    }
    if any(envelope.get(key) != value for key, value in expected.items()):
        raise ValueError("producer envelope is not bound to this exact run, input and lane")
    outputs = envelope.get("output_artifacts")
    if not isinstance(outputs, dict) or set(outputs) != {output_key}:
        raise ValueError("producer archive pointer is unavailable")
    candidate = outputs[output_key]
    if (not isinstance(candidate, dict) or type(candidate.get("artifact_id")) is not int
            or candidate["artifact_id"] < 1
            or not isinstance(candidate.get("archive_sha"), str)
            or not HEX64.fullmatch(candidate["archive_sha"])
            or not isinstance(candidate.get("source_sha"), str)
            or not HEX40.fullmatch(candidate["source_sha"])
            or candidate.get("environment_sha") != environment):
        raise ValueError("release artifact environment or identity is incompatible")
    origin_run = envelope.get("origin_run_id")
    origin_attempt = envelope.get("origin_run_attempt")
    if (type(origin_run) is not int or origin_run < 1
            or type(origin_attempt) is not int or origin_attempt < 1):
        raise ValueError("release artifact source attempt is invalid")
    # Fork artifacts are permitted only inside their current verification run.
    origin_repo = head_repository_id if origin_run == run_id else repository_id
    if origin_run == run_id and candidate["source_sha"] != source_sha:
        raise ValueError("same-run producer archive must originate from this checkout")
    artifact = api.get(f"actions/artifacts/{candidate['artifact_id']}")
    if exact_artifact(
        artifact, run_id=origin_run, repository_id=repository_id,
        head_repository_id=origin_repo,
        name=archive_name(origin_run, origin_attempt, matrix, producer),
    ) != candidate["artifact_id"]:
        raise ValueError("release archive ID differs from the immutable pointer")
    if origin_run != run_id:
        prior = api.get(f"actions/runs/{origin_run}/attempts/{origin_attempt}")
        path = prior.get("path")
        head = prior.get("head_repository")
        if (prior.get("id") != origin_run or prior.get("run_attempt") != origin_attempt
                or prior.get("status") != "completed"
                or not isinstance(head, dict) or head.get("id") != repository_id
                or not isinstance(path, str)
                or not any(path == prefix or path.startswith(prefix + "@") for prefix in
                           (WORKFLOW, f".github/workflows/{WORKFLOW}"))):
            raise ValueError("original release producer workflow is not authenticated")
        jobs = api.get(f"actions/runs/{origin_run}/attempts/{origin_attempt}/jobs?per_page=100")
        inventory = jobs.get("jobs")
        if not isinstance(inventory, list) or len(inventory) != jobs.get("total_count"):
            raise ValueError("original release producer job inventory is incomplete")
        check = _check_name(producer + " ({matrix.os}, {matrix.run_catalog})", matrix)
        matching = [job for job in inventory if job.get("name") == check]
        if (len(matching) != 1 or matching[0].get("status") != "completed"
                or matching[0].get("conclusion") != "success"
                or matching[0].get("run_attempt", origin_attempt) != origin_attempt):
            raise ValueError("original release producer lane is not successful")
    return {"artifact_id": candidate["artifact_id"], "artifact_run_id": origin_run,
            "archive_sha": candidate["archive_sha"], "output_artifacts_json": outputs}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("pack", "restore", "seal", "locate", "validate"))
    parser.add_argument("--producer", choices=tuple(PRODUCERS), default=PRODUCER)
    parser.add_argument("--stage", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--sha")
    parser.add_argument("--envelope", type=Path)
    parser.add_argument("--producer-attempt", type=int)
    args = parser.parse_args()
    try:
        if args.command == "pack":
            print(pack(args.stage, args.archive))
            return 0
        if args.command == "restore":
            restore(args.archive, args.stage, args.sha)
            return 0
        env = os.environ
        matrix = json.loads(env["MATRIX_JSON"])
        lane_identity(matrix, args.producer)
        run_id, attempt = int(env["GITHUB_RUN_ID"]), int(env["GITHUB_RUN_ATTEMPT"])
        repository_id = int(env["GITHUB_REPOSITORY_ID"])
        payload = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text())
        head_repo = payload.get("pull_request", {}).get("head", {}).get("repo", {})
        head_repository_id = int(head_repo.get("id", repository_id))
        root = Path.cwd()
        source = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        if source != env["GITHUB_SHA"]:
            raise ValueError("release artifact checkout is not exact")
        fingerprint, environment, check_name = producer_facts(root, matrix, args.producer)
        if args.command == "seal":
            if env["PRODUCER_FINGERPRINT"] != fingerprint:
                raise ValueError("release producer inputs changed after planning")
            reused = env["EVIDENCE_STATE"] == "reused"
            if not reused and env["EVIDENCE_STATE"] != "execute":
                raise ValueError("release build evidence state unavailable")
            outputs = json.loads(env["REUSED_ARTIFACTS"]) if reused else {
                PRODUCERS[args.producer][1]: {
                    "artifact_id": int(env["ARCHIVE_ID"]),
                    "archive_sha": env["ARCHIVE_SHA"],
                    "environment_sha": environment,
                    "source_sha": source,
                }
            }
            envelope = {
                "producer": args.producer, "run_id": run_id, "run_attempt": attempt, "matrix": matrix,
                "admitted_source_sha": source, "input_fingerprint": fingerprint,
                "repository_id": repository_id, "head_repository_id": head_repository_id,
                "origin_run_id": int(env["ORIGIN_RUN"]) if reused else run_id,
                "origin_run_attempt": int(env["ORIGIN_ATTEMPT"]) if reused else attempt,
                "output_artifacts": outputs,
            }
            args.envelope.write_text(json.dumps(envelope, separators=(",", ":")))
            print("output_artifacts_json=" + json.dumps(outputs, separators=(",", ":")))
            return 0
        api = GitHubActionsApi(env["GITHUB_REPOSITORY"], env["GITHUB_TOKEN"])
        if args.command == "locate":
            artifact_id, producer_attempt = locate_envelope(
                api, run_id=run_id, attempt=attempt, repository_id=repository_id,
                head_repository_id=head_repository_id, matrix=matrix, check_name=check_name,
                producer=args.producer,
            )
            print(f"artifact_id={artifact_id}\nproducer_attempt={producer_attempt}")
            return 0
        validated = validate_envelope(
            api, json.loads(args.envelope.read_text()), run_id=run_id,
            attempt=args.producer_attempt, repository_id=repository_id,
            head_repository_id=head_repository_id, matrix=matrix, source_sha=source,
            fingerprint=fingerprint, environment=environment, producer=args.producer,
        )
        for key, value in validated.items():
            print(f"{key}=" + (json.dumps(value, separators=(",", ":"))
                              if isinstance(value, dict) else str(value)))
        return 0
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError,
            TypeError, tarfile.TarError) as exc:
        print(f"release artifact transfer: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
