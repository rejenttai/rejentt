"""Exercise the default-branch signal producer without a GitHub token or network."""

from pathlib import Path
from textwrap import dedent
import unittest
from urllib.parse import parse_qs


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/ci-completion-signal.yml"
source = dedent(WORKFLOW.read_text(encoding="utf-8").split("        run: |\n", 1)[1])
MODULE = {"__name__": "ci_signal_fixture"}
exec(compile(source, str(WORKFLOW), "exec"), MODULE)

HEAD = "a" * 40
REPO = 1434466687
PR = {
    "state": "open",
    "merged_at": "2026-12-13T14:38:24Z",
    "base": {"ref": "main", "repo": {"id": REPO}},
    "head": {"repo": {"id": REPO}, "sha": HEAD},
}


def event(name="Verify", conclusion="success", **fields):
    paths = {
        "Ubuntu local install rehearsal": ".github/workflows/ubuntu-local-install.yml",
    }
    return {
        "action": "completed",
        "workflow_run": {
            "name": name,
            "path": paths.get(name, f".github/workflows/{name.lower()}.yml"),
            "status": "completed",
            "conclusion": conclusion,
            "event": "pull_request",
            "head_repository": {"id": REPO},
            "head_sha": HEAD,
            "pull_requests": [{"number": 9}],
            **fields,
        },
    }


def check_runs():
    return [
        {
            "head_sha": HEAD,
            "name": name,
            "app": {"slug": slug},
            "id": identifier,
            "status": "completed",
            "conclusion": "success",
        }
        for identifier, (name, slug) in enumerate(MODULE["CHECKS"].items(), 1)
    ]


class SignalTests(unittest.TestCase):
    def send(self, payload, checks=None, comments=(), *, pr=PR, associated=()):
        writes = []

        def call(path, data=None):
            if path == "/pulls/9":
                return pr
            if path == f"/commits/{HEAD}/pulls?per_page=100":
                return associated
            if path.startswith("/issues/9/comments?"):
                params = parse_qs(path.split("?", 1)[1])
                page = int(params["page"][0])
                if payload["workflow_run"]["event"] == "push":
                    self.assertEqual(params["since"], ["2026-12-13T14:38:23+00:00"])
                return comments.get(page, ()) if isinstance(comments, dict) else comments
            if path == "/issues/9/comments":
                writes.append(data["body"])
                return {}
            if path.startswith(f"/commits/{HEAD}/check-runs") and checks is not None:
                return {"total_count": len(checks), "check_runs": checks}
            self.fail(f"Unexpected API call: {path}")

        MODULE["send_signal"](call, payload, REPO, wait=lambda _: None)
        return writes

    def test_ci_verdict_requires_audit_and_installation_checks(self):
        body, = self.send(event(), check_runs())
        self.assertEqual(body.splitlines()[0], f"<!-- rejentt-ci-signal:v1 {HEAD} passed -->")
        checks = check_runs()
        for required in ("audit", "rehearse-local-install"):
            with self.subTest(required=required):
                self.assertIsNone(MODULE["verdict"](
                    [check for check in checks if check["name"] != required], HEAD,
                ))

    def test_platform_scope_is_owned_by_aggregate_verify_gate(self):
        checks = check_runs()
        self.assertTrue(all(not c["name"].startswith("verify-platforms") for c in checks))
        self.assertEqual(MODULE["verdict"](checks, HEAD), "passed")
        gate = next(c for c in checks if c["name"] == "verify")
        gate["conclusion"] = "failure"
        self.assertEqual(MODULE["verdict"](checks, HEAD), "failed")
        gate["conclusion"] = "skipped"
        self.assertEqual(MODULE["verdict"](checks, HEAD), "not-passed")
        self.assertIsNone(MODULE["verdict"]([c for c in checks if c is not gate], HEAD))

    def test_missing_or_untrusted_ci_check_cannot_certify_head(self):
        checks = check_runs()
        checks[0]["app"]["slug"] = "unexpected-app"
        self.assertEqual(self.send(event(), checks), [])

    def test_audit_emits_its_own_terminal_result(self):
        for conclusion, expected in (
            ("success", "passed"),
            ("failure", "failed"),
            ("cancelled", "not-passed"),
        ):
            with self.subTest(conclusion=conclusion):
                body, = self.send(event("Audit", conclusion))
                self.assertEqual(
                    body.splitlines()[0], f"<!-- rejentt-audit-signal:v1 {HEAD} {expected} -->"
                )

    def test_audit_with_wrong_path_or_non_pr_or_fork_event_is_ignored(self):
        for fields in (
            {"path": ".github/workflows/unrelated.yml"},
            {"event": "push"},
            {"head_repository": {"id": 2}},
            {"head_sha": "b" * 40},
        ):
            with self.subTest(fields=fields):
                self.assertEqual(self.send(event("Audit", **fields)), [])

    def test_duplicate_authenticated_audit_comment_is_not_posted_again(self):
        payload = event("Audit")
        body, = self.send(payload)
        existing = {"user": {"login": "github-actions[bot]"}, "body": body}
        self.assertEqual(self.send(payload, comments=[existing]), [])


    def test_exact_main_merge_push_signals_only_its_workflow_attempt(self):
        pr = {**PR, "state": "closed", "merged": True, "merge_commit_sha": HEAD,
              "head": {"repo": {"id": REPO}, "sha": "b" * 40}}
        existing = []
        # A new terminal attempt generates a wake even when the verdict
        # returns to its original value. Replays of the same attempt do not.
        for attempt, (conclusion, expected) in enumerate((
            ("success", "passed"), ("failure", "failed"), ("success", "passed"),
            ("cancelled", "not-passed"),
        ), 1):
            with self.subTest(attempt=attempt):
                payload = event("CodeQL", conclusion, event="push", head_branch="main",
                                id=101, run_attempt=attempt, pull_requests=[{"number": 99}])
                body, = self.send(payload, pr=pr, associated=[{"number": 9}], comments=existing)
                self.assertEqual(
                    body.splitlines()[0],
                    f"<!-- rejentt-post-merge-ci-signal:v1 {HEAD} 101 {attempt} {expected} -->",
                )
                existing.append({"user": {"login": "github-actions[bot]"}, "body": body})
                self.assertEqual(self.send(
                    payload, pr=pr, associated=[{"number": 9}], comments=existing,
                ), [])

    def test_installation_push_uses_its_exact_registered_workflow_path(self):
        pr = {**PR, "state": "closed", "merged": True, "merge_commit_sha": HEAD,
              "head": {"repo": {"id": REPO}, "sha": "b" * 40}}
        payload = event("Ubuntu local install rehearsal", event="push", head_branch="main",
                        id=202, run_attempt=1)
        body, = self.send(payload, pr=pr, associated=[{"number": 9}])
        self.assertIn("Ubuntu local install rehearsal passed", body)

    def test_post_merge_finds_new_or_duplicate_signal_beyond_five_pages(self):
        pr = {**PR, "state": "closed", "merged": True, "merge_commit_sha": HEAD}
        payload = event("Verify", event="push", head_branch="main", id=101, run_attempt=1)
        unrelated = {"user": {"login": "someone"}, "body": "unrelated"}
        history = {page: [unrelated] * 100 for page in range(1, 6)}
        body, = self.send(payload, pr=pr, associated=[{"number": 9}], comments=history)
        history[6] = [{"user": {"login": "github-actions[bot]"}, "body": body}]
        self.assertEqual(self.send(payload, pr=pr, associated=[{"number": 9}], comments=history), [])

    def test_scheduled_codeql_is_not_a_main_push_signal(self):
        pr = {**PR, "state": "closed", "merged": True, "merge_commit_sha": HEAD}
        self.assertEqual(self.send(event("CodeQL", event="schedule", head_branch="main",
                                         id=101, run_attempt=1), pr=pr,
                                   associated=[{"number": 9}]), [])

    def test_noncanonical_push_does_not_post_a_signal(self):
        pr = {**PR, "state": "closed", "merged": True, "merge_commit_sha": HEAD}
        for fields in ({"head_branch": "topic"}, {"path": ".github/workflows/unrelated.yml"},
                       {"head_repository": {"id": 2}}, {"status": "in_progress"},
                       {"id": 0}, {"run_attempt": False}):
            with self.subTest(fields=fields):
                self.assertEqual(self.send(event(**{
                    "event": "push", "head_branch": "main", "id": 101, "run_attempt": 1, **fields,
                }), check_runs(), pr=pr, associated=[{"number": 9}]), [])
        for association, candidate in (
            ([], pr), ([{"number": 9}], PR),
            ([{"number": 9}], {**pr, "merged": False}),
            ([{"number": 9}], {**pr, "merge_commit_sha": "b" * 40}),
            ([{"number": 9}], {**pr, "head": {"repo": {"id": 2}, "sha": HEAD}}),
        ):
            with self.subTest(association=association, candidate=candidate):
                self.assertEqual(self.send(event(event="push", head_branch="main", id=101, run_attempt=1), check_runs(),
                                           pr=candidate, associated=association), [])


if __name__ == "__main__":
    unittest.main()
