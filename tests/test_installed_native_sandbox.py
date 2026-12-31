"""The installed read-only fixture requires actual payload denial evidence."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "smoke-installed-native-sandbox.py"
sys.path.insert(0, str(SCRIPT.parent))
SPEC = importlib.util.spec_from_file_location("installed_native_sandbox", SCRIPT)
SMOKE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SMOKE)


class InstalledNativeSandboxEvidenceTest(unittest.TestCase):
    def observation(self, payload):
        return ("Observation 1: sandboxed command Exited(1); cleanup=true recovery_hold=false\n"
                + "output: " + json.dumps(payload) + "\n")

    def test_actual_payload_denial(self):
        payload = f"touch: cannot touch '{SMOKE.OUTPUT_NAME}': Read-only file system\n"
        self.assertTrue(SMOKE.read_only_effect_verified(1, False, self.observation(payload)))
        self.assertFalse(SMOKE.read_only_effect_verified(1, True, self.observation(payload)))
        self.assertFalse(SMOKE.read_only_effect_verified(0, False, self.observation(payload)))
        mac_payload = f"touch: {SMOKE.OUTPUT_NAME}: Operation not permitted\n"
        separate = self.observation(mac_payload).replace("output: ", "stderr: ")
        self.assertTrue(SMOKE.read_only_effect_verified(1, False, separate))

    def test_namespace_failure_cannot_pass_as_read_only_payload_denial(self):
        for payload in (
            "bwrap: loopback: Failed to create NETLINK_ROUTE socket: Operation not permitted\n",
            "bwrap: Can't mount /proc: Permission denied\n",
            f"bwrap: command failed before starting touch {SMOKE.OUTPUT_NAME}\n",
            f"touch: {SMOKE.OUTPUT_NAME}: No such file or directory\n",
        ):
            with self.subTest(payload=payload):
                self.assertFalse(SMOKE.read_only_effect_verified(1, False, self.observation(payload)))

    def test_marker_in_unrelated_cli_text_is_not_payload_evidence(self):
        text = self.observation("unexpected failure") + f"touch: {SMOKE.OUTPUT_NAME}\n"
        self.assertFalse(SMOKE.read_only_effect_verified(1, False, text))


    def test_reference_home_is_private_fresh_and_cleaned_after_exception(self):
        with patch.dict(SMOKE.os.environ, {"RUNNER_TEMP": str(SCRIPT.parent)}):
            with self.assertRaisesRegex(RuntimeError, "controlled"):
                with SMOKE.isolated_reference_home() as home:
                    self.assertTrue(home.is_dir())
                    self.assertEqual(home.parent, SCRIPT.parent.resolve())
                    self.assertEqual(home.stat().st_mode & 0o777, 0o700)
                    with SMOKE.isolated_reference_home() as other:
                        self.assertNotEqual(home, other)
                    self.assertFalse(other.exists())
                    (home / "config.toml").write_text("fixture")
                    raise RuntimeError("controlled")
            self.assertFalse(home.exists())

    def test_reference_home_rejects_system_temp_and_its_alias(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            with tempfile.TemporaryDirectory(dir=SCRIPT.parent) as local:
                alias = Path(local) / "alias"
                alias.symlink_to(directory, target_is_directory=True)
                for parent in (directory, str(alias)):
                    with self.subTest(parent=parent), patch.dict(
                        SMOKE.os.environ, {"RUNNER_TEMP": parent}
                    ):
                        with self.assertRaisesRegex(RuntimeError, "non-system-temp"):
                            with SMOKE.isolated_reference_home():
                                self.fail("system-temp reference home accepted")

    def test_bundled_reference_uses_private_empty_search_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env = SMOKE.reference_environment(root, root / "home", True)
            path = Path(env["PATH"])
            self.assertEqual(path.parent, root)
            self.assertTrue(path.is_dir())
            self.assertEqual(list(path.iterdir()), [])
            self.assertNotEqual(env["PATH"], SMOKE.os.defpath)

    def test_reference_pin_check_requires_digest_specific_payload_denial(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "codex"
            binary.write_bytes(b"reference")
            resources = root / "codex-resources"
            resources.mkdir()
            helper = resources / "bwrap"
            helper.write_bytes(b"original")

            def run(args, **kwargs):
                self.assertNotEqual(Path(args[0]), binary)
                private = Path(args[0]).parent / "codex-resources" / "bwrap"
                self.assertEqual(private.read_bytes(), b"original\0")
                self.assertEqual(list(Path(kwargs["env"]["PATH"]).iterdir()), [])
                return SMOKE.subprocess.CompletedProcess(args, 8, "", "bundled bubblewrap digest mismatch")

            with patch.object(SMOKE.subprocess, "run", side_effect=run):
                SMOKE.verify_bundled_reference_pin(binary)
            self.assertEqual(helper.read_bytes(), b"original")
            for code, diagnostic in ((1, "Permission denied"), (1, "bundled bubblewrap digest mismatch"),
                                     (0, "bundled bubblewrap digest mismatch")):
                with patch.object(SMOKE.subprocess, "run", return_value=SMOKE.subprocess.CompletedProcess([], code, "", diagnostic)):
                    with self.assertRaisesRegex(RuntimeError, "not rejected"):
                        SMOKE.verify_bundled_reference_pin(binary)


class NativeWrapperTimingTest(unittest.TestCase):
    @staticmethod
    def request(model, messages):
        connection = http.client.HTTPConnection("127.0.0.1", model.server_port, timeout=5)
        try:
            connection.request("POST", "/api/chat", json.dumps({
                "model": "fixture-model", "stream": False, "messages": messages,
            }), {"Content-Type": "application/json"})
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_actual_fixture_requests_have_ordered_opt_in_timestamps(self):
        for count in (1, 2):
            replies = [("exec_command", {"argv": []})] * count
            goal = [{"role": "user", "content": SMOKE.GOAL}]
            results = []
            for events in (None, []):
                with SMOKE.OllamaFixture(replies, literal_goal=SMOKE.GOAL,
                                         timing_events=events) as model:
                    def request_all():
                        return [self.request(model, goal) for _ in replies]

                    with ThreadPoolExecutor(max_workers=1) as executor:
                        future = executor.submit(request_all)
                        model.step(count)
                        results.append(future.result(timeout=5))
                    self.assertEqual(model.request_count, count)
                    self.assertEqual(model.metadata_request_count, 0)
                if events is not None:
                    self.assertEqual([name for name, _ in events],
                                     ["accepted_dispatch", "post_entry",
                                      "request_validated", "reply_written"] * count)
                    stamps = [stamp for _, stamp in events]
                    self.assertTrue(all(stamp > 0 for stamp in stamps))
                    self.assertEqual(stamps, sorted(stamps))
            self.assertEqual(results[0], results[1])
            self.assertTrue(all(status == 200 for status, _ in results[1]))

    def test_rejected_request_is_not_recorded_as_valid_reply(self):
        events = []
        with SMOKE.OllamaFixture([("exec_command", {})], literal_goal=SMOKE.GOAL,
                                 timing_events=events) as model:
            with ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(self.request, model, [])
                model.handle_request()
                self.assertEqual(future.result(timeout=5)[0], 400)
            self.assertEqual(model.request_count, 0)
            self.assertIsNotNone(model.request_rejection)
        self.assertEqual([name for name, _ in events],
                         ["accepted_dispatch", "post_entry"])

    def test_literal_goal_requires_a_user_message_even_in_escaped_history(self):
        goal = "first line\nsecond line"
        escaped = json.dumps(goal, ensure_ascii=False)[1:-1]

        def send(messages):
            with SMOKE.OllamaFixture([("exec_command", {})], literal_goal=goal) as model:
                with ThreadPoolExecutor(max_workers=1) as executor:
                    future = executor.submit(self.request, model, messages)
                    model.handle_request()
                    response = future.result(timeout=5)
                return response[0], model.request_count

        self.assertEqual(send([{"role": "system", "content": escaped}]), (400, 0))
        self.assertEqual(send([{"role": "user", "content": escaped}]), (200, 1))

    def test_pair_order_warmups_and_raw_summary_remain_intact(self):
        def measure(cli, mode, bundled, codex, reference_first, timing_details):
            index = timing_details["pair_index"]
            self.assertEqual(reference_first, bool(index % 2))
            elapsed = index * 1_000_000
            timing_details.update(elapsed_ns=elapsed, events=[])
            return elapsed, elapsed * 2

        with patch.object(SMOKE, "verify_mode", side_effect=measure) as mocked:
            results, traces = SMOKE.measure_native_wrapper(None, Path("reference"), True, 30)
        self.assertEqual(mocked.call_count, 70)
        for mode in ("read-only", "workspace-write"):
            self.assertEqual(results[mode]["rejentt"]["raw_ms"], list(range(5, 35)))
            self.assertEqual(results[mode]["rejentt"]["median_ms"], 19.5)
            self.assertEqual(results[mode]["rejentt"]["p95_ms"], 33)
            self.assertEqual(results[mode]["codex"]["p95_ms"], 66)
            self.assertEqual([trace["pair_index"] for trace in traces[mode]], list(range(5, 35)))
            self.assertTrue(traces[mode][0]["reference_first"])
            self.assertEqual([trace["elapsed_ns"] / 1e6 for trace in traces[mode]],
                             results[mode]["rejentt"]["raw_ms"])


    def test_standalone_timings_report_only_rejentt_samples(self):
        with patch.object(SMOKE, "verify_mode", return_value=(2_000_000, None)):
            results, _ = SMOKE.measure_native_wrapper(None, None, True, 30)
        for timings in results.values():
            self.assertEqual(set(timings), {"rejentt"})
            self.assertEqual(timings["rejentt"]["raw_ms"], [2] * 30)

    def test_verify_mode_only_records_after_strict_payload_evidence(self):
        payload = f"touch: cannot touch '{SMOKE.OUTPUT_NAME}': Read-only file system"
        output = ("sandboxed command Exited(1); cleanup=true recovery_hold=false\n"
                  + "output: " + json.dumps(payload))
        for valid in (True, False):
            with self.subTest(valid=valid), patch.object(
                SMOKE.OllamaFixture, "step"
            ), patch.object(SMOKE.subprocess, "Popen") as popen:
                child = popen.return_value.__enter__.return_value
                child.returncode = 1
                child.poll.return_value = 1
                child.communicate.return_value = (output if valid else "setup failed", "")
                details = {}
                if valid:
                    elapsed, _ = SMOKE.verify_mode(
                        Path("/fixture"), "read-only", True, None, timing_details=details)
                    self.assertEqual(elapsed, details["elapsed_ns"])
                    self.assertEqual(
                        [event["phase"] for event in details["events"]],
                        ["spawn_returned", "fixture_step_returned", "communicate_returned"])
                    offsets = [event["offset_ns"] for event in details["events"]]
                    self.assertEqual(offsets, sorted(offsets))
                    self.assertTrue(all(0 <= offset <= elapsed for offset in offsets))
                else:
                    with self.assertRaisesRegex(RuntimeError, "boundary failed"):
                        SMOKE.verify_mode(Path("/fixture"), "read-only", True, None,
                                          timing_details=details)
                    self.assertEqual(details, {})


class ActiveNativeMemoryHarnessTest(unittest.TestCase):
    def test_marker_is_output_not_command_literal(self):
        self.assertNotIn(SMOKE.ACTIVE_MEMORY_MARKER, SMOKE.ACTIVE_MEMORY_COMMAND)

    def test_real_fixed_waiting_shell_memory_harness_only(self):
        # This is deliberately a host-side measurement helper test, not native sandbox evidence.
        with SMOKE.subprocess.Popen(
            ["/bin/sh", "-c", SMOKE.ACTIVE_MEMORY_COMMAND],
            stdin=SMOKE.subprocess.PIPE, stdout=SMOKE.subprocess.PIPE,
            stderr=SMOKE.subprocess.PIPE,
        ) as child:
            try:
                SMOKE.read_active_marker(child)
                samples = SMOKE.active_memory_samples(child, require_descendant=False)
            finally:
                stdout, stderr = child.communicate(input=b"process-session-input\n", timeout=5)
            self.assertEqual(child.returncode, 0)
            self.assertEqual(stdout, b"stdin:process-session-input\nprocess-stdout-marker\n")
            self.assertEqual(stderr, b"process-stderr-marker\n")
        self.assertEqual([sample["target_seconds"] for sample in samples],
                         list(SMOKE.ACTIVE_SAMPLE_SECONDS))
        for sample in samples:
            self.assertGreater(sample["sum_resident_bytes"], 0)
            self.assertGreaterEqual(sample["shell_count"], 1)
            self.assertGreaterEqual(sample["seconds_after_sampling_window_before_snapshot"],
                                    sample["target_seconds"])
            self.assertGreaterEqual(sample["seconds_after_sampling_window_after_snapshot"],
                                    sample["seconds_after_sampling_window_before_snapshot"])

    def test_busy_cpu_formats_and_strict_progress(self):
        for raw, expected in (("00:00:01", 1), ("0:01.23", 1.23),
                              ("1-02:03:04", 93784), ("01:02:03", 3723)):
            self.assertAlmostEqual(SMOKE.parse_cpu_seconds(raw), expected)
        for malformed in ("", "NaN", "0:inf", "-1:00"):
            with self.assertRaises(ValueError):
                SMOKE.parse_cpu_seconds(malformed)
        def samples(*clocks):
            return [{"shell_cpu_seconds": clock} for clock in clocks]
        self.assertEqual(SMOKE.require_busy_cpu_progress(
            samples({"5": 0}, {"5": 1}, {"5": 2})), 2)
        for invalid in (samples({"5": 1}, {"5": 1}),
                        samples({"5": 1}, {"6": 2}),
                        samples({"5": 0}, {"6": 1}, {"5": 2}),
                        samples({"5": 1}, {"5": 0}, {"5": 2}),
                        samples({"5": 0})):
            with self.assertRaises(RuntimeError):
                SMOKE.require_busy_cpu_progress(invalid)

    def test_live_workload_report_does_not_claim_continuous_cpu_or_lifetime_peak(self):
        # A final CPU plateau is allowed: the shell may be waiting for stdin.
        samples = [{"shell_cpu_seconds": {"5": cpu}, "sum_resident_bytes": rss}
                   for cpu, rss in ((0, 100), (1, 200), (1, 150))]
        report = SMOKE.live_workload_resource_report(True, 1000, {
            "rejentt": samples, "codex": samples,
        })
        self.assertFalse(report["continuous_compute_proven"])
        self.assertFalse(report["arithmetic_completion_time_observed"])
        self.assertIn("may include time waiting for stdin", report["sampling_scope"])
        self.assertIn("not lifetime high-water", report["memory_scope"])
        self.assertIn("some CPU progress", report["cpu_scope"])
        self.assertEqual(report["peak_sampled_rss_bytes"], {"rejentt": 200, "codex": 200})
        self.assertEqual(report["observed_shell_cpu_delta_seconds"], {"rejentt": 1, "codex": 1})
        with self.assertRaisesRegex(RuntimeError, "samples incomplete"):
            SMOKE.live_workload_resource_report(True, 1000, {"rejentt": samples})
        with self.assertRaisesRegex(RuntimeError, "sample count incomplete"):
            SMOKE.live_workload_resource_report(True, 1000, {
                "rejentt": samples, "codex": samples[:-1],
            })

    def test_actual_host_busy_helper_without_native_claim(self):
        # Real harmless local shell only: not native qualification.
        count, calibration = SMOKE.calibrate_busy_iterations()
        self.assertGreater(calibration, 0)
        self.assertLessEqual(count, SMOKE.BUSY_MAX_ITERATIONS)
        command = ('printf "%s%s\\n" NATIVE_RSS_ READY_V1; '
                   + SMOKE.busy_loop(count) + SMOKE.PROCESS_SESSION_COMMAND)
        self.assertNotIn(SMOKE.ACTIVE_MEMORY_MARKER, command)
        self.assertNotIn(f"busy:{count}", command)
        with SMOKE.bounded_fixture_process(
            ["/bin/sh", "-c", command],
            stdin=SMOKE.subprocess.PIPE, stdout=SMOKE.subprocess.PIPE,
            stderr=SMOKE.subprocess.PIPE,
        ) as child:
            try:
                SMOKE.read_active_marker(child)
                samples = SMOKE.active_memory_samples(child, require_descendant=False, busy=True)
            finally:
                stdout, stderr = child.communicate(input=b"process-session-input\n", timeout=15)
            self.assertEqual(child.returncode, 0)
            self.assertEqual(stdout, f"busy:{count}\nstdin:process-session-input\nprocess-stdout-marker\n".encode())
            self.assertEqual(stderr, b"process-stderr-marker\n")
        self.assertEqual([s["target_seconds"] for s in samples], list(SMOKE.BUSY_SAMPLE_SECONDS))
        self.assertTrue(all(s["sum_resident_bytes"] > 0 for s in samples))
        self.assertGreater(SMOKE.require_busy_cpu_progress(samples), 0)
        print(f"HOST_HELPER_ONLY iterations={count} calibration={calibration:.6f}s samples={samples}")

    def test_missing_shell_and_missing_tree_are_not_zero_rss(self):
        with SMOKE.subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.stdin.read()"],
            stdin=SMOKE.subprocess.PIPE, stdout=SMOKE.subprocess.PIPE,
            stderr=SMOKE.subprocess.PIPE,
        ) as child:
            try:
                with patch.object(SMOKE, "ACTIVE_SAMPLE_SECONDS", (0,)):
                    with self.assertRaisesRegex(RuntimeError, "shell payload not observed"):
                        SMOKE.active_memory_samples(child, require_descendant=True)
            finally:
                child.communicate(timeout=5)
        with patch.object(SMOKE, "ACTIVE_SAMPLE_SECONDS", (0,)):
            with self.assertRaisesRegex(RuntimeError, "exited before RSS sampling"):
                SMOKE.active_memory_samples(child, require_descendant=True)

    def test_callback_is_only_invoked_for_valid_nonmetadata_reply(self):
        calls = []
        replies = [("exec_command", {}), ("complete_task", {})]
        goal = [{"role": "user", "content": SMOKE.GOAL}]
        with SMOKE.OllamaFixture(replies, literal_goal=SMOKE.GOAL,
                                 before_reply=calls.append) as model:
            with ThreadPoolExecutor(max_workers=1) as executor:
                rejected = executor.submit(NativeWrapperTimingTest.request, model, [])
                model.handle_request()
                self.assertEqual(rejected.result(timeout=5)[0], 400)
                self.assertEqual(calls, [])
                for index in range(2):
                    accepted = executor.submit(NativeWrapperTimingTest.request, model, goal)
                    model.handle_request()
                    self.assertEqual(accepted.result(timeout=5)[0], 200)
                    self.assertEqual(calls, list(range(index + 1)))


    def test_bounded_drain_rejects_pipe_inherited_by_live_descendant(self):
        # The harmless descendant has a fixed lifetime and writes a local
        # completion marker. No process-group termination or native sandbox claim.
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "descendant-finished"
            descendant = ("from pathlib import Path; import sys, time; "
                          "time.sleep(2.0); Path(sys.argv[1]).write_text('done')")
            launcher = ("import subprocess, sys; "
                        "subprocess.Popen([sys.executable, '-c', sys.argv[1], sys.argv[2]]); "
                        "print('descendant started', flush=True); "
                        "sys.stdin.read()")
            with SMOKE.bounded_fixture_process(
                [sys.executable, "-c", launcher, descendant, str(marker)],
                stdin=SMOKE.subprocess.PIPE, stdout=SMOKE.subprocess.PIPE,
                stderr=SMOKE.subprocess.PIPE,
            ) as child:
                self.assertTrue(SMOKE.select.select([child.stdout], [], [], 5)[0])
                self.assertEqual(child.stdout.readline(), b"descendant started\n")
                started = SMOKE.perf_counter_ns()
                with self.assertRaisesRegex(RuntimeError, "process cleanup unknown"):
                    SMOKE.stop_fixture_child(child, timeout=0.1)
                elapsed = (SMOKE.perf_counter_ns() - started) / 1e9
                self.assertLess(elapsed, 1.5)
                print(f"HOST_HELPER_ONLY bounded descendant-pipe drain returned in {elapsed:.6f}s")
                self.assertIsNotNone(child.poll())
                self.assertTrue(child.stdout.closed)
                self.assertTrue(child.stderr.closed)
                self.assertFalse(marker.exists())
            deadline = SMOKE.perf_counter_ns() + 4_000_000_000
            while not marker.exists() and SMOKE.perf_counter_ns() < deadline:
                SMOKE.sleep(0.02)
            self.assertEqual(marker.read_text(), "done")

    def test_bounded_drain_collects_owned_launcher_without_descendant(self):
        with SMOKE.bounded_fixture_process(
            [sys.executable, "-c", "import sys; sys.stdin.read()"],
            stdin=SMOKE.subprocess.PIPE, stdout=SMOKE.subprocess.PIPE,
            stderr=SMOKE.subprocess.PIPE,
        ) as child:
            stdout, stderr = SMOKE.stop_fixture_child(child)
            self.assertEqual((stdout, stderr), (b"", b""))
            self.assertIsNotNone(child.poll())


    def test_context_wait_timeout_reports_unknown_cleanup(self):
        with patch.object(SMOKE.subprocess, "Popen") as popen:
            child = popen.return_value
            child.poll.return_value = None
            child.wait.side_effect = SMOKE.subprocess.TimeoutExpired("fixture", 2)
            with self.assertRaisesRegex(RuntimeError, "launcher wait timed out; process cleanup unknown"):
                with SMOKE.bounded_fixture_process(["fixture"]):
                    pass
            child.wait.assert_called_once_with(timeout=SMOKE.FIXTURE_DRAIN_TIMEOUT_SECONDS)
            child.kill.assert_called_once()
            child.stdin.close.assert_called_once()
            child.stdout.close.assert_called_once()
            child.stderr.close.assert_called_once()
