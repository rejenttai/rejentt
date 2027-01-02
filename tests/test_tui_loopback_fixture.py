"""Strict Ollama loopback protocol tests without a real provider."""
import http.client
import json
import os
import socket
import select
import sys
from pathlib import Path
import runpy
import threading
import unittest

OllamaFixture = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                                    "scripts" / "tui_loopback_fixture.py"))["OllamaFixture"]


class PtyProviderAdmissionTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "native PTY is Unix-only")
    def test_drains_terminal_before_provider_admission(self):
        import pty
        import socket
        import tty

        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        try:
            wait_for_provider = runpy.run_path(
                str(Path(sys.path[0]) / "smoke-opentui-entrypoint.py")
            )["wait_for_provider"]
        finally:
            sys.path.pop(0)

        master, slave = pty.openpty()
        try:
            tty.setraw(slave)
            listener, writer = socket.socketpair()
            try:
                # More than the PTY's kernel buffer: provider admission must
                # wait until the transcript reader makes forward progress.
                frame = b"x" * (256 * 1024)
                def render_then_request():
                    offset = 0
                    while offset < len(frame):
                        offset += os.write(slave, frame[offset:])
                    writer.sendall(b"1")
                worker = threading.Thread(target=render_then_request, daemon=True)
                worker.start()
                data = bytearray()
                # Old socket-only admission wait cannot make progress.
                self.assertFalse(select.select([listener], [], [], 0.15)[0])
                self.assertTrue(wait_for_provider(master, data, listener, 5))
                worker.join(1)
                self.assertFalse(worker.is_alive())
                self.assertTrue(data)
            finally:
                listener.close()
                writer.close()
        finally:
            os.close(master)
            os.close(slave)


class FixtureProtocolTests(unittest.TestCase):
    def request(self, fixture, streaming, metadata=False):
        worker = threading.Thread(target=fixture.handle_request)
        worker.start()
        try:
            client = http.client.HTTPConnection("127.0.0.1", fixture.server_port, timeout=5)
            try:
                user = {"role": "user", "content": "literal goal"}
                messages = [user]
                if metadata:
                    messages.insert(0, {"role": "system", "content": "Generate a short chat title"})
                client.request("POST", "/api/chat", json.dumps({
                    "model": "fixture-model", "stream": streaming, "messages": messages
                }))
                response = client.getresponse()
                return response.status, response.getheader("Content-Type"), response.read()
            finally:
                client.close()
        finally:
            worker.join(6)
            self.assertFalse(worker.is_alive())

    def test_strict_native_streaming_without_barrier(self):
        before, cancelled, timing = [], [], []
        with OllamaFixture([("complete_task", {"result": "done"})],
                           expected_streaming=True, literal_goal="literal goal",
                           terminal_usage=(7, 2), before_reply=before.append,
                           timing_events=timing) as fixture:
            fixture.cancel_before_reply = lambda: cancelled.append(True)
            status, mime, body = self.request(fixture, True)
            self.assertEqual((status, mime), (200, "application/x-ndjson"))
            item, final = map(json.loads, body.splitlines())
            self.assertFalse(item["done"])
            self.assertEqual(item["message"]["tool_calls"][0]["function"]["arguments"],
                             {"result": "done"})
            self.assertTrue(final["done"])
            self.assertEqual((final["prompt_eval_count"], final["eval_count"]), (7, 2))
            self.assertEqual((before, cancelled, fixture.request_count), ([0], [True], 1))
            self.assertIn("reply_written", [e for e, _ in timing])

    def test_strict_buffered_and_streaming_mismatch(self):
        for expected in (True, False):
            with OllamaFixture([("complete_task", {"result": "done"})],
                               expected_streaming=expected) as fixture:
                self.assertEqual(self.request(fixture, not expected)[0], 400)
                self.assertEqual(fixture.request_rejection, "negotiated streaming mode")
                self.assertEqual(fixture.request_count, 0)
                status, mime, _ = self.request(fixture, expected)
                self.assertEqual((status, mime), (200, "application/x-ndjson" if expected
                                                   else "application/json"))
                self.assertEqual(fixture.request_count, 1)

    def test_title_metadata_is_buffered_even_when_task_streams(self):
        events = []
        with OllamaFixture([("complete_task", {"result": "done"})],
                           expected_streaming=True, after_stream_item=lambda: events.append("item")) as fixture:
            self.assertEqual(self.request(fixture, True, metadata=True)[0], 400)
            status, mime, body = self.request(fixture, False, metadata=True)
            self.assertEqual((status, mime), (200, "application/json"))
            self.assertEqual(json.loads(json.loads(body)["message"]["content"])["title"], "Fixture chat")
            self.assertEqual((fixture.metadata_request_count, fixture.request_count, events), (1, 0, []))
            self.assertEqual(self.request(fixture, True)[0], 200)
            self.assertEqual(events, ["item"])

    def test_loopback_fixture_can_rebind_after_a_closed_streaming_connection(self):
        with OllamaFixture([("complete_task", {"result": "done"})],
                           expected_streaming=True) as fixture:
            port = fixture.server_port
            self.assertEqual(
                fixture.socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR), 1,
            )
            self.assertEqual(self.request(fixture, True)[0], 200)
        with OllamaFixture([("complete_task", {"result": "done"})],
                           port=port, expected_streaming=True) as rebound:
            self.assertEqual(rebound.server_port, port)


if __name__ == "__main__":
    unittest.main()
