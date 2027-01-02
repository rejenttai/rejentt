"""One bounded, credential-free local provider fixture for the native TUI smoke."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket
import threading
import time


_REQUEST_SECONDS = 5


class OllamaFixture(HTTPServer):
    # HTTPServer enables address reuse for these local synthetic test fixtures.

    def __init__(
        self,
        replies,
        *,
        port=0,
        terminal_usage=None,
        literal_goal=None,
        expected_messages=None,
        timing_events=None,
        before_reply=None,
        after_stream_item=None,
        expected_streaming=False,
        validate_task_request=None,
    ):
        super().__init__(("127.0.0.1", port), _OllamaHandler)
        self.terminal_usage = terminal_usage
        self.literal_goal = literal_goal
        self.expected_messages = expected_messages or []
        self.timeout = _REQUEST_SECONDS
        self.replies = iter(replies)
        self.request_count = 0
        self.metadata_request_count = 0
        self.request_rejection = None
        self.timing_events = timing_events
        self.before_reply = before_reply
        self.after_stream_item = after_stream_item
        self.expected_streaming = expected_streaming
        self.validate_task_request = validate_task_request
        self.cancel_before_reply = None

    @property
    def endpoint(self):
        return f"http://127.0.0.1:{self.server_port}"

    def step(self, expected_requests, *, expected_metadata_requests=0):
        # A first chat turn starts a bounded, tool-free title request beside
        # the actual task decision. Serve both through this single-threaded
        # fixture so test order does not depend on which connection arrives
        # first. Metadata requests do not consume task replies or history.
        deadline = time.monotonic() + 2 * _REQUEST_SECONDS
        while (
            self.request_count < expected_requests
            or self.metadata_request_count < expected_metadata_requests
        ) and time.monotonic() < deadline:
            self.handle_request()
        if (
            self.request_count != expected_requests
            or self.metadata_request_count != expected_metadata_requests
        ):
            reason = self.request_rejection or "no accepted fixture request"
            raise RuntimeError(
                "the CLI did not make the expected fixture requests: "
                f"actions={self.request_count}/{expected_requests}, "
                f"metadata={self.metadata_request_count}/{expected_metadata_requests}: {reason}"
            )

    def record_timing(self, event):
        if self.timing_events is not None:
            self.timing_events.append((event, time.perf_counter_ns()))

    def process_request(self, request, client_address):
        self.record_timing("accepted_dispatch")
        # An inactivity timeout does not limit the entire exchange. Close the
        # accepted connection at the deadline so the synchronous step returns.
        deadline = threading.Timer(_REQUEST_SECONDS, _disconnect, args=(request,))
        deadline.start()
        try:
            super().process_request(request, client_address)
        finally:
            deadline.cancel()
            deadline.join()


def _disconnect(request):
    try:
        request.shutdown(socket.SHUT_RDWR)
    except OSError:
        # The handler may have already closed the connection.
        pass


class _OllamaHandler(BaseHTTPRequestHandler):
    # Also bound header parsing, which runs before do_POST.
    timeout = _REQUEST_SECONDS

    def log_message(self, *_):
        pass

    def do_POST(self):
        self.server.record_timing("post_entry")
        stage = "body"
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 64 * 1024:
                raise ValueError("unexpected request size")
            request = json.loads(self.rfile.read(length))
            stage = "route, headers, model, or streaming mode"
            if (
                self.path != "/api/chat"
                or self.headers.get("Authorization") is not None
                or request["model"] != "fixture-model"
                or not isinstance(request.get("stream"), bool)
            ):
                raise ValueError("unexpected local fixture request")
            stage = "literal goal"
            if self.server.literal_goal is not None:
                literal_goal_forms = (
                    self.server.literal_goal,
                    json.dumps(self.server.literal_goal, ensure_ascii=False)[1:-1],
                )
                if not any(
                    goal_form in (item.get("content") or "")
                    for goal_form in literal_goal_forms
                    for item in request.get("messages", ())
                    if item.get("role") == "user"
                ):
                    raise ValueError("unexpected literal goal")
            metadata = any(
                item.get("role") == "system"
                and "short chat title" in (item.get("content") or "")
                for item in request.get("messages", ())
            )
            stage = "negotiated streaming mode"
            if request["stream"] is not (not metadata and self.server.expected_streaming):
                raise ValueError("unexpected negotiated streaming mode")
            if metadata:
                reply = None
            else:
                expected = (
                    self.server.expected_messages[self.server.request_count]
                    if self.server.request_count < len(self.server.expected_messages)
                    else ()
                )
                messages = request.get("messages", ())
                if any(
                    not any(
                        token in (item.get("content") or "")
                        for item in messages
                    )
                    for token in expected
                ):
                    raise ValueError("unexpected conversation history")
                if self.server.validate_task_request is not None:
                    stage = "fixture native observation"
                    self.server.validate_task_request(self.server.request_count, request)
                stage = "fixture reply count"
                reply = next(self.server.replies)
        except (ValueError, KeyError, TypeError, StopIteration, TimeoutError):
            self.server.request_rejection = stage
            self.send_error(400, "unexpected local fixture request")
            return
        self.server.record_timing("request_validated")
        if metadata:
            response = {
                "message": {
                    "role": "assistant",
                    "content": json.dumps({"title": "Fixture chat"}),
                },
                "done": True,
                "done_reason": "stop",
            }
        elif reply is None:
            self.send_error(503, "SYNTHETIC_ONLY-provider-unavailable")
            self.server.request_count += 1
            return
        else:
            name, arguments = reply
            response = {
                "message": {
                    "role": "assistant",
                    "tool_calls": [{"function": {"name": name, "arguments": arguments}}],
                }
            }
        if self.server.terminal_usage is not None:
            prompt, output = self.server.terminal_usage
            response.update(done=True, prompt_eval_count=prompt, eval_count=output)
        if not metadata and self.server.before_reply is not None:
            self.server.before_reply(self.server.request_count)
        cancel, self.server.cancel_before_reply = self.server.cancel_before_reply, None
        if cancel is not None:
            cancel()
        if not metadata and self.server.expected_streaming:
            # Split two real protocol records at a host-controlled barrier. The
            # test must observe a provisional result while final usage/settlement
            # is still withheld; sleeping after a complete HTTP response cannot
            # prove this.
            item = {"message": response["message"], "done": False}
            final = {"message": {"role": "assistant", "content": ""}, "done": True,
                     "done_reason": "stop"}
            if self.server.terminal_usage is not None:
                final["prompt_eval_count"], final["eval_count"] = self.server.terminal_usage
            frames = [(json.dumps(x) + "\n").encode() for x in (item, final)]
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.send_header("Content-Length", str(sum(map(len, frames))))
                self.end_headers()
                self.wfile.write(frames[0])
                self.wfile.flush()
                if self.server.after_stream_item is not None:
                    self.server.after_stream_item()
                self.wfile.write(frames[1])
                self.wfile.flush()
                self.server.record_timing("reply_written")
            except (BrokenPipeError, ConnectionResetError):
                if cancel is None:
                    raise
            self.server.request_count += 1
            return
        body = json.dumps(response).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.server.record_timing("reply_written")
        except (BrokenPipeError, ConnectionResetError):
            if cancel is None:
                raise
        if metadata:
            self.server.metadata_request_count += 1
        else:
            self.server.request_count += 1
