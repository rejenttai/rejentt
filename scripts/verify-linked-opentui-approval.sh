#!/usr/bin/env bash
# Controlled linked Core-to-native-renderer and separately staged ordinary
# managed candidate qualification. No default package capability is activated.
set -euo pipefail
if [[ $# != 0 || "$(uname -s)/$(uname -m)" != Linux/x86_64 ]]; then
  echo 'Linked approval qualification requires Linux x86-64 and no arguments.' >&2
  exit 2
fi
: "${REJENTT_OPENTUI_NO_VIDEO_DIR:?verified OpenTUI stage required}"
: "${CARGO_TARGET_DIR:?isolated qualification target required}"
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
manifest="$root/examples/opentui-shell/Cargo.toml"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
cargo +1.94.1 test --locked --manifest-path "$manifest" --features linked-approval-fixture -- --test-threads=1
# Full suite success alone does not establish that the opt-in tests ran.
# Demand exact linked Core-origin native UI and bounded relay cases without skips.
for test_name in \
  linked_core_request_uses_complete_native_dialog_and_exact_one_shot \
  linked_core_owner_relay_full_disconnect_and_cancel_all_deny \
  linked_core_request_is_denied_by_stale_scope_or_terminal_disconnection; do
  bash "$root/scripts/verify-native-test.sh" \
    cargo +1.94.1 test --locked --manifest-path "$manifest" \
    --features linked-approval-fixture --bin rejentt-opentui-shell \
    "runtime_chat::tests::linked_network_presentation::$test_name" -- --exact
done

# Require actual ordinary renderer admission through the trusted installed runner,
# without the fixed linked qualification feature or a fixture-only host grant.
: "${REJENTT_TEST_PINNED_BWRAP:?verified bundled Bubblewrap required}"
: "${REJENTT_BWRAP_SHA256:?bundled helper digest required}"
test "$(sha256sum "$REJENTT_TEST_PINNED_BWRAP" | cut -d' ' -f1)" = "$REJENTT_BWRAP_SHA256"
cargo +1.94.1 build --locked --manifest-path "$root/Cargo.toml" --features managed-network-runtime --bin rejentt-sandbox-runner
fixture=$(mktemp -d)
provider_pid=
cleanup() {
  if [[ -n "$provider_pid" ]]; then kill "$provider_pid" 2>/dev/null || :; wait "$provider_pid" 2>/dev/null || :; fi
  rm -rf -- "$fixture"
}
trap cleanup EXIT
mkdir -m 0700 "$fixture/installed" "$fixture/workspace" "$fixture/config" "$fixture/home"
mkdir -m 0700 "$fixture/config/rejentt" "$fixture/config/rejentt/rules"
(umask 077; cat > "$fixture/config/rejentt/config.toml" <<'TOML'
provider = "ollama"
model = "qwen3"
[features.network_proxy]
enabled = true
TOML
cat > "$fixture/config/rejentt/rules/owner.rules" <<'RULES'
prefix_rule(pattern = ["/usr/bin/python3"], decision = "allow")
network_rule(host = "127.0.0.1", protocol = "http", decision = "allow")
RULES
)
cat > "$fixture/workspace/managed-probe.py" <<'PYTHON'
import os, socket, urllib.parse
proxy = urllib.parse.urlsplit(os.environ["HTTP_PROXY"])
with socket.create_connection((proxy.hostname, proxy.port), timeout=20) as conn:
    conn.sendall(b"CONNECT owner-review.invalid:443 HTTP/1.1\r\nHost: owner-review.invalid:443\r\nConnection: close\r\n\r\n")
    data = b""
    while not data.endswith(b"\r\n\r\n") and len(data) < 8192:
        byte = conn.recv(1)
        if not byte:
            break
        data += byte
    assert data.split()[1] == b"403", data
with open("managed-proof.txt", "x") as proof:
    proof.write("denied")
print("MANAGED_RENDERER_OWNER_DENIED")
PYTHON
# Use a bounded local Ollama-compatible fixture. Completion requires the
# actual sandboxed process observation and cleanup result, not request count.
python3 -u - "$fixture" <<'PYTHON' > "$fixture/provider.log" 2>&1 &
import json, pathlib, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
root = pathlib.Path(sys.argv[1])
class Provider(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10)
    def response(self, result):
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        assert self.path == "/api/tags", self.path
        self.response({"models": [{"name":"qwen3"}]})
    def do_POST(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            data = bytearray()
            while True:
                size = int(self.rfile.readline(100).split(b";")[0], 16)
                assert len(data) + size <= 2 * 1024 * 1024
                if size == 0:
                    break
                data.extend(self.rfile.read(size))
                assert self.rfile.read(2) == b"\r\n"
        else:
            size = int(self.headers["Content-Length"])
            assert 0 < size <= 2 * 1024 * 1024
            data = self.rfile.read(size)
        request = json.loads(data)
        if self.path == "/api/show":
            return self.response({"thinking": {"values": [False]}})
        assert self.path == "/api/chat", self.path
        if not request.get("tools"):
            return self.response({"message": {"role": "assistant", "content": '{"title":"Managed native renderer"}'}, "done": True})
        prompt = request["messages"][1]["content"]
        _, observations = prompt.split("Prior workspace observations (JSON):\n", 1)
        observed = json.loads(observations.splitlines()[0])
        if not observed:
            name = "exec_command"
            args = {"executable":"/usr/bin/python3", "argv":["managed-probe.py"], "workdir":str(root / "workspace")}
        else:
            process = observed[-1]["result"]
            assert process["profile"] == "sandboxed_exec_command_v1", process
            assert process["outcome"] == {"exited":0}, process
            assert process["cleanup_confirmed"] is True, process
            assert "MANAGED_RENDERER_OWNER_DENIED" in json.dumps(process), process
            name = "complete_task"
            args = {"result":"managed native result checked"}
        self.response({"message": {"role":"assistant", "tool_calls":[{"id":name,"function":{"name":name,"arguments":args}}]}, "done":True})
with HTTPServer(("127.0.0.1", 11434), Provider) as server:
    (root / "provider-ready").touch()
    server.serve_forever()
PYTHON
provider_pid=$!
for _ in $(seq 1 100); do [[ -f "$fixture/provider-ready" ]] && break; kill -0 "$provider_pid"; sleep 0.05; done
test -f "$fixture/provider-ready"
# Identify the direct candidate test binary and package it next to the pinned
# native runner and bundled helper. The normal installed route requires no env grant.
cargo +1.94.1 test --locked --manifest-path "$manifest" --features managed-network-runtime --bin rejentt-opentui-shell --no-run --message-format=json > "$fixture/artifacts.jsonl"
renderer=$(python3 -c 'import json,sys; paths={r["executable"] for r in map(json.loads,open(sys.argv[1])) if r.get("reason")=="compiler-artifact" and r.get("target",{}).get("name")=="rejentt-opentui-shell" and r.get("profile",{}).get("test") and r.get("executable")}; assert len(paths)==1,paths; print(paths.pop())' "$fixture/artifacts.jsonl")
install -m 0755 "$renderer" "$fixture/installed/rejentt-tui"
install -m 0755 "$CARGO_TARGET_DIR/debug/rejentt-sandbox-runner" "$fixture/installed/rejentt-sandbox-runner"
install -m 0755 "$REJENTT_TEST_PINNED_BWRAP" "$fixture/installed/rejentt-bwrap"
sha256sum "$fixture/installed/"*
(cd "$fixture/workspace"; env -i PATH=/usr/bin:/bin HOME="$fixture/home" XDG_CONFIG_HOME="$fixture/config" \
  bash "$root/scripts/verify-native-test.sh" "$fixture/installed/rejentt-tui" \
  runtime_chat::tests::ordinary_managed_renderer_uses_exact_live_owner_denial --exact --ignored --nocapture) || { cat "$fixture/provider.log"; exit 1; }
