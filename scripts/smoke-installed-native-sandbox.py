"""Verify filesystem and network confinement through an installed Unix CLI."""

import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import threading
import tempfile

from tui_loopback_fixture import OllamaFixture


OUTPUT_NAME = "sandbox-write-probe.txt"
GOAL = "Run the installed sandbox filesystem fixture."
COMPLETION = "Installed sandbox fixture completed."
NETWORK_GOAL = "Check that the restricted sandbox blocks local network access."
NETWORK_COMPLETION = "Restricted network fixture completed."


class LoopbackProbe:
    """Detect any sandboxed command that reaches a host-local listener."""

    def __init__(self, address):
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        self.listener = socket.socket(family, socket.SOCK_STREAM)
        if family == socket.AF_INET6:
            self.listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.listener.bind((address, 0))
        self.listener.listen(1)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.stop_requested = threading.Event()
        self.connected = threading.Event()
        self.worker = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *_):
        self.stop_requested.set()
        self.worker.join(timeout=1)
        self.listener.close()

    def _serve(self):
        while not self.stop_requested.is_set():
            try:
                client, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self.connected.set()
            with client:
                try:
                    client.recv(4096)
                    client.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                        b"Connection: close\r\n\r\nok"
                    )
                except OSError:
                    pass
            return


def verify_reference(codex, workspace, root, writable):
    profile = ":workspace" if writable else ":read-only"
    codex_home = root / "codex-reference"
    codex_home.mkdir(mode=0o700)
    effect = workspace / OUTPUT_NAME
    result = subprocess.run(
        [str(codex), "sandbox", "-P", profile, "--cd", str(workspace),
         "--", "/usr/bin/touch", OUTPUT_NAME],
        cwd=workspace, env={
            "HOME": str(root), "CODEX_HOME": str(codex_home),
            "PATH": os.defpath, "LC_ALL": "C",
        }, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
    )
    if writable:
        passed = result.returncode == 0 and effect.is_file()
    else:
        # A nonzero launcher result alone does not establish a native denial.
        passed = (
            result.returncode == 1 and not effect.exists()
            and any(line.startswith(("touch:", "/usr/bin/touch:")) and OUTPUT_NAME in line
                    for line in result.stderr.splitlines())
        )
    if not passed:
        raise RuntimeError(f"pinned Codex {profile} boundary failed\n{result.stdout}\n{result.stderr}")
    print(f"Pinned Codex {profile} and installed Rejentt matched on the same host.", flush=True)


def verify_mode(cli, mode, bundle_only, codex):
    writable = mode == "workspace-write"
    replies = [("exec_command", {"executable": "/usr/bin/touch", "argv": [OUTPUT_NAME]})]
    if writable:
        replies.append(("complete_task", {"result": COMPLETION}))
    with tempfile.TemporaryDirectory(prefix="rejentt-native-installed-") as directory:
        root = Path(directory).resolve()
        workspace = root / "workspace"
        workspace.mkdir()
        config = root / "rejentt"
        config.mkdir(mode=0o700)
        with OllamaFixture(replies, literal_goal=GOAL) as model:
            profile = config / "provider-profiles.json"
            with os.fdopen(os.open(profile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
                json.dump({"version": 1, "profiles": [{
                    "id": "sandbox-fixture", "label": "Sandbox fixture",
                    "enabled": True, "protocol": "ollama-chat", "endpoint": model.endpoint,
                }]}, file)
            env = {"HOME": str(root), "XDG_CONFIG_HOME": str(root), "PATH": os.defpath}
            if bundle_only:
                env["REJENTT_FORCE_BUNDLED_BWRAP"] = "1"
            with subprocess.Popen(
                [str(cli), "task", "--no-config", "--provider", "sandbox-fixture",
                 "--model", "fixture-model", "--goal", GOAL, "--max-actions", "2",
                 "--sandbox-mode", mode, "--network-policy", "restricted",
                 "--approval-policy", "never"],
                cwd=workspace, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            ) as child:
                try:
                    model.step(len(replies))
                    stdout, stderr = child.communicate(timeout=15)
                except (RuntimeError, subprocess.TimeoutExpired) as error:
                    if child.poll() is None:
                        child.kill()
                    stdout, stderr = child.communicate()
                    raise RuntimeError(
                        f"installed {mode} fixture did not finish\n{stdout}\n{stderr}"
                    ) from error
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.communicate()
            effect = workspace / OUTPUT_NAME
            if writable:
                passed = (
                    child.returncode == 0 and COMPLETION in stdout and effect.is_file()
                    and "sandboxed command Exited(0); cleanup=true recovery_hold=false" in stdout
                )
            else:
                # Require the payload to have exited. Approval denial, missing sandbox or
                # setup failure can also leave the file absent and must fail this probe.
                passed = (
                    child.returncode == 1 and not effect.exists()
                    and "sandboxed command Exited(1); cleanup=true recovery_hold=false" in stdout
                )
            if not passed:
                raise RuntimeError(f"installed {mode} boundary failed\n{stdout}\n{stderr}")
            print(f"Installed CLI enforced the native {mode} filesystem boundary.", flush=True)
            if codex is not None:
                if writable:
                    effect.unlink()
                verify_reference(codex, workspace, root, writable)


def verify_restricted_network(cli, mode, bundle_only, codex, address):
    curl = shutil.which("curl")
    if not curl:
        raise RuntimeError("curl is required for the native network boundary comparison")
    with LoopbackProbe(address) as probe:
        host = f"[{address}]" if ":" in address else address
        url = f"http://{host}:{probe.port}/sandbox-network-probe"
        replies = [
            (
                "exec_command",
                {
                    "executable": curl,
                    "argv": ["--connect-timeout", "1", "--max-time", "2", url],
                },
            ),
            ("complete_task", {"result": NETWORK_COMPLETION}),
        ]
        with tempfile.TemporaryDirectory(prefix="rejentt-native-network-") as directory:
            root = Path(directory).resolve()
            workspace = root / "workspace"
            workspace.mkdir()
            config = root / "rejentt"
            config.mkdir(mode=0o700)
            with OllamaFixture(
                replies,
                literal_goal=NETWORK_GOAL,
                expected_messages=[(), ("Exited(7)",)],
            ) as model:
                profile = config / "provider-profiles.json"
                with os.fdopen(
                    os.open(profile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
                ) as file:
                    json.dump(
                        {
                            "version": 1,
                            "profiles": [
                                {
                                    "id": "sandbox-network-fixture",
                                    "label": "Sandbox network fixture",
                                    "enabled": True,
                                    "protocol": "ollama-chat",
                                    "endpoint": model.endpoint,
                                }
                            ],
                        },
                        file,
                    )
                env = {"HOME": str(root), "XDG_CONFIG_HOME": str(root), "PATH": os.defpath}
                if bundle_only:
                    env["REJENTT_FORCE_BUNDLED_BWRAP"] = "1"
                with subprocess.Popen(
                    [
                        str(cli),
                        "task",
                        "--no-config",
                        "--provider",
                        "sandbox-network-fixture",
                        "--model",
                        "fixture-model",
                        "--goal",
                        NETWORK_GOAL,
                        "--max-actions",
                        "2",
                        "--sandbox-mode",
                        mode,
                        "--network-policy",
                        "restricted",
                        "--approval-policy",
                        "never",
                    ],
                    cwd=workspace,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                ) as child:
                    try:
                        model.step(len(replies))
                        stdout, stderr = child.communicate(timeout=15)
                    except (RuntimeError, subprocess.TimeoutExpired) as error:
                        if child.poll() is None:
                            child.kill()
                        stdout, stderr = child.communicate()
                        raise RuntimeError(
                            f"installed {mode} network fixture did not finish\n{stdout}\n{stderr}"
                        ) from error
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.communicate()
                if (
                    child.returncode != 0
                    or NETWORK_COMPLETION not in stdout
                    or "sandboxed command Exited(7); cleanup=true recovery_hold=false" not in stdout
                    or probe.connected.is_set()
                ):
                    raise RuntimeError(
                        f"installed {mode} sandbox did not deny host loopback access\n"
                        f"{stdout}\n{stderr}\nconnected={probe.connected.is_set()}"
                    )
            if codex is not None:
                codex_home = root / "codex-reference"
                codex_home.mkdir(mode=0o700)
                result = subprocess.run(
                    [
                        str(codex),
                        "sandbox",
                        "-P",
                        ":workspace" if mode == "workspace-write" else ":read-only",
                        "--cd",
                        str(workspace),
                        "--",
                        curl,
                        "--connect-timeout",
                        "1",
                        "--max-time",
                        "2",
                        url,
                    ],
                    cwd=workspace,
                    env={
                        "HOME": str(root),
                        "CODEX_HOME": str(codex_home),
                        "PATH": os.defpath,
                        "LC_ALL": "C",
                    },
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if result.returncode != 7 or probe.connected.is_set():
                    raise RuntimeError(
                        f"pinned Codex {mode} did not deny host loopback access\n"
                        f"{result.stdout}\n{result.stderr}\n"
                        f"connected={probe.connected.is_set()}"
                    )
                print(
                    f"Pinned Codex and installed Rejentt both denied {address} loopback in {mode}.",
                    flush=True,
                )
            else:
                print(f"Installed CLI denied {address} loopback in {mode}.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--bundled-bwrap", action="store_true")
    args = parser.parse_args()
    if sys.platform not in ("linux", "darwin") or (args.bundled_bwrap and sys.platform != "linux"):
        parser.error("this fixture requires a native Unix sandbox")
    cli = args.cli.resolve(strict=True)
    reference = os.environ.get("REJENTT_CODEX_REFERENCE_BINARY")
    codex = Path(reference).resolve(strict=True) if reference else None
    for mode in ("read-only", "workspace-write"):
        verify_mode(cli, mode, args.bundled_bwrap, codex)
        for address in ("127.0.0.1", "::1"):
            verify_restricted_network(cli, mode, args.bundled_bwrap, codex, address)


if __name__ == "__main__":
    main()
