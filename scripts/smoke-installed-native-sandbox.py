"""Verify filesystem confinement through an installed Unix CLI without credentials."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from tui_loopback_fixture import OllamaFixture


OUTPUT_NAME = "sandbox-write-probe.txt"
GOAL = "Run the installed sandbox filesystem fixture."
COMPLETION = "Installed sandbox fixture completed."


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


if __name__ == "__main__":
    main()
