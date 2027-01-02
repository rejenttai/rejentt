"""Smoke-test a disposable CLI/TUI ZIP built from trusted local binaries."""

import argparse
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tempfile
from zipfile import ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parents[1]


def checkout_revision():
    # Resolve this checkout, not a repository or object store selected by the caller.
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    result = subprocess.run(
        ["git", "--no-replace-objects", "rev-parse", "--verify", "HEAD"],
        cwd=ROOT, env=env, capture_output=True, check=True, timeout=10,
        text=True, encoding="ascii",
    )
    revision = result.stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise RuntimeError("expected a full source checkout revision")
    expected = os.environ.get("GITHUB_SHA")
    if expected is not None and expected != revision:
        raise RuntimeError("source checkout revision does not match GITHUB_SHA")
    return revision


def prepare_hosted_notice_cache(layout, revision):
    """Hydrate locked sources when CI tests a transferred binary bundle.

    A standalone producer and consumer need not share Cargo's downloaded
    registry/git sources. Fetch only the committed locked inputs for the same
    native target and manifests used by the offline notice collector. This
    is preparation on authorized GitHub Actions checkouts, never compilation
    or a network fallback inside packaging or the extracted executable.
    Local smoke runs preserve their existing offline-only prerequisites.
    """
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return
    if os.environ.get("GITHUB_SHA") != revision:
        raise RuntimeError("hosted notice preparation requires the exact CI checkout")
    host = subprocess.check_output(["rustc", "-vV"], cwd=ROOT, text=True, timeout=15)
    target = re.search(r"^host: ([\w-]+)$", host, re.M)
    if not target or not any(part in target[1] for part in (
        "-linux-", "-apple-darwin", "-windows-",
    )):
        raise RuntimeError("expected a native supported Rust notice target")
    target = target[1]
    collector = runpy.run_path(str(ROOT / "scripts/bundle-rust-notices.py"))
    manifests = sorted({
        ROOT / relative
        for _, relative, _, _ in collector["graph_specs"](layout, target)
    })
    snapshots = {}
    for manifest in manifests:
        collector["locked_packages"](ROOT, manifest)
        lock = manifest.with_name("Cargo.lock")
        snapshots[lock] = lock.read_bytes()
    for manifest in manifests:
        subprocess.run(
            ["cargo", "fetch", "--locked", "--target", target,
             "--manifest-path", str(manifest)],
            cwd=ROOT, check=True, timeout=240,
        )
        if any(lock.read_bytes() != original for lock, original in snapshots.items()):
            raise RuntimeError("locked CI notice preparation changed Cargo.lock")
    for manifest in manifests:
        lock = manifest.with_name("Cargo.lock")
        if lock.read_bytes() != snapshots[lock]:
            raise RuntimeError("locked CI notice preparation changed Cargo.lock")
        collector["locked_packages"](ROOT, manifest)
    print("Prepared exact locked notice sources without compilation; notice collection remains offline")


def version(binary, name, cwd):
    result = subprocess.run(
        [str(binary), "--version"], cwd=cwd, stdin=subprocess.DEVNULL,
        capture_output=True, check=True, timeout=10, text=True, encoding="utf-8",
    )
    prefix = f"{name} "
    value = result.stdout.removesuffix("\n").removeprefix(prefix)
    if not result.stdout.startswith(prefix) or not value or "\n" in value or result.stderr:
        raise RuntimeError(f"unexpected version output from {name}")
    return value



def verify_extracted_versions(cli, tui, version_file, work):
    cli_version = version(cli, "rejentt", work)
    if (
        f"rejentt {cli_version}\n".encode("utf-8") != version_file.read_bytes()
        or version(tui, "rejentt-tui", work) != cli_version
    ):
        raise RuntimeError("ZIP VERSION does not match extracted CLI and TUI package versions")
    return cli_version


def check_help(cli, tui, work):
    workspace = work / "help-workspace"
    home = work / "help-home"
    runtime_path = work / "help-path"
    for directory in (workspace, home, runtime_path):
        directory.mkdir()
    env = {name: os.environ[name] for name in ("SystemRoot", "WINDIR") if name in os.environ}
    env.update(HOME=str(home), USERPROFILE=str(home), PATH=str(runtime_path),
               TEMP=str(work), TMP=str(work), TMPDIR=str(work))
    for binary, expected in (
        (cli, "rejentt-tui --help"),
        (tui, "rejentt-tui --take-terminal"),
    ):
        result = subprocess.run(
            [str(binary), "--help"], cwd=workspace, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, check=True, timeout=10, text=True, encoding="utf-8",
        )
        if (expected not in {line.strip() for line in result.stdout.splitlines()}
                or result.stderr or "\x1b" in result.stdout):
            raise RuntimeError(f"unexpected help output from extracted {binary.name}")
    if any(workspace.iterdir()) or any(home.iterdir()):
        raise RuntimeError("extracted CLI/TUI help wrote to the workspace or home")
    print("Extracted CLI and TUI help verified without an interactive terminal")


def check_durable_setup_unavailable(binary, work):
    home = work / "saved-key-home"
    workspace = work / "saved-key-workspace"
    home.mkdir()
    workspace.mkdir()
    env = {name: os.environ[name] for name in ("SystemRoot", "WINDIR") if name in os.environ}
    env.update(
        HOME=str(home), USERPROFILE=str(home), APPDATA=str(home), LOCALAPPDATA=str(home),
        XDG_CONFIG_HOME=str(home), TEMP=str(work), TMP=str(work), TMPDIR=str(work),
    )
    for args, detail in (
        (("--save-key", "openai"), "credential-store"),
        (("--remove-key", "openai"), "credential-store"),
        (("--recover-key", "openai"), "credential-store"),
        (("--add-profile",), "profile-store"),
        (("--enable-profile", "smoke"), "profile-store"),
        (("--disable-profile", "smoke"), "profile-store"),
    ):
        result = subprocess.run(
            [str(binary), "setup", *args],
            cwd=workspace, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=10, text=True, encoding="utf-8",
        )
        if (
            result.returncode != 2
            or result.stdout
            or f"{detail} durability cannot be verified" not in result.stderr
            or any(home.iterdir())
            or any(workspace.iterdir())
        ):
            raise RuntimeError(f"extracted CLI did not stop {args[0]} before user input or writes")
    print("Extracted Windows CLI rejects unverified key and profile changes before prompting or writing")


def check_workspace_unavailable(binary, work):
    workspace = work / "task"
    home = work / "task-home"
    runtime_path = work / "task-path"
    for directory in (workspace, home, runtime_path):
        directory.mkdir()
    # Keep Windows system-directory settings without forwarding host
    # configuration or credentials to the extracted CLI.
    env = {name: os.environ[name] for name in ("SystemRoot", "WINDIR") if name in os.environ}
    env.update(HOME=str(home), USERPROFILE=str(home), PATH=str(runtime_path),
               TEMP=str(work), TMP=str(work), TMPDIR=str(work))

    def run_task(actions):
        return subprocess.run(
            [str(binary), "task", "--no-config", "--goal", "Check the local ZIP",
             "--max-actions", "2"],
            cwd=workspace, env=env, input=actions,
            capture_output=True, timeout=15, text=True, encoding="utf-8",
        )

    completed = run_task("complete done\n")
    if completed.returncode != 0 or "Task outcome: succeeded" not in completed.stdout.splitlines():
        raise RuntimeError(f"extracted CLI could not complete a no-effect task:\n"
                           f"{completed.stdout}\n{completed.stderr}")

    result = run_task("create smoke.txt installed bundle\ncomplete done\n")
    if (
        result.returncode != 1
        or "Task outcome: failed" not in result.stdout.splitlines()
        or "workspace file creation is unavailable on this platform or filesystem"
        not in (result.stdout + result.stderr)
        or any(workspace.iterdir())
    ):
        raise RuntimeError(f"extracted CLI did not reject an unavailable workspace operation "
                           f"without effects (exit {result.returncode}):\n"
                           f"{result.stdout}\n{result.stderr}")
    print("Extracted CLI completes a no-effect task and rejects unavailable workspace writes")


def native_pty_smoke(cli, tui, work):
    home = work / "pty-home"
    runtime_path = work / "pty-path"
    home.mkdir()
    runtime_path.mkdir()
    # The existing PTY fixture chooses its own platform-default PATH for
    # the live CLI producer; this only isolates the driver and viewer.
    # The driver owns bounded waits and child cleanup; keep the job-level timeout.
    subprocess.run(
        [sys.executable, str(ROOT / "scripts/smoke-tui-pty.py"), str(tui),
         "--cli-binary", str(cli)],
        cwd=work, env={"HOME": str(home), "PATH": str(runtime_path)},
        check=True,
    )
    print("Native PTY smoke passed with the extracted CLI and TUI")


def rehearse_local_install(archive, expected_digest, work, platform_name, script):
    prefix = work / "local install prefix"
    command = [
        sys.executable, str(ROOT / "scripts" / script),
        str(archive), "--expected-sha256", expected_digest, "--prefix", str(prefix),
    ]
    # Prove the macOS installer sets all file and directory permissions,
    # even if the inherited mask removes every permission bit.
    options = {"umask": 0o777} if platform_name == "macOS" else {}
    if platform_name == "macOS":
        acl_parent = work / "acl parent"
        acl_parent.mkdir()
        acl_prefix = acl_parent / "new prefix"
        # This disposable fixture adds only a deny rule, not write access.
        subprocess.run(["/bin/chmod", "+a", "everyone deny delete", str(acl_parent)], check=True, timeout=10)
        try:
            result = subprocess.run(
                [*command[:-1], str(acl_prefix)], capture_output=True, text=True,
                check=False, timeout=60, **options,
            )
            if (not result.returncode or "must not have an extended ACL" not in result.stderr
                    or list(acl_parent.iterdir())):
                raise RuntimeError("macOS installer did not refuse a parent with an extended ACL")
        finally:
            subprocess.run(["/bin/chmod", "-N", str(acl_parent)], check=True, timeout=10)
        print("Native macOS refused ACL-bearing install parent before staging", flush=True)
    bad_digest = command.copy()
    bad_digest[4] = "0" * 64
    result = subprocess.run(bad_digest, capture_output=True, text=True, check=False, timeout=60, **options)
    if not result.returncode or "SHA-256 mismatch" not in result.stderr or prefix.exists():
        raise RuntimeError(f"the {platform_name} installer did not reject a wrong digest before installation")
    # A replacing Unix rename can silently replace an empty directory.
    prefix.mkdir()
    empty_identity = prefix.stat()
    result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=60, **options)
    if (not result.returncode or f"Local {platform_name} installation failed" not in result.stderr
            or not os.path.samestat(empty_identity, prefix.stat()) or list(prefix.iterdir())):
        raise RuntimeError(f"the {platform_name} installer did not preserve an empty existing prefix")
    prefix.rmdir()
    subprocess.run(command, check=True, timeout=60, **options)
    sentinel = prefix / "unrelated.txt"
    sentinel.write_bytes(b"keep existing user files")
    result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=60, **options)
    if not result.returncode or f"Local {platform_name} installation failed" not in result.stderr:
        raise RuntimeError(f"the {platform_name} installer did not refuse an existing prefix")
    if sentinel.read_bytes() != b"keep existing user files":
        raise RuntimeError(f"the {platform_name} installer modified an existing prefix")
    if list(work.glob("rejentt-stage-*")):
        raise RuntimeError(f"local {platform_name} installer left staging behind")
    print(f"Native {platform_name} local ZIP installed and existing prefix was not replaced", flush=True)
    return prefix


def main():
    if sys.version_info < (3, 11):
        raise SystemExit("Binary bundle packaging requires Python 3.11 or newer; select a supported build-host Python interpreter on PATH.")
    from portable_zip_verifier import verified_snapshot
    from opentui_notices import NATIVE_NOTICE_FILES, WINDOWS_NATIVE_NOTICE_FILES

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("tui", type=Path)
    parser.add_argument("--windows-command-runner", type=Path,
                        help="bundled native Windows sandbox command runner")
    parser.add_argument("--windows-sandbox-setup", type=Path,
                        help="bundled native Windows sandbox setup helper")
    parser.add_argument("--check-workspace-unavailable", action="store_true",
                        help="verify the extracted CLI rejects writes on an unsupported backend")
    parser.add_argument("--native-pty", action="store_true", help="run the existing Unix PTY smoke after extraction")
    parser.add_argument("--native-sandbox", action="store_true",
                        help="verify the installed macOS CLI enforces native filesystem policy")
    parser.add_argument("--opentui-notices", type=Path,
                        help="native OpenTUI notice directory from the pinned build")
    parser.add_argument("--windows-opentui-preview", action="store_true",
                        help="run installed OpenTUI preview and chat in native ConPTY")
    parser.add_argument("--windows-keyboard-probe", type=Path,
                        help="run the verified Win32 input decoder regression in ConPTY")
    args = parser.parse_args()
    if args.windows_opentui_preview and (os.name != "nt" or not args.opentui_notices):
        parser.error("--windows-opentui-preview requires Windows and native notices")
    if args.windows_keyboard_probe and not args.windows_opentui_preview:
        parser.error("--windows-keyboard-probe requires --windows-opentui-preview")
    if args.opentui_notices and sys.platform not in ("darwin", "win32"):
        parser.error("--opentui-notices requires macOS or Windows")
    if args.native_pty and sys.platform not in ("linux", "darwin"):
        parser.error("--native-pty requires Linux or macOS")
    if args.native_sandbox and sys.platform != "darwin":
        parser.error("--native-sandbox requires macOS")
    suffix = ".exe" if os.name == "nt" else ""
    cli_name = f"bin/rejentt{suffix}"
    tui_name = f"bin/rejentt-tui{suffix}"
    inputs = {
        cli_name: args.cli,
        tui_name: args.tui,
        "LICENSE": ROOT / "LICENSE",
        "NOTICE": ROOT / "NOTICE",
        "notices/crossterm/LICENSE": ROOT / "vendor/crossterm-0.29.0/LICENSE",
        "notices/models-dev/LICENSE": ROOT / "snapshots/models-dev/LICENSE",
        "notices/models-dev/metadata.json": ROOT / "snapshots/models-dev/metadata.json",
    }
    if os.name == "nt":
        if args.windows_command_runner is None:
            parser.error("Windows bundles require --windows-command-runner")
        if args.windows_sandbox_setup is None:
            parser.error("Windows bundles require --windows-sandbox-setup")
        inputs["bin/rejentt-command-runner.exe"] = args.windows_command_runner
        inputs["bin/rejentt-windows-sandbox-setup.exe"] = args.windows_sandbox_setup
        inputs["notices/windows-sandbox/LICENSE"] = (
            ROOT / "crates/rejentt-sandbox/vendor/windows/LICENSE"
        )
        inputs["notices/windows-sandbox/MXC-LICENSE-MIT"] = (
            ROOT
            / "crates/rejentt-sandbox/vendor/windows/rejentt-windows-mxc-sandbox/LICENSE-MIT"
        )
        inputs["notices/windows-sandbox/UPSTREAM.md"] = (
            ROOT / "crates/rejentt-sandbox/vendor/windows/UPSTREAM.md"
        )
    elif args.windows_command_runner is not None or args.windows_sandbox_setup is not None:
        parser.error("Windows sandbox helpers require native Windows")

    if args.opentui_notices:
        if sys.platform == "darwin":
            del inputs["notices/crossterm/LICENSE"]
        native_notices = WINDOWS_NATIVE_NOTICE_FILES if os.name == "nt" else NATIVE_NOTICE_FILES
        inputs.update({name: args.opentui_notices / Path(name).name for name in native_notices})

    revision = checkout_revision()
    layout = "opentui" if args.opentui_notices else "compatibility"
    prepare_hosted_notice_cache(layout, revision)

    with tempfile.TemporaryDirectory(prefix="rejentt-bundle-") as temporary:
        work = Path(temporary)
        rust_notices = work / "RUST-THIRD-PARTY.txt"
        subprocess.run(
            [sys.executable, str(ROOT / "scripts/bundle-rust-notices.py"),
             "--layout", layout, "--output", str(rust_notices)],
            check=True, timeout=120,
        )
        inputs["notices/RUST-THIRD-PARTY.txt"] = rust_notices
        # Match the Linux tarball's standalone CLI version line. Query the
        # trusted input only after checking which checkout is being packaged.
        expected_version = version(args.cli.resolve(strict=True), "rejentt", work)
        metadata = {
            "SOURCE_COMMIT": (revision + "\n").encode("ascii"),
            "VERSION": f"rejentt {expected_version}\n".encode("utf-8"),
        }
        expected_members = sorted([*inputs, *metadata])
        artifact = work / "rejentt-cli-tui-smoke.zip"
        with ZipFile(artifact, "w") as bundle:
            for name in expected_members:
                data = metadata[name] if name in metadata else inputs[name].read_bytes()
                bundle.writestr(ZipInfo(name), data)

        subprocess.run(
            [sys.executable, str(ROOT / "scripts/release_checksums.py"),
             "--write", str(work), artifact.name],
            check=True, timeout=10,
        )
        manifest = (work / "SHA256SUMS").read_bytes()
        match = re.fullmatch(rb"([0-9a-f]{64})  " + re.escape(os.fsencode(artifact.name)) + rb"\n", manifest)
        if not match:
            raise RuntimeError("unexpected bundle checksum manifest")

        extracted = work / "extracted"
        # The smoke consumes the same privately verified bytes, not a reopened pathname.
        target = "windows" if os.name == "nt" else "macos"
        with verified_snapshot(artifact, match[1].decode("ascii"), target) as snapshot, ZipFile(snapshot) as bundle:
            print("Portable ZIP SHA-256 and layout verified before extraction")
            if bundle.namelist() != expected_members:
                raise RuntimeError("unexpected bundle members")
            for name in expected_members:
                content = bundle.read(name)
                source = metadata[name] if name in metadata else inputs[name].read_bytes()
                if content != source:
                    raise RuntimeError(f"bundle member differs from source: {name}")
                output = extracted / name
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_bytes(content)

        installers = {
            "win32": ("Windows", "install-windows-local.py"),
            "darwin": ("macOS", "install-macos-local.py"),
        }
        if sys.platform in installers:
            installed = rehearse_local_install(
                artifact, match[1].decode("ascii"), work, *installers[sys.platform],
            )
            for name in expected_members:
                if (installed / name).read_bytes() != (extracted / name).read_bytes():
                    raise RuntimeError(f"installed member differs from verified ZIP: {name}")
            extracted = installed

        cli, tui = extracted / cli_name, extracted / tui_name
        if sys.platform == "darwin":
            for executable in (cli, tui):
                if stat.S_IMODE(executable.stat().st_mode) != 0o700:
                    raise RuntimeError("installed macOS executable is not owner-only executable")
            print("Native macOS installed executable modes verified without repair", flush=True)
        elif os.name != "nt":
            # Raw ZIP extraction does not retain executable modes.
            cli.chmod(0o755)
            tui.chmod(0o755)
        cli_version = verify_extracted_versions(cli, tui, extracted / "VERSION", work)
        print(f"Extracted CLI and TUI report {cli_version}; ZIP checksum and notices verified")
        print(f"ZIP VERSION matches extracted CLI and TUI: {cli_version}")
        print(f"ZIP source checkout verified: {revision}")
        check_help(cli, tui, work)
        if os.name == "nt":
            check_durable_setup_unavailable(cli, work)
        subprocess.run(
            [sys.executable, str(ROOT / "scripts/smoke-installed-prefix.py"),
             str(cli), str(tui), str(extracted / "VERSION"),
             ],
            check=True, timeout=60,
        )
        if args.check_workspace_unavailable:
            check_workspace_unavailable(cli, work)
        if args.windows_opentui_preview:
            for option, expected in (
                (("--runtime-chat",), "interactive terminal"),
                (("--take-terminal", "--chat", str(work)), "interactive terminal"),
                (("--take-terminal", "--read-local", str(work)),
                 "local read is available only on Linux and macOS"),
            ):
                result = subprocess.run(
                    [str(tui), *option], cwd=work, stdin=subprocess.DEVNULL,
                    capture_output=True, timeout=10, check=False, text=True,
                )
                if result.returncode == 0 or result.stdout or expected not in result.stderr:
                    raise RuntimeError(f"installed Windows companion returned an unexpected diagnostic for {option[0]}")
            command = [sys.executable, str(ROOT / "scripts/smoke-tui-conpty.py"), str(tui),
                       "--opentui-preview", "--cli", str(cli)]
            if args.windows_keyboard_probe:
                command.extend(("--keyboard-probe", str(args.windows_keyboard_probe.resolve(strict=True))))
            subprocess.run(command, cwd=work, check=True, timeout=150)
        if args.native_pty:
            if args.opentui_notices:
                subprocess.run(
                    [sys.executable, str(ROOT / "scripts/smoke-opentui-entrypoint.py"), str(cli)],
                    cwd=work, check=True, timeout=120,
                )
            else:
                native_pty_smoke(cli, tui, work)
        if args.native_sandbox:
            rounds = int(os.environ.get("REJENTT_MEASURE_NATIVE_ROUNDS", "0"))
            subprocess.run(
                [sys.executable, "-B", str(ROOT / "scripts/smoke-installed-native-sandbox.py"), str(cli),
                 "--measure-rounds", str(rounds)],
                check=True, timeout=3600 if rounds else (120 if os.environ.get("REJENTT_CODEX_REFERENCE_BINARY") else 60),
            )

        if os.environ.get("REJENTT_MEASURE_PACKAGE") == "1":
            command = [sys.executable, str(ROOT / "scripts/package-footprint.py"),
                       str(artifact), str(extracted), revision]
            if sys.platform in installers:
                command.append("--installed")
            subprocess.run(command, check=True, timeout=60)


if __name__ == "__main__":
    main()
