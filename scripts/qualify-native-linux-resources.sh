#!/usr/bin/env bash
# Run reviewed, named fixtures against one exact candidate, with a provisioned
# unprivileged user manager. Never prepare or change host security policy.
set -euo pipefail

die() { printf 'NOT QUALIFIED: %s\n' "$*" >&2; exit 1; }
host_environment() {
  [[ "$(uname -s)" == Linux ]] || die "Linux required"
  [[ "$(id -u)" != 0 ]] || die "non-root user required"
  export XDG_RUNTIME_DIR="/run/user/$(id -u)"
  export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
  [[ -S "$XDG_RUNTIME_DIR/bus" && -S "$XDG_RUNTIME_DIR/systemd/private" ]] ||
    die "existing user systemd manager unavailable"
  [[ -r /sys/fs/cgroup/cgroup.controllers ]] || die "cgroup v2 unavailable"
  local version
  version="$(systemctl --version | sed -n '1s/^systemd \([0-9][0-9]*\).*/\1/p')"
  [[ "$version" =~ ^[0-9]+$ ]] && (( version >= 254 )) ||
    die "systemd 254+ required for DelegateSubgroup"
  [[ -x /usr/bin/python3 ]] || die "Python fixture prerequisite unavailable"
  local delegation
  delegation="$(systemctl show "user@$(id -u).service" --property=Delegate --value)"
  [[ "$delegation" == yes ]] || die "user manager is not delegated"
  local group controllers
  group="$(systemctl show "user@$(id -u).service" --property=ControlGroup --value)"
  [[ "$group" == /user.slice/* && -d "/sys/fs/cgroup$group" ]] ||
    die "user manager cgroup unavailable"
  controllers="$(cat "/sys/fs/cgroup$group/cgroup.controllers")"
  for controller in cpu memory pids; do
    [[ " $controllers " == *" $controller "* ]] || die "missing controller: $controller"
  done
  printf 'Host: %s; uid=%s; systemd=%s; controllers=%s\n' "$(uname -srmo)" "$(id -u)" "$version" "$controllers"
  # Confirm the existing manager admits the current user to a transient scope.
  # The actual fixture (not this probe) proves native controller enforcement.
  systemd-run --user --scope --quiet --collect /usr/bin/true ||
    die "cannot enter user-manager scope"
}
assert_clean() {
  local manager_group units groups receipts
  manager_group="$(systemctl show "user@$(id -u).service" --property=ControlGroup --value)"
  [[ "$manager_group" == /user.slice/* && -d "/sys/fs/cgroup$manager_group" ]] ||
    die "cannot confirm user manager cgroup identity"
  units="$(systemctl --user list-units --all --no-legend --plain 'rejentt-test-*.service')"
  groups="$(find "/sys/fs/cgroup$manager_group" -type d -name 'rejentt-test-*.service' -print)"
  [[ ! -e "$XDG_RUNTIME_DIR/rejentt-offline-cargo.receipt" ]] || die "fixed profile receipt remains"
  receipts=
  if [[ -d "$XDG_RUNTIME_DIR/rejentt-exec-cgroups" ]]; then
    receipts="$(find "$XDG_RUNTIME_DIR/rejentt-exec-cgroups" -maxdepth 1 -name '*.receipt' -print)"
  fi
  [[ -z "$units" && -z "$groups" && -z "$receipts" ]] ||
    die "native unit, cgroup or receipt remains"
}
assert_revision() {
  [[ "$(git rev-parse HEAD)" == "$sha" ]] || die "candidate commit mismatch"
  [[ "$(git rev-parse HEAD^{tree})" == "$tree" ]] || die "candidate tree mismatch"
  [[ -z "$(git status --porcelain --untracked-files=no)" ]] || die "candidate tracked files changed"
}
main() {
  case "${1:-}" in
    preflight)
      [[ "$#" == 1 ]] || die "preflight accepts no arguments"
      host_environment; assert_clean
      ;;
    run)
      [[ "$#" == 4 ]] || die "usage: run CANDIDATE SHA TREE"
      local sha="$3" tree="$4" harness
      [[ "$sha" =~ ^[0-9a-f]{40}$ && "$tree" =~ ^[0-9a-f]{40}$ ]] || die "invalid candidate revision"
      harness="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
      cd -- "$2"
      assert_revision
      host_environment; assert_clean
      [[ "$(rustc +1.94.1 -V | cut -d' ' -f2)" == 1.94.1 ]] || die "Rust 1.94.1 unavailable"
      printf 'Candidate SHA: %s\nCandidate tree: %s\n' "$sha" "$tree"
      # Use the compatible system helper when present, or the existing
      # same-job digest-pinned bundled helper. Never install host software or
      # change namespace policy to force an otherwise unsupported host.
      local bwrap_help="" flag compatible=1
      if [[ -x /usr/bin/bwrap ]]; then
        bwrap_help="$(/usr/bin/bwrap --help)" || compatible=0
        for flag in --ro-bind-fd --bind-fd --json-status-fd --unshare-net; do
          [[ "$bwrap_help" == *"$flag"* ]] || compatible=0
        done
      else
        compatible=0
      fi
      if (( compatible )); then
        printf 'System Bubblewrap candidate: '; /usr/bin/bwrap --version
        unset REJENTT_FORCE_BUNDLED_BWRAP REJENTT_BWRAP_SHA256
      else
        pkg-config --exists libcap || die "no compatible system Bubblewrap or provisioned libcap development files"
        cargo +1.94.1 build --locked -p rejentt-bwrap --bin rejentt-bwrap
        export REJENTT_BWRAP_SHA256="$(sha256sum target/debug/rejentt-bwrap | cut -d' ' -f1)"
        export REJENTT_FORCE_BUNDLED_BWRAP=1
        printf 'Bundled Bubblewrap digest: %s\n' "$REJENTT_BWRAP_SHA256"
      fi
      cargo +1.94.1 build --locked -p rejentt --bin rejentt-sandbox-runner
      cargo +1.94.1 test --locked -p rejentt --lib --no-run
      assert_revision
      local fixture failed=0
      local fixtures=(
        real_linux_generic_exec_enforces_cpu_budget
        real_linux_generic_exec_enforces_memory_budget
        real_linux_generic_exec_enforces_process_count
        real_linux_generic_exec_enforces_composed_soft_limits
        real_linux_generic_resources_survive_resume_and_cancel_with_cleanup
      )
      for fixture in "${fixtures[@]}"; do
        # The immutable harness wrapper checks the exit code and exactly one
        # real successful fixture; no skipped/ignored result can qualify.
        printf 'Fixture: %s\n' "$fixture"
        if systemd-run --user --scope --quiet --collect env REJENTT_REAL_SANDBOX=1 \
            bash "$harness/verify-native-test.sh" cargo +1.94.1 test --locked --offline -p rejentt --lib \
            "tools::process::host::linux_resource_tests::$fixture" -- --ignored --exact --nocapture --test-threads=1; then
          assert_clean
          printf 'PASS %s on %s/%s\n' "$fixture" "$sha" "$tree"
        else
          printf 'NOT QUALIFIED: %s on %s/%s\n' "$fixture" "$sha" "$tree" >&2
          failed=1
          assert_clean
          break
        fi
      done
      assert_revision
      (( failed == 0 )) || die "at least one required native result missing"
      ;;
    *) die "usage: preflight | run CANDIDATE SHA TREE" ;;
  esac
}
main "$@"
