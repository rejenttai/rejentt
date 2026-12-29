#!/usr/bin/env bash
# Run reviewed, named fixtures against one exact candidate, with a provisioned
# unprivileged user manager. Never prepare or change host security policy.
set -euo pipefail

die() { printf 'NOT QUALIFIED: %s\n' "$*" >&2; exit 1; }
host_environment() {
  local os uid
  os="$(uname -s)" || die "cannot identify host operating system"
  uid="$(id -u)" || die "cannot identify host user"
  [[ "$os" == Linux ]] || die "Linux required"
  [[ "$uid" =~ ^[1-9][0-9]*$ ]] || die "non-root user required"
  export XDG_RUNTIME_DIR="/run/user/$uid"
  export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
  [[ -S "$XDG_RUNTIME_DIR/bus" && -S "$XDG_RUNTIME_DIR/systemd/private" ]] ||
    die "existing user systemd manager unavailable"
  [[ -r /sys/fs/cgroup/cgroup.controllers ]] || die "cgroup v2 unavailable"
  local version
  version="$(systemctl --version | sed -n '1s/^systemd \([0-9][0-9]*\).*/\1/p')" || die "cannot determine systemd version"
  [[ "$version" =~ ^[0-9]+$ ]] && (( version >= 254 )) ||
    die "systemd 254+ required for DelegateSubgroup"
  [[ -x /usr/bin/python3 ]] || die "Python fixture prerequisite unavailable"
  local delegation
  delegation="$(systemctl show "user@$uid.service" --property=Delegate --value)" || die "cannot inspect user manager delegation"
  [[ "$delegation" == yes ]] || die "user manager is not delegated"
  local group controllers
  group="$(systemctl show "user@$uid.service" --property=ControlGroup --value)" || die "cannot inspect user manager group"
  [[ "$group" == /user.slice/* && -d "/sys/fs/cgroup$group" ]] ||
    die "user manager cgroup unavailable"
  controllers="$(cat "/sys/fs/cgroup$group/cgroup.controllers")" || die "cannot inspect delegated controllers"
  for controller in cpu memory pids; do
    [[ " $controllers " == *" $controller "* ]] || die "missing controller: $controller"
  done
  printf 'Host: %s; uid=%s; systemd=%s; controllers=%s\n' "$(uname -srmo)" "$(id -u)" "$version" "$controllers"
  # Confirm the existing manager admits the current user to a transient scope.
  # The actual fixture (not this probe) proves native controller enforcement.
  systemd-run --user --scope --quiet --collect /usr/bin/true ||
    die "cannot enter user-manager scope"
}
resource_backend_capability() {
  local os uid version delegation group controllers
  os="$(uname -s)" || return 2
  [[ "$os" == Linux ]] || { printf 'UNAVAILABLE: Linux required\n' >&2; return 3; }
  uid="$(id -u)" || return 2
  [[ "$uid" =~ ^[1-9][0-9]*$ ]] || {
    printf 'UNAVAILABLE: non-root user required\n' >&2
    return 3
  }
  export XDG_RUNTIME_DIR="/run/user/$uid"
  export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus"
  [[ -S "/run/user/$uid/bus" && -S "/run/user/$uid/systemd/private" ]] || {
    printf 'UNAVAILABLE: existing user systemd manager unavailable\n' >&2
    return 3
  }
  [[ -r /sys/fs/cgroup/cgroup.controllers ]] || {
    printf 'UNAVAILABLE: cgroup v2 unavailable\n' >&2
    return 3
  }
  version="$(systemd --version 2>/dev/null | sed -n '1s/^systemd \([0-9][0-9]*\).*/\1/p')" || {
    printf 'UNAVAILABLE: systemd version unavailable\n' >&2
    return 3
  }
  [[ "$version" =~ ^[0-9]+$ ]] || {
    printf 'UNAVAILABLE: systemd version unavailable\n' >&2
    return 3
  }
  (( version >= 254 )) || {
    printf 'UNAVAILABLE: systemd 254+ required for DelegateSubgroup\n' >&2
    return 3
  }
  delegation="$(systemctl show "user@$uid.service" --property=Delegate --value 2>/dev/null)" || {
    printf 'UNAVAILABLE: user manager delegation unavailable\n' >&2
    return 3
  }
  [[ "$delegation" == yes ]] || {
    printf 'UNAVAILABLE: user manager is not delegated\n' >&2
    return 3
  }
  group="$(systemctl show "user@$uid.service" --property=ControlGroup --value 2>/dev/null)" || {
    printf 'UNAVAILABLE: user manager cgroup unavailable\n' >&2
    return 3
  }
  [[ "$group" == /user.slice/* && -d "/sys/fs/cgroup$group" ]] || {
    printf 'UNAVAILABLE: user manager cgroup unavailable\n' >&2
    return 3
  }
  controllers="$(cat "/sys/fs/cgroup$group/cgroup.controllers" 2>/dev/null)" || {
    printf 'UNAVAILABLE: delegated controllers unavailable\n' >&2
    return 3
  }
  for controller in cpu memory pids; do
    [[ " $controllers " == *" $controller "* ]] || {
      printf 'UNAVAILABLE: missing delegated controller: %s\n' "$controller" >&2
      return 3
    }
  done
  printf 'SUPPORTED: systemd=%s; controllers=%s\n' "$version" "$controllers"
}
# The arguments are internal, resolved host directories. Taking them
# separately lets offline regressions exercise real directory entries without
# creating services or touching the runner's cgroup or recovery state.
assert_no_native_residue() {
  local manager_dir="$1" runtime="$2" units groups receipts=""
  units="$(systemctl --user list-units --all --no-legend --plain \
    'rejentt-test-*.service' 'rejentt-exec-*.service')" ||
    die "cannot inspect native services"
  groups="$(find "$manager_dir" -type d \( \
    -name 'rejentt-test-*.service' -o -name 'rejentt-exec-*.service' \) -print)" ||
    die "cannot inspect native cgroups"
  [[ ! -e "$runtime/rejentt-offline-cargo.receipt" && ! -L "$runtime/rejentt-offline-cargo.receipt" ]] ||
    die "fixed profile receipt remains"
  if [[ -e "$runtime/rejentt-exec-cgroups" || -L "$runtime/rejentt-exec-cgroups" ]]; then
    [[ -d "$runtime/rejentt-exec-cgroups" && ! -L "$runtime/rejentt-exec-cgroups" ]] ||
      die "cannot confirm native receipt registry identity"
    receipts="$(find "$runtime/rejentt-exec-cgroups" -maxdepth 1 -name '*.receipt' -print)" ||
      die "cannot inspect native receipts"
  fi
  [[ -z "$units" && -z "$groups" && -z "$receipts" ]] ||
    die "native unit, cgroup or receipt remains"
}
assert_clean() {
  local uid manager_group
  uid="$(id -u)" || die "cannot identify user manager owner"
  manager_group="$(systemctl show "user@$uid.service" --property=ControlGroup --value)" ||
    die "cannot inspect user manager group"
  [[ "$manager_group" == /user.slice/* && -d "/sys/fs/cgroup$manager_group" ]] ||
    die "cannot confirm user manager cgroup identity"
  assert_no_native_residue "/sys/fs/cgroup$manager_group" "$XDG_RUNTIME_DIR"
}
assert_revision() {
  local actual_sha actual_tree status
  actual_sha="$(git rev-parse HEAD)" || die "cannot resolve candidate commit"
  actual_tree="$(git rev-parse HEAD^{tree})" || die "cannot resolve candidate tree"
  [[ "$actual_sha" == "$sha" ]] || die "candidate commit mismatch"
  [[ "$actual_tree" == "$tree" ]] || die "candidate tree mismatch"
  status="$(git status --porcelain --untracked-files=no)" || die "cannot inspect candidate tracked files"
  [[ -z "$status" ]] || die "candidate tracked files changed"
}
# Only these suite identifiers may select a package, feature, executable or
# fixture. Candidate code can run on this disposable host, so dispatch still
# requires a reviewed, maintainer-authorized exact revision.
select_suite() {
  feature_args=()
  fixture_environment=(REJENTT_REAL_SANDBOX=1)
  case "$1" in
    generic-resources)
      package=rejentt
      fixtures=(
        tools::process::host::linux_resource_tests::real_linux_generic_exec_enforces_cpu_budget
        tools::process::host::linux_resource_tests::real_linux_generic_exec_enforces_memory_budget
        tools::process::host::linux_resource_tests::real_linux_generic_exec_enforces_process_count
        tools::process::host::linux_resource_tests::real_linux_generic_exec_enforces_composed_soft_limits
        tools::process::host::linux_resource_tests::real_linux_generic_resources_survive_resume_and_cancel_with_cleanup
        tools::process::host::linux_resource_tests::real_linux_generic_exec_derives_and_applies_host_resource_limits
        harness::execution::turn::permission::work_mode_tests::write_stdin_reuses_the_currently_authorized_process_session
      )
      ;;
    aggregate-cpu-late-attach)
      package=rejentt-sandbox
      fixtures=(
        linux::exec_resources::late_attach_tests::real_native_budget_denies_payload_after_earlier_members_exhaust_cpu
      )
      ;;
    bounded-stage-export)
      package=rejentt
      feature_args=(--features bounded-workspace-host-fixture)
      fixture_environment+=(REJENTT_REAL_BOUNDED_WORKSPACE=1)
      fixtures=(
        tools::process::host_fixtures::bounded_workspace::real_bounded_workspace_writes_are_disposable_and_setup_fails_closed
        tools::process::host_fixtures::bounded_workspace::real_bounded_workspace_exports_only_after_confirmed_cleanup
      )
      ;;
    *) die "unsupported native qualification suite" ;;
  esac
}

prepare_bubblewrap() {
  # Generic execution accepts its existing compatible system helper or the
  # same-job digest-pinned bundled helper. The fixed bounded-copy profile
  # instead requires the already provisioned trusted /usr/bin/bwrap.
  local bwrap_help="" flag compatible=1
  if [[ -x /usr/bin/bwrap ]]; then
    bwrap_help="$(/usr/bin/bwrap --help)" || compatible=0
    for flag in --ro-bind-fd --bind-fd --json-status-fd --unshare-net; do
      [[ "$bwrap_help" == *"$flag"* ]] || compatible=0
    done
  else
    compatible=0
  fi
  if [[ "$suite" == bounded-stage-export ]]; then
    (( compatible )) || die "bounded stage requires compatible system Bubblewrap"
    [[ "$bwrap_help" == *"--size"* ]] || die "bounded stage requires sized tmpfs mounts"
    [[ -x /usr/bin/gcc ]] || die "bounded stage requires /usr/bin/gcc"
  fi
  if (( compatible )); then
    printf 'System Bubblewrap candidate: '; /usr/bin/bwrap --version
    unset REJENTT_FORCE_BUNDLED_BWRAP REJENTT_BWRAP_SHA256
  else
    pkg-config --exists libcap || die "no compatible system Bubblewrap or provisioned libcap development files"
    cargo +1.94.1 build --locked -p rejentt-bwrap --bin rejentt-bwrap
    local digest
    digest="$(sha256sum target/debug/rejentt-bwrap | cut -d' ' -f1)" || die "cannot hash bundled Bubblewrap"
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "invalid bundled Bubblewrap digest"
    export REJENTT_BWRAP_SHA256="$digest"
    export REJENTT_FORCE_BUNDLED_BWRAP=1
    printf 'Bundled Bubblewrap digest: %s\n' "$REJENTT_BWRAP_SHA256"
  fi
}

prepare_candidate() {
  if [[ "$suite" != aggregate-cpu-late-attach ]]; then
    prepare_bubblewrap
    # Keep the sibling runner available within the default Cargo target layout.
    cargo +1.94.1 build --locked -p rejentt --bin rejentt-sandbox-runner
  fi
  cargo +1.94.1 test --locked -p "$package" --lib "${feature_args[@]}" --no-run
  if [[ "$suite" == bounded-stage-export ]]; then
    # The fixed profile requires pinned, real toolchain and registry directories.
    # Resolve the same installed toolchain and populated registry that compiled
    # the test. Product validation verifies ELF binaries and disjoint roots.
    local sysroot toolchain registry
    sysroot="$(rustc +1.94.1 --print sysroot)" || die "cannot resolve Rust sysroot"
    toolchain="$(realpath -e -- "$sysroot")" || die "Rust sysroot unavailable"
    registry="$(realpath -e -- "${CARGO_HOME:-$HOME/.cargo}/registry")" || die "Cargo registry unavailable"
    [[ -d "$toolchain" && -x "$toolchain/bin/cargo" && -x "$toolchain/bin/rustc" && -d "$registry" ]] ||
      die "bounded stage requires an installed toolchain and registry"
    fixture_environment+=("REJENTT_TEST_TOOLCHAIN=$toolchain" "REJENTT_TEST_REGISTRY=$registry")
  fi
}

main() {
  case "${1:-}" in
    capability)
      [[ "$#" == 1 ]] || die "capability accepts no arguments"
      if resource_backend_capability; then exit 0; else exit "$?"; fi
      ;;
    preflight)
      [[ "$#" == 1 ]] || die "preflight accepts no arguments"
      host_environment; assert_clean
      ;;
    run)
      [[ "$#" == 4 || "$#" == 5 ]] || die "usage: run CANDIDATE SHA TREE [SUITE]"
      local sha="$3" tree="$4" harness suite="${5-generic-resources}" package
      local -a fixtures feature_args fixture_environment
      [[ "$sha" =~ ^[0-9a-f]{40}$ && "$tree" =~ ^[0-9a-f]{40}$ ]] || die "invalid candidate revision"
      select_suite "$suite"
      harness="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
      cd -- "$2"
      assert_revision
      host_environment; assert_clean
      local rust_version
      rust_version="$(rustc +1.94.1 -V | cut -d' ' -f2)" || die "cannot determine Rust version"
      [[ "$rust_version" == 1.94.1 ]] || die "Rust 1.94.1 unavailable"
      printf 'Candidate SHA: %s\nCandidate tree: %s\nSuite: %s\n' "$sha" "$tree" "$suite"
      prepare_candidate
      assert_revision
      local fixture failed=0
      for fixture in "${fixtures[@]}"; do
        # The immutable harness wrapper verifies an actual single successful
        # fixture. Fixed environment values opt in to the candidate checks.
        assert_revision
        assert_clean
        printf 'Fixture: %s\n' "$fixture"
        if systemd-run --user --scope --quiet --collect env "${fixture_environment[@]}" \
            bash "$harness/verify-native-test.sh" cargo +1.94.1 test --locked --offline -p "$package" --lib \
            "${feature_args[@]}" "$fixture" -- --ignored --exact --nocapture --test-threads=1; then
          assert_clean
          assert_revision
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
    *) die "usage: preflight | run CANDIDATE SHA TREE [SUITE]" ;;
  esac
}
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
