#![cfg(all(target_os = "linux", feature = "linked-managed-runtime-qualification"))]

// Links the ordinary library, not its cfg(test) Core. Unavailable or failed
// native setup is a failure, as with the original exact owner-rule fixture.
#[test]
#[ignore = "requires a suitable native Linux runner"]
fn linked_native_managed_owner_route_and_cleanup() {
    rejentt::frontend::network_approval_qualification::run_controlled_native_managed_route(false);
}

#[test]
#[ignore = "requires a suitable native Linux runner"]
fn linked_native_managed_owner_route_retains_across_build_turns() {
    rejentt::frontend::network_approval_qualification::run_controlled_native_managed_route(true);
}
