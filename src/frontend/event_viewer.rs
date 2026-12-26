//! Bounded, read-only event projection shared by terminal frontends.

pub mod capture;
pub mod diff;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod live;
