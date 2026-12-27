// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
//! Adapted from OpenAI Codex `codex-rs/bwrap/build.rs` at commit
//! `68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0). The linked Bubblewrap sources
//! retain their upstream LGPL-2.0-or-later notices and are listed in `UPSTREAM.md`.

use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rustc-check-cfg=cfg(bwrap_available)");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let source_dir = manifest_dir.join("vendor/bubblewrap");
    for source in [
        "bubblewrap.c",
        "bind-mount.c",
        "bind-mount.h",
        "network.c",
        "network.h",
        "utils.c",
        "utils.h",
    ] {
        println!(
            "cargo:rerun-if-changed={}",
            source_dir.join(source).display()
        );
    }
    for variable in [
        "PKG_CONFIG_ALLOW_CROSS",
        "PKG_CONFIG_PATH",
        "PKG_CONFIG_SYSROOT_DIR",
    ] {
        println!("cargo:rerun-if-env-changed={variable}");
    }

    if env::var("CARGO_CFG_TARGET_OS").ok().as_deref() != Some("linux") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("Cargo provides OUT_DIR"));
    let libcap = pkg_config::Config::new()
        .cargo_metadata(false)
        .probe("libcap")
        .unwrap_or_else(|error| {
            panic!("libcap development files are required for bundled Bubblewrap: {error}")
        });
    let config_h = out_dir.join("config.h");
    std::fs::write(
        &config_h,
        "#pragma once\n#define PACKAGE_STRING \"Bubblewrap 0.11.2 (Rejentt)\"\n",
    )
    .unwrap_or_else(|error| panic!("failed to write {}: {error}", config_h.display()));

    let mut build = cc::Build::new();
    build
        .file(source_dir.join("bubblewrap.c"))
        .file(source_dir.join("bind-mount.c"))
        .file(source_dir.join("network.c"))
        .file(source_dir.join("utils.c"))
        .include(&out_dir)
        .include(&source_dir)
        .define("_GNU_SOURCE", None)
        .define("main", Some("bwrap_main"));
    for include_path in libcap.include_paths {
        build.flag(format!("-idirafter{}", include_path.display()));
    }
    build.compile("standalone_bwrap");
    for link_path in libcap.link_paths {
        println!("cargo:rustc-link-search=native={}", link_path.display());
    }
    for library in libcap.libs {
        println!("cargo:rustc-link-lib={library}");
    }
    println!("cargo:rustc-cfg=bwrap_available");
}
