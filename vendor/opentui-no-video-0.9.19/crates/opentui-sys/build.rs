use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};

const HEADER_SHA256: &str = "3a394e63d1dc6a8faa2a92f37c4075ab56ac1e8a04fbcbab7cd9e6f5c44569bc";

fn verify(data: &[u8], sha256: &str, description: &str) {
    assert_eq!(
        Sha256::digest(data).iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
        sha256,
        "{description} does not match the approved OpenTUI no-video build"
    );
}

fn main() {
    println!("cargo:rerun-if-env-changed=REJENTT_OPENTUI_NO_VIDEO_DIR");
    let target = env::var("TARGET").expect("Cargo target");
    assert!(
        env::var_os("CARGO_FEATURE_STATIC").is_some(),
        "Rejentt's no-video OpenTUI source package supports only static linkage"
    );
    let file = match target.as_str() {
        "x86_64-unknown-linux-gnu" | "aarch64-apple-darwin" => "libopentui.a",
        "x86_64-pc-windows-msvc" => "opentui-static.lib",
        _ => panic!("unsupported native OpenTUI Rust target"),
    };
    let input = PathBuf::from(
        env::var_os("REJENTT_OPENTUI_NO_VIDEO_DIR")
            .expect("build the pinned native OpenTUI with the Rejentt bundle script first"),
    );
    let manifest = input.join("job-native-inputs.tsv");
    println!("cargo:rerun-if-changed={}", manifest.display());
    let entry = fs::read_to_string(manifest).expect("read same-build OpenTUI input inventory");
    let prefix = format!("{target}\t{file}\t");
    let digest = entry
        .strip_suffix('\n')
        .and_then(|line| line.strip_prefix(&prefix))
        .filter(|sha| sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .expect("invalid same-build OpenTUI input inventory");
    let header_path = input.join("opentui.h");
    let archive_path = input.join(file);
    for path in [&header_path, &archive_path] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    verify(
        &fs::read(header_path).expect("read OpenTUI header"),
        HEADER_SHA256,
        "OpenTUI ABI header",
    );
    let archive = fs::read(archive_path).expect("read OpenTUI static library");
    verify(&archive, digest, "OpenTUI static library");
    // Link only the verified bytes, not the mutable original or a shared library.
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    let link_name = format!("rejentt_opentui_novideo_{digest}");
    let archive_name = if target.ends_with("-msvc") {
        format!("{link_name}.lib")
    } else {
        format!("lib{link_name}.a")
    };
    fs::write(out.join(archive_name), archive)
        .expect("stage verified OpenTUI static library");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static={link_name}");
    match target.as_str() {
        "x86_64-unknown-linux-gnu" => {
            for name in ["m", "dl", "pthread"] {
                println!("cargo:rustc-link-lib={name}");
            }
        }
        "aarch64-apple-darwin" => {
            for framework in ["AppKit", "Foundation", "ImageIO", "CoreFoundation", "CoreAudio", "AudioToolbox"] {
                println!("cargo:rustc-link-lib=framework={framework}");
            }
            for name in ["c++", "objc"] {
                println!("cargo:rustc-link-lib={name}");
            }
        }
        "x86_64-pc-windows-msvc" => {
            for name in ["kernel32", "ntdll", "user32", "bcrypt", "legacy_stdio_definitions"] {
                println!("cargo:rustc-link-lib={name}");
            }
        }
        _ => panic!("unsupported native OpenTUI Rust target"),
    }
    println!("cargo:lib_dir={}", out.display());
    println!("cargo:static=1");
}
