use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=REJENTT_BWRAP_SHA256");
    if let Ok(digest) = env::var("REJENTT_BWRAP_SHA256") {
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            panic!("REJENTT_BWRAP_SHA256 must contain exactly 64 hexadecimal characters");
        }
        println!("cargo:rustc-env=REJENTT_BWRAP_SHA256={digest}");
    }
}
