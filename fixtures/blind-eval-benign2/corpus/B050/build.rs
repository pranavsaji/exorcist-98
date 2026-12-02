use sha2::{Digest, Sha256};
use std::{env, fs, path::PathBuf};

const MODEL_SHA256: &str = "289a1004c639d21004f9c6561b3ad943a36bc46b608c855e11df4552dfbca0cd";

fn main() {
    println!("cargo:rerun-if-changed=assets/tokenizer.bin");
    let bytes = fs::read("assets/tokenizer.bin").expect("assets/tokenizer.bin missing; run `git lfs pull`");
    let digest = format!("{:x}", Sha256::digest(&bytes));
    assert_eq!(digest, MODEL_SHA256, "tokenizer.bin checksum mismatch");

    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("tokenizer.bin");
    fs::write(out, bytes).unwrap();
    println!("cargo:rustc-env=BUILD_PROFILE={}", env::var("PROFILE").unwrap());
}
