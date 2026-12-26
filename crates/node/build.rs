//! Refuse compilation against a stale native/proof source binding.
#[path = "../../methods/binding.rs"]
mod binding;
use std::{fs, path::Path};
fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root");
    let profile = root.join("spec/EXECUTABLE_PROFILE.json");
    println!("cargo:rerun-if-changed={}", profile.display());
    let (actual, inventory) = binding::inventory(&root);
    let binding: serde_json::Value = serde_json::from_slice(&fs::read(profile).expect(
        "pinned executable profile; build real prover and run tools/pin-executable-profile.py",
    ))
    .expect("executable profile JSON");
    assert_eq!(
        binding["format"], "RLD-EXECUTABLE-PROFILE-2",
        "executable profile format"
    );
    assert_eq!(
        binding["source_digest"].as_str(),
        Some(actual.as_str()),
        "native/proof source binding is stale: build real rld-prover, then run tools/pin-executable-profile.py; never reuse old monetary state"
    );
    assert_eq!(
        binding["source_files"], inventory,
        "executable inventory mismatch"
    );
    println!("cargo:rustc-env=RLD_EXECUTABLE_SOURCE_DIGEST={actual}");
}
