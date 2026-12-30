//! Refuse compilation against a stale native/proof source binding.
#[path = "../../methods/binding.rs"]
mod binding;
use sha2::{Digest, Sha256};
use std::{fs, path::Path};
fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root");
    let profile = root.join("spec/EXECUTABLE_PROFILE.json");
    println!("cargo:rerun-if-changed={}", profile.display());
    let (actual, inventory) = binding::inventory(&root);
    let binding: serde_json::Value =
        serde_json::from_slice(&fs::read(profile).expect("expected the native V5 profile"))
            .expect("executable profile JSON");
    assert_eq!(
        binding["format"], "RLD-V5-RESEARCH-REPLAY-1",
        "executable profile format"
    );
    assert_eq!(
        binding["source_digest"].as_str(),
        Some(actual.as_str()),
        "native V5 binding is stale. Review the changes before regenerating the research profile"
    );
    assert_eq!(
        binding["source_files"], inventory,
        "executable inventory mismatch"
    );
    const BACKEND: &str = "rld-v5-ml-dsa-65-segmented-replay-1";
    assert_eq!(
        binding["signature_scheme"],
        "RLD-V5-MLDSA65-COMMITTED-HEIGHT-POOL-PBFT-1"
    );
    assert_eq!(binding["succinct"], false);
    let proof = &binding["proof_profile"];
    assert_eq!(proof["backend"], BACKEND);
    let raw = hex::decode(&actual).expect("source digest");
    for field in [
        "native_image",
        "controller_image",
        "control_root",
        "verifier_parameters",
    ] {
        let expected = Sha256::new()
            .chain_update(format!("{BACKEND}/{field}"))
            .chain_update(&raw)
            .finalize();
        assert_eq!(proof[field], format!("{expected:x}"), "V5 {field} mismatch");
    }
    println!("cargo:rustc-env=RLD_EXECUTABLE_SOURCE_DIGEST={actual}");
}
