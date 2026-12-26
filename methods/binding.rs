use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};
fn inputs(root: &Path) -> Vec<PathBuf> {
    let mut files = vec![
        root.join("Cargo.toml"),
        root.join("Cargo.lock"),
        root.join("rust-toolchain.toml"),
        root.join("crates/protocol/Cargo.toml"),
        root.join("methods/Cargo.toml"),
        root.join("methods/build.rs"),
        root.join("methods/binding.rs"),
        root.join("methods/guest_build.py"),
        root.join("methods/guest/Cargo.toml"),
        root.join("methods/guest/Cargo.lock"),
    ];
    fn walk(path: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(path).expect("source inventory") {
            let entry = entry.expect("source entry");
            if entry.file_type().expect("source type").is_dir() {
                walk(&entry.path(), out);
            } else if entry.path().extension().is_some_and(|e| e == "rs") {
                out.push(entry.path());
            }
        }
    }
    for path in ["crates/protocol/src", "methods/src", "methods/guest/src"] {
        // File-only watches miss newly added modules in an incremental build.
        println!("cargo:rerun-if-changed={}", root.join(path).display());
        walk(&root.join(path), &mut files);
    }
    // Match the pinning tool's canonical UTF-8 slash-delimited path order,
    // including files beside same-named subdirectories (state.rs/state/).
    files.sort_by_key(|p| {
        p.strip_prefix(root)
            .expect("source path")
            .to_str()
            .expect("source UTF8")
            .replace('\\', "/")
    });
    files
}
/// Compute the inventory from the current tree, independent of any profile.
pub fn inventory(root: &Path) -> (String, serde_json::Value) {
    let mut inventory = Vec::new();
    let mut digest = Sha256::new();
    for path in inputs(root) {
        println!("cargo:rerun-if-changed={}", path.display());
        let name = path
            .strip_prefix(root)
            .unwrap()
            .to_str()
            .expect("source UTF8")
            .replace('\\', "/");
        let bytes = fs::read(&path).expect("source bytes");
        digest.update((name.len() as u64).to_be_bytes());
        digest.update(name.as_bytes());
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(&bytes);
        inventory.push(serde_json::json!({
            "path": name, "sha256": format!("{:x}", Sha256::digest(&bytes))
        }));
    }
    (
        format!("{:x}", digest.finalize()),
        serde_json::Value::Array(inventory),
    )
}
