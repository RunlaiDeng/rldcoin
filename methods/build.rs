//! Assemble the actual release guests with the SDK's locked compatibility kernel.
//! The host profile never supplies image IDs to the prover.
mod binding;

use risc0_binfmt::{ProgramBinary, compute_image_id};
use risc0_zkos_v1compat::V1COMPAT_ELF;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{env, fmt::Write, fs, path::PathBuf, process::Command};

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_owned();
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let (source_digest, inventory) = binding::inventory(&root);
    for name in [
        "RLD_GUEST_TOOLCHAIN",
        "RLD_GUEST_ELF_DIR",
        "RISC0_SKIP_BUILD",
        "RISC0_DEV_MODE",
    ] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    for name in ["RISC0_SKIP_BUILD", "RISC0_DEV_MODE"] {
        assert!(
            env::var_os(name).is_none(),
            "unset {name} to build real guests"
        );
    }

    // Other hosts may assemble an exact, published Linux guest pair. Verify
    // both bytes and image IDs independently before exposing either constant.
    let (directory, imported) = if let Some(dir) = env::var_os("RLD_GUEST_ELF_DIR") {
        let file = root.join("spec/EXECUTABLE_PROFILE.json");
        println!("cargo:rerun-if-changed={}", file.display());
        let pin: Value = serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
        assert_eq!(pin["format"], "RLD-EXECUTABLE-PROFILE-2");
        assert_eq!(pin["source_digest"], source_digest, "stale guest source");
        assert_eq!(pin["source_files"], inventory);
        (
            PathBuf::from(dir)
                .canonicalize()
                .expect("guest ELF directory"),
            Some(pin),
        )
    } else {
        let dir = out.join("guests");
        let status = Command::new("python3")
            .arg("-I")
            .arg(root.join("methods/guest_build.py"))
            .arg(&dir)
            .status()
            .expect("run canonical guest compiler with Python 3.11+");
        assert!(status.success(), "guest compilation failed");
        (dir, None)
    };
    let mut generated = String::new();
    let mut artifacts = json!({"kernel_sha256":digest(V1COMPAT_ELF)});
    for role in ["native", "controller"] {
        let path = directory.join(format!("{role}.elf"));
        if imported.is_some() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
        let elf = fs::read(&path).expect("user ELF");
        if let Some(pin) = &imported {
            assert_eq!(
                pin["guest_artifacts"][role]["user_sha256"],
                digest(&elf),
                "unapproved {role} user ELF"
            );
        }
        let binary = ProgramBinary::new(&elf, V1COMPAT_ELF).encode();
        let image = compute_image_id(&binary).expect("compute image from combined program");
        artifacts[role] = json!({
            "user_sha256": digest(&elf), "user_bytes": elf.len(),
            "program_sha256": digest(&binary), "program_bytes": binary.len()
        });
        if let Some(pin) = &imported {
            assert_eq!(
                pin["proof_profile"][format!("{role}_image")],
                image.to_string(),
                "{role} image mismatch"
            );
        }
        let name = role.to_ascii_uppercase();
        fs::write(out.join(format!("{role}.bin")), &binary).unwrap();
        writeln!(generated, "pub const {name}_ELF: &[u8] = include_bytes!(concat!(env!(\"OUT_DIR\"), \"/{role}.bin\"));").unwrap();
        writeln!(
            generated,
            "pub const {name}_ID: [u32; 8] = {:?};",
            image.as_words()
        )
        .unwrap();
    }
    if let Some(pin) = imported {
        assert_eq!(
            pin["guest_artifacts"], artifacts,
            "unapproved guest artifacts"
        );
    }
    let (after, _) = binding::inventory(&root);
    assert_eq!(source_digest, after, "source changed during guest build");
    let evidence = json!({
        "format":"RLD-EXECUTABLE-PROFILE-2",
        "source_digest":source_digest,
        "source_files":inventory,
        "guest_artifacts":artifacts,
    });
    fs::write(out.join("binding.json"), evidence.to_string()).unwrap();
    fs::write(out.join("methods.rs"), generated).unwrap();
}
