"""Install the packed admission path in a fresh V5 proof build, with one journal."""
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().parent


def apply(out, replace):
    src = out / "crates/protocol/src"
    shutil.copyfile(HERE / "packed.rs", src / "packed.rs")
    replace(src / "lib.rs", "pub mod pq;", "pub mod pq;\npub mod packed;")
    path = src / "proof.rs"
    replace(path, "pub fn execute_admission(w: &AdmissionWitness) -> Result<Vec<u8>> {",
            """pub fn execute_admission(w: &AdmissionWitness) -> Result<Vec<u8>> {
    ordered_admission(w, None)
}

pub fn ordered_admission(w: &AdmissionWitness, order: Option<&[u32]>) -> Result<Vec<u8>> {""")
    replace(path, """    all.sort_unstable();
    ensure!(
        crate::codec::sorted_unique(&all),
        "shared public signing key"
    );""", """    if let Some(indices) = order {
        crate::packed::check_order(&all, indices)?;
    } else {
        all.sort_unstable();
        ensure!(crate::codec::sorted_unique(&all), "shared public signing key");
    }""")
    replace(path, "    let mut all = Vec::with_capacity(config.validators.len() * (1 + 2 * crate::KEY_COUNT as usize));",
            """    let root = if order.is_some() {
        crate::packed::streaming_root
    } else {
        crypto::inventory_root
    };
    let mut all = Vec::with_capacity(config.validators.len() * (1 + 2 * crate::KEY_COUNT as usize));""")
    replace(path, "crypto::inventory_root(config, v.identity,", "root(config, v.identity,", 2)
    native = out / "methods/guest/src/bin/native.rs"
    replace(native, "    let length: u32 = risc0_zkvm::guest::env::read();",
            """    let length: u32 = risc0_zkvm::guest::env::read();
    if length == 0 {
        let journal = rld_protocol::packed::run_guest().expect("complete ordered admission");
        risc0_zkvm::guest::env::commit_slice(&journal);
        return;
    }""")
    tests = out / "crates/cli/src/v5_tests.rs"
    tests.write_text(tests.read_text() + "\n" + (HERE / "packed_test.rs").read_text())
    main = out / "crates/prover/src/main.rs"
    replace(main, "enum Command {\n    Profile,", "enum Command {\n    AdmissionModes,\n    Profile,")
    replace(main, "        Command::Profile => println!", """        Command::AdmissionModes => println!("{}", serde_json::json!({
            "modes": ["reference", "packed"],
            "profile": "RLD-V5-SUCCINCT-ADMISSION-1"
        })),
        Command::Profile => println!""")
    replace(main, "// Discard execution traces", """fn admission_input(w: &rld_protocol::model::AdmissionWitness) -> Result<Option<rld_protocol::packed::Packed>> {
    match std::env::var("RLD_V5_ADMISSION_ORDER") {
        Err(std::env::VarError::NotPresent) => Ok(Some(rld_protocol::packed::pack(w)?)),
        Ok(choice) if choice == "packed" => Ok(Some(rld_protocol::packed::pack(w)?)),
        Ok(choice) if choice == "reference" => Ok(None),
        _ => anyhow::bail!("unknown admission order"),
    }
}
fn write_input(
    builder: &mut risc0_zkvm::ExecutorEnvBuilder<'_>,
    bytes: &[u8],
    packed: Option<rld_protocol::packed::Packed>,
) -> Result<()> {
    if let Some(input) = packed {
        builder.write(&0u32)?;
        builder.write(&u32::try_from(input.descriptor.len())?)?;
        builder.write_slice(&input.descriptor);
        builder.write_slice(&input.pools);
        builder.write_slice(&input.order);
        Ok(())
    } else {
        write_native(builder, bytes)
    }
}

// Discard execution traces""")
    replace(main, "    let validators = witness.inventories.len();",
            "    let validators = witness.inventories.len();\n    let packed = admission_input(&witness)?;")
    replace(main, "    write_native(&mut builder, &bytes)?;",
            "    write_input(&mut builder, &bytes, packed)?;", 2)
    replace(main, "    witness: serde_json::Value,",
            "    witness: serde_json::Value,\n    packed: Option<rld_protocol::packed::Packed>,")
    replace(main, "            let json = match &witness {", """            let packed = match &witness {
                NativeInput::Admission(w) => admission_input(w)?,
                _ => None,
            };
            let json = match &witness {""")
    for image, value in (("native", "packed"), ("controller", "None")):
        anchor = "                expected." + image + "_image,\n                journal,\n                json,"
        replace(main, anchor, anchor + "\n                " + value + ",")
