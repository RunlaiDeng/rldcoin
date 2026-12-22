#![cfg_attr(target_os = "zkvm", no_main)]

// Explicitly not linked to RLD's production methods or guest metadata.
#[cfg(target_os = "zkvm")]
risc0_zkvm::guest::entry!(main);

#[cfg(target_os = "zkvm")]
fn main() {
    let len: u32 = risc0_zkvm::guest::env::read();
    assert!((len as usize) <= rld_protocol::pq_transfer::MAX_FIXTURE_BYTES);
    let mut bytes = vec![0u8; len as usize];
    risc0_zkvm::guest::env::read_slice(&mut bytes);
    match rld_protocol::pq_transfer::execute_fixture(&bytes) {
        Ok(journal) => risc0_zkvm::guest::env::commit_slice(&journal),
        Err(_) => risc0_zkvm::guest::env::commit_slice(b"RLD-LOCAL-MLDSA65-FIXTURE-1-REJECTED"),
    }
}

#[cfg(not(target_os = "zkvm"))]
fn main() {
    panic!("research guest needs the official riscv32im-risc0-zkvm-elf target");
}
