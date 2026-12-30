#![no_main]
use rld_protocol::v5_inventory as relation;
use risc0_zkvm::{guest::env, sha::Digest};
risc0_zkvm::guest::entry!(main);
fn main() {
    let size: u32 = env::read();
    assert!((33..=relation::MAX_INPUT).contains(&(size as usize)));
    let mut bytes = vec![0; size as usize];
    env::read_slice(&mut bytes);
    let result = relation::run(&bytes, |image, journal| {
        env::verify(Digest::from(image), journal).expect("required inventory receipt");
        Ok(())
    }).expect("inventory check");
    relation::check_journal(&result, bytes[1..33].try_into().unwrap()).unwrap();
    env::commit_slice(&result);
}
