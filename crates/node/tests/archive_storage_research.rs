//! Research-only measurement of the real event archive codec with no-value data.
//! Run: cargo test -p rld-node --locked --offline --test archive_storage_research -- --nocapture
use rld_node::store::Store;
use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const HEADER: &[u8] = b"RLD-EVENT-SEGMENT-1\n";
// The two existing no-value journal payloads from store.rs's relative-head test.
const INITIAL: &[u8] = b"no-value initial journal fixture";
const NEXT: &[u8] = b"second local journal frame";

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("rld-archive-bytes-{}-{stamp}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn allocated(paths: &[PathBuf]) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(
        paths
            .iter()
            .map(|p| fs::metadata(p).unwrap().blocks() * 512)
            .sum(),
    )
}

#[cfg(not(unix))]
fn allocated(_paths: &[PathBuf]) -> Option<u64> {
    None
}

fn sole_file(dir: &Path) -> PathBuf {
    let mut files = fs::read_dir(dir).unwrap();
    let entry = files.next().unwrap().unwrap();
    assert!(entry.file_type().unwrap().is_file());
    assert!(files.next().is_none());
    entry.path()
}

fn measure(expected_batch: u64) {
    let scratch = Scratch::new();
    let root = scratch.0.join("journal");
    let anchor = scratch.0.join("external-head.cbor");
    let mut store = Store::create(&root, &anchor, INITIAL).unwrap();
    let final_generation = 128 + expected_batch;
    let before_generation = if expected_batch == 64 {
        final_generation - 1
    } else {
        final_generation
    };
    for _ in 2..=before_generation {
        store.append(NEXT).unwrap();
    }
    let originals: Vec<_> = (1..=expected_batch)
        .map(|n| root.join("events").join(format!("{n:020}.cbor")))
        .collect();
    let loose: Vec<_> = originals.iter().map(|p| fs::read(p).unwrap()).collect();
    let loose_bytes: usize = loose.iter().map(Vec::len).sum();
    let loose_allocated = allocated(&originals);
    assert!(
        !root
            .join("archive")
            .join("00000000000000000001.cbor")
            .exists()
    );

    if expected_batch == 64 {
        // The current Store automatically rotates a full cohort at generation 192.
        store.append(NEXT).unwrap();
    } else {
        assert!(store.archive_completed().unwrap());
    }
    assert_eq!(store.tip.generation, final_generation);
    assert_eq!(fs::read_dir(root.join("events")).unwrap().count(), 128);
    assert!(originals.iter().all(|p| !p.exists()));
    assert!(!root.join("ARCHIVING").exists());
    assert!(!root.join("PENDING").exists());

    let seal = root.join("archive").join("00000000000000000001.cbor");
    let pack_path = sole_file(&root.join("archive").join("objects"));
    let pack = fs::read(&pack_path).unwrap();
    let seal_bytes = fs::metadata(&seal).unwrap().len() as usize;
    let retired_allocated = allocated(&[pack_path, seal]);
    let mut cursor = HEADER.len();
    assert!(pack.starts_with(HEADER));
    for original in &loose {
        let length = u64::from_be_bytes(pack[cursor..cursor + 8].try_into().unwrap()) as usize;
        assert_eq!(length, original.len());
        cursor += 8;
        assert_eq!(&pack[cursor..cursor + length], original.as_slice());
        cursor += length;
    }
    assert_eq!(cursor, pack.len());
    let pack_overhead = pack.len() - loose_bytes;
    assert_eq!(pack_overhead, HEADER.len() + 8 * expected_batch as usize);

    let expected_tip = store.tip.clone();
    drop(store);
    let mut cold = Store::open(&root, &anchor, false).unwrap();
    let mut replayed = 0;
    cold.walk(|n, data| {
        assert_eq!(n, replayed + 1);
        assert_eq!(data, if n == 1 { INITIAL } else { NEXT });
        replayed = n;
        Ok(())
    })
    .unwrap();
    assert_eq!(replayed, final_generation);
    assert_eq!(cold.tip, expected_tip);

    println!(
        "batch={expected_batch} generations={final_generation} payload_bytes={} loose_cbor_bytes={loose_bytes} pack_bytes={} seal_bytes={seal_bytes} archive_minus_loose_bytes={} loose_file_allocated={loose_allocated:?} archive_file_allocated={retired_allocated:?} replayed={replayed}",
        INITIAL.len() + (expected_batch as usize - 1) * NEXT.len(),
        pack.len(),
        pack_overhead + seal_bytes,
    );
}

#[test]
fn measure_single_and_full_synthetic_archive_cohorts() {
    measure(1);
    measure(64);
}
