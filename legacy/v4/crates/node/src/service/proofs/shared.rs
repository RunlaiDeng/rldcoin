//! Optional bounded, single-operator receipt cache shared by local nodes.
//! No witnesses or keys are written here. Every hit needs Job::verify and
//! normal live-node publication. A slot collision is a miss, never a match.
use super::*;
use crate::store::atomic_replace;
use std::fs::OpenOptions;

const CAP: usize = rld_protocol::MAX_RECEIPT + 128;

pub(super) struct Slot {
    _lock: File,
    path: PathBuf,
    key: Id,
}

impl Slot {
    pub(super) fn claim(job: &Job) -> Result<Option<Self>> {
        let Some(root) = std::env::var_os("RLD_SHARED_RECEIPTS") else {
            return Ok(None);
        };
        Self::open(Path::new(&root), fingerprint(job)).map(Some)
    }

    fn open(root: &Path, key: Id) -> Result<Self> {
        let dir = root.symlink_metadata()?;
        ensure!(
            root.is_absolute() && dir.is_dir(),
            "expected absolute shared receipt directory"
        );
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            ensure!(dir.mode() & 0o777 == 0o700, "private receipt directory");
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let path = root.join(format!("rld-pool-{:02x}.cbor", key.0[0]));
        let lock = options.open(path.with_extension("lock"))?;
        lock.try_lock_exclusive()
            .context("shared proof slot in use, retry after the current job")?;
        // Recover a crashed writer only in the private disposable cache.
        let pending = path.with_extension("next");
        if pending.try_exists()? {
            ensure!(pending.symlink_metadata()?.is_file(), "bad pending entry");
            fs::remove_file(pending)?;
        }
        Ok(Self {
            _lock: lock,
            path,
            key,
        })
    }

    pub(super) fn read(&self) -> Result<Option<Blob>> {
        if !self.path.try_exists()? {
            return Ok(None);
        }
        ensure!(self.path.symlink_metadata()?.is_file(), "bad cache entry");
        let (key, candidate): (Id, Blob) = decode(&read_bounded(&self.path, CAP)?, CAP)?;
        Ok((key == self.key).then_some(candidate))
    }

    pub(super) fn store_verified(&self, receipt: &Blob) -> Result<()> {
        ensure!(receipt.0.len() <= rld_protocol::MAX_RECEIPT, "receipt size");
        atomic_replace(&self.path, &encode(&(self.key, receipt)))
    }
}

fn fingerprint(job: &Job) -> Id {
    Id::digest(&encode(&(
        "RLD-SHARED-RECEIPT-1",
        crate::executable_source_digest(),
        job.currency.id(),
        &job.currency.proof,
        job.kind(),
        job.id,
        job.image,
        Id::digest(&job.journal),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("rld-pool-{}", OsRng.next_u64()));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn bounded_cache_never_confuses_collisions_and_recovers_writers() -> Result<()> {
        let temp = Temp::new();
        let a = Id([8; 32]);
        let mut b = a;
        b.0[31] ^= 1;
        let slot = Slot::open(&temp.0, a)?;
        assert!(slot.read()?.is_none());
        assert!(Slot::open(&temp.0, b).is_err());
        let sample = Blob(vec![9; 31]);
        slot.store_verified(&sample)?;
        private_create(&slot.path.with_extension("next"), b"incomplete")?;
        drop(slot);
        assert_eq!(Slot::open(&temp.0, a)?.read()?, Some(sample));
        let slot = Slot::open(&temp.0, b)?;
        assert!(slot.read()?.is_none());
        fs::write(&slot.path, b"not a receipt")?;
        assert!(slot.read().is_err());
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires a matching real succinct empty-index receipt and witness"]
    async fn recheck_public_mint_receipt() -> Result<()> {
        use rld_protocol::mints::index;
        let dir = PathBuf::from(std::env::var_os("RLD_PUBLIC_MINT_SAMPLE").context("sample")?);
        let bytes = read_bounded(&dir.join("witness.cbor"), CAP)?;
        let proof::NativeInput::MintIndex(w) = decode(&bytes, CAP)? else {
            anyhow::bail!("Mint index sample required")
        };
        let claim = index::execute(&w)?;
        ensure!(
            claim.count == 0 && w.currency.network == "research",
            "sample"
        );
        ensure!(crate::matches_executable(&w.currency)?, "wrong profile");
        let mut job = Job {
            id: Id::digest(&bytes),
            bytes,
            image: w.currency.proof.native_image,
            journal: index::journal(&claim),
            product: Product::MintIndex(0, claim),
            currency: w.currency,
        };
        let receipt = decode(&read_bounded(&dir.join("receipt.cbor"), CAP)?, CAP)?;
        job.verify(&receipt)?;
        let temp = Temp::new();
        Slot::open(&temp.0, fingerprint(&job))?.store_verified(&receipt)?;
        for _ in 0..5 {
            let start = Instant::now();
            let cached = Slot::open(&temp.0, fingerprint(&job))?.read()?.unwrap();
            job.verify(&cached)?;
            println!("verified_reuse_us={}", start.elapsed().as_micros());
        }
        let mut changed = receipt.clone();
        changed.0[0] ^= 1;
        assert!(job.verify(&changed).is_err());
        let original = fingerprint(&job);
        job.journal[0] ^= 1;
        assert_ne!(fingerprint(&job), original);
        assert!(job.verify(&receipt).is_err());
        job.journal[0] ^= 1;
        if let Some(prover) = std::env::var_os("RLD_SAMPLE_PROVER") {
            // Use an empty, dedicated test directory, never an operator's pool.
            let shared = dir.join("shared");
            let configured = std::env::var_os("RLD_SHARED_RECEIPTS");
            ensure!(configured.as_deref() == Some(shared.as_os_str()));
            ensure!(fs::read_dir(&shared)?.next().is_none());
            Slot::open(&shared, original)?.store_verified(&receipt)?;
            let job = Arc::new(job);
            for _ in 0..2 {
                let home = Temp::new();
                let workspace = Arc::new(Workspace {
                    root: home.0.clone(),
                    capacity: default_bytes(),
                    active: Mutex::new(BTreeSet::new()),
                    _lock: File::create(home.0.join("LOCK"))?,
                });
                let start = Instant::now();
                let result = execute(
                    job.clone(),
                    Path::new(&prover),
                    workspace,
                    Duration::from_secs(1),
                )
                .await?;
                println!("workspace_reuse_us={}", start.elapsed().as_micros());
                assert_eq!(result, receipt);
                let path = home.0.join(format!("native-{}.receipt.cbor", job.id));
                assert_eq!(fs::read(path)?, encode(&receipt));
                // Lock + witness + locally verified receipt. No proof attempt.
                assert_eq!(fs::read_dir(&home.0)?.count(), 3);
            }
        }
        Ok(())
    }
}
