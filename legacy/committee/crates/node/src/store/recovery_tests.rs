use super::*;

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Result<Self> {
        let root = std::env::temp_dir().join(format!(
            "rld-journal-recovery-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&root)?;
        Ok(Self(root))
    }

    fn paths(&self) -> (PathBuf, PathBuf) {
        (self.0.join("journal"), self.0.join("tip.cbor"))
    }

    fn interrupt(&self) -> Result<Pending> {
        let (root, head) = self.paths();
        let journal = Store::create(&root, &head, b"first")?;
        let frame = Frame {
            generation: 2,
            previous: journal.tip.head,
            payload: Blob(b"second".to_vec()),
        };
        let bytes = encode(&frame);
        fs::write(journal.event_path(2), &bytes)?;
        Ok(Pending {
            old: journal.tip.clone(),
            new: Tip {
                generation: 2,
                head: Id::digest(&bytes),
            },
        })
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn reserved_or_occupied_staging_paths_leave_no_partial_journal() -> Result<()> {
    let sandbox = Sandbox::new()?;
    let (root, head) = sandbox.paths();
    let stage = head.with_extension("next");
    assert!(Store::create(&root, &stage, b"first").is_err());
    assert!(Store::create(&stage, &head, b"first").is_err());
    assert!(!stage.exists());
    fs::write(&stage, b"retained")?;
    assert!(Store::create(&root, &head, b"first").is_err());
    assert_eq!(fs::read(stage)?, b"retained");
    assert!(!root.exists() && !head.exists());
    Ok(())
}

#[test]
fn reopened_journal_cannot_advance_after_a_failed_replay() -> Result<()> {
    let sandbox = Sandbox::new()?;
    let (root, head) = sandbox.paths();
    let first = Store::create(&root, &head, b"first")?.tip;
    let mut opened = Store::open(&root, &head, false)?;
    assert!(opened.append(b"before replay").is_err());
    assert!(opened.walk(|_, _| anyhow::bail!("failed replay")).is_err());
    assert!(opened.archive_completed().is_err());
    assert!(opened.append(b"after failure").is_err());
    assert_eq!(fs::read(&head)?, encode(&first));
    assert!(!opened.event_path(2).exists());
    opened.walk(|_, _| Ok(()))?;
    opened.finish_recovery()?;
    opened.append(b"second")?;
    Ok(())
}

#[test]
fn orphan_publication_requires_successful_replay_and_reopens_exactly_once() -> Result<()> {
    let sandbox = Sandbox::new()?;
    let (root, head) = sandbox.paths();
    let tips = sandbox.interrupt()?;
    assert!(Store::open(&root, &head, false).is_err());
    let mut journal = Store::open(&root, &head, true)?;
    assert!(journal.finish_recovery().is_err());
    assert!(
        journal
            .walk(|_, _| anyhow::bail!("interrupted replay"))
            .is_err()
    );
    assert!(journal.finish_recovery().is_err());
    assert_eq!(fs::read(&head)?, encode(&tips.old));
    assert!(!root.join("PENDING").exists());
    journal.walk(|_, _| Ok(()))?;
    journal.finish_recovery()?;
    drop(journal);

    let mut reopened = Store::open(&root, &head, false)?;
    assert_eq!(reopened.tip, tips.new);
    let mut events = vec![];
    reopened.walk(|_, payload| {
        events.push(payload.to_vec());
        Ok(())
    })?;
    assert_eq!(events, vec![b"first".to_vec(), b"second".to_vec()]);
    Ok(())
}

#[test]
fn recovery_preserves_both_staging_files_on_mismatch() -> Result<()> {
    let sandbox = Sandbox::new()?;
    let (root, head) = sandbox.paths();
    let tips = sandbox.interrupt()?;
    fs::write(root.join("PENDING"), encode(&tips))?;
    fs::write(root.join("MANIFEST.next"), encode(&tips.new))?;
    fs::write(head.with_extension("next"), encode(&tips.old))?;
    let mut journal = Store::open(&root, &head, true)?;
    journal.walk(|_, _| Ok(()))?;
    assert!(journal.finish_recovery().is_err());
    assert_eq!(fs::read(root.join("MANIFEST.next"))?, encode(&tips.new));
    assert_eq!(fs::read(head.with_extension("next"))?, encode(&tips.old));
    assert_eq!(fs::read(&head)?, encode(&tips.old));
    assert_eq!(fs::read(root.join("PENDING"))?, encode(&tips));
    Ok(())
}

#[test]
fn pending_predecessor_must_agree_with_replayed_journal() -> Result<()> {
    let sandbox = Sandbox::new()?;
    let (root, head) = sandbox.paths();
    let mut tips = sandbox.interrupt()?;
    tips.old.head = Id([7; 32]);
    fs::write(root.join("PENDING"), encode(&tips))?;
    fs::write(root.join("MANIFEST"), encode(&tips.new))?;
    fs::write(&head, encode(&tips.old))?;
    let mut journal = Store::open(&root, &head, true)?;
    let error = journal.walk(|_, _| Ok(())).unwrap_err();
    assert!(error.to_string().contains("predecessor mismatch"));
    assert!(journal.finish_recovery().is_err());
    assert_eq!(fs::read(&head)?, encode(&tips.old));
    assert_eq!(fs::read(root.join("PENDING"))?, encode(&tips));
    Ok(())
}
