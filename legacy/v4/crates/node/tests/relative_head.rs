//! Keep the subprocess outside the library tests. Forking while another test
//! holds a journal lock can keep that lock alive until the child calls exec.
use rld_node::store::Store;
use std::process::Command;
use std::{
    fs,
    path::{Path, PathBuf},
};

const SANDBOX_ENV: &str = "RLD_TEST_RELATIVE_JOURNAL_HEAD_DIRECTORY";

#[test]
fn bare_external_latest_head_supports_create_append_and_verified_reopen() {
    if let Some(child_root) = std::env::var_os(SANDBOX_ENV) {
        // The subprocess has its own current directory; do not alter
        // the working directory of other tests in the parent process.
        assert_eq!(
            std::env::current_dir().unwrap(),
            fs::canonicalize(child_root).unwrap()
        );
        let root = Path::new("journal");
        let head = Path::new("retained-tip.cbor");
        let mut journal = Store::create(root, head, b"no-value initial journal fixture")
            .expect("create with bare external latest-head filename");
        let committed = journal.append(b"second local journal frame").unwrap();
        assert!(head.is_file());
        assert!(!root.join(head).exists());
        drop(journal);

        let mut reopened = Store::open(root, head, false).unwrap();
        let mut frames = vec![];
        reopened
            .walk(|n, payload| {
                frames.push((n, payload.to_vec()));
                Ok(())
            })
            .unwrap();
        assert_eq!(
            frames,
            vec![
                (1, b"no-value initial journal fixture".to_vec()),
                (2, b"second local journal frame".to_vec())
            ]
        );
        assert_eq!(reopened.tip.head, committed);
        drop(reopened);
        let inside = Path::new("journal/inside-head.cbor");
        let error = Store::open(root, inside, false)
            .err()
            .expect("reject latest head inside stored journal");
        assert!(error.to_string().contains("outside the store"));
        #[cfg(unix)]
        {
            let link = Path::new("linked-head.cbor");
            std::os::unix::fs::symlink(head, link).unwrap();
            let error = Store::open(root, link, false)
                .err()
                .expect("reject symlink latest head");
            assert!(error.to_string().contains("head symlink"));
        }
        return;
    }

    struct LocalDir(PathBuf);
    impl Drop for LocalDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let temp = LocalDir(std::env::temp_dir().join(format!(
        "rld-relative-journal-fixture-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    )));
    fs::create_dir(&temp.0).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("bare_external_latest_head_supports_create_append_and_verified_reopen")
        .arg("--nocapture")
        .current_dir(&temp.0)
        .env(SANDBOX_ENV, &temp.0)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "isolated journal child failed:
{}
{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
}
