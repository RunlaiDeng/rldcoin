//! Exclusive, write-through publication of fresh local files only.
//! Never used for journal updates, validator keys or custody rotation.
use super::{directory_path, read_bounded};
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::OpenOptions,
    io::{self, Write},
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::{Component, Path, Prefix},
};

#[link(name = "kernel32")]
unsafe extern "system" {
    #[link_name = "MoveFileExW"]
    fn move_file(source: *const u16, destination: *const u16, flags: u32) -> i32;
    #[link_name = "GetDriveTypeW"]
    fn drive_type(root: *const u16) -> u32;
}

fn wide(path: &Path) -> Result<Vec<u16>> {
    let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
    ensure!(!name.contains(&0), "NUL in destination");
    name.push(0);
    Ok(name)
}

pub(crate) fn local_file(path: &Path) -> Result<()> {
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        bail!("expected a canonical drive path");
    };
    let letter = match prefix.kind() {
        Prefix::Disk(d) | Prefix::VerbatimDisk(d) => d,
        _ => bail!("local storage required"),
    };
    let root = [u16::from(letter), 58, 92, 0]; // X:\ followed by NUL
    // SAFETY: root is a terminated drive path valid until the call returns.
    let kind = unsafe { drive_type(root.as_ptr()) };
    const DRIVE_FIXED: u32 = 3;
    ensure!(kind == DRIVE_FIXED, "local fixed volume required");
    let name = path.file_name().and_then(|s| s.to_str()).context("name")?;
    ensure!(
        !name.contains(':') && !name.ends_with(['.', ' ']),
        "invalid Windows filename"
    );
    Ok(())
}

// Stage in the target directory, flush the file and ask Windows for a
// write-through move. Never allow replace, copy across volumes, or deferral.
// Leave conflicting or failed staging material for explicit inspection.
pub(crate) fn publish(path: &Path, staged: &Path, bytes: &[u8]) -> Result<()> {
    const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    ensure!(
        path.parent() == staged.parent() && path != staged,
        "invalid publication stage"
    );
    ensure!(
        !path.try_exists()? && !path.is_symlink(),
        "new file required"
    );
    let source = wide(staged)?;
    let destination = wide(path)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_WRITE_THROUGH)
        .open(staged)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    // SAFETY: both UTF-16 buffers are NUL-terminated, with no embedded NUL.
    // MoveFileExW borrows them only for this synchronous call.
    if unsafe {
        move_file(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(
        !path.is_symlink() && read_bounded(path, bytes.len())? == bytes,
        "file publication readback"
    );
    Ok(())
}

/// Publish a fresh CLI export beside its staging file. No replacement,
/// copying between filesystems, or fallback to an unsynchronized write.
pub fn publish_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let name = path.file_name().context("output filename")?;
    ensure!(
        path.as_os_str()
            .as_encoded_bytes()
            .ends_with(name.as_encoded_bytes()),
        "output path must end with a filename"
    );
    let parent = directory_path(path.parent().context("output parent")?).canonicalize()?;
    let path = parent.join(name);
    local_file(&path)?;
    let staged = parent.join(format!(".rld-{:032x}.next", rand::random::<u128>()));
    publish(&path, &staged, bytes)
}
