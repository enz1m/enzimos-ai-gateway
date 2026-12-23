// SPDX-License-Identifier: MIT
//! Provider API keys in a private folder, for a system without a keyring.
//!
//! `"credential_directory"` in the configuration names the folder. Providers
//! with `"credential_keyring": true` then read their key from the file with
//! their name in it, and the keyring is never asked.

use serde_json::Value;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

const UNAVAILABLE: &str = "API key storage unavailable";

/// The folder, when the configuration names one.
pub(crate) fn directory(config: &Value) -> Result<Option<&Path>, String> {
    match &config["credential_directory"] {
        Value::Null => Ok(None),
        Value::String(path) if path.starts_with('/') => Ok(Some(Path::new(path))),
        _ => Err("invalid credential directory".into()),
    }
}

fn file(directory: &Path, provider: &str) -> Result<PathBuf, String> {
    let plain = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    if !(1..=64).contains(&provider.len()) || !provider.bytes().all(plain) {
        return Err("invalid provider name".into());
    }
    Ok(directory.join(provider))
}

pub(crate) fn read(directory: &Path, provider: &str) -> Result<Option<String>, String> {
    crate::legacy_credential(&file(directory, provider)?, 16384)?
        .map(|(_, raw)| crate::keyring::token(&raw).ok_or_else(|| "invalid credential".into()))
        .transpose()
}

/// Stores the key, or deletes it with `None`.
#[allow(unsafe_code, reason = "Linux syscall ABI (getuid).")]
pub(crate) fn write(directory: &Path, provider: &str, key: Option<&str>) -> Result<(), String> {
    let path = file(directory, provider)?;
    let folder = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(directory)
        .map_err(|_| UNAVAILABLE)?;
    let m = folder.metadata().map_err(|_| UNAVAILABLE)?;
    if m.uid() != unsafe { libc::getuid() } || m.mode() & 0o077 != 0 {
        return Err(UNAVAILABLE.into());
    }
    let done = match key {
        None => match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
        Some(key) => {
            let key = crate::keyring::token(key.as_bytes()).ok_or("invalid credential")?;
            // No provider name has a dot.
            let new = directory.join(".new");
            let _ = std::fs::remove_file(&new);
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&new)
                .and_then(|mut f| f.write_all(key.as_bytes()).and_then(|()| f.sync_all()))
                .and_then(|()| std::fs::rename(&new, &path))
        }
    };
    done.and_then(|()| folder.sync_all())
        .map_err(|_| UNAVAILABLE.into())
}
