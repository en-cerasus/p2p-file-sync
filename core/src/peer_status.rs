//! Local, presentation-only observations. Presence is an OS file lock, so a
//! crashed process cannot leave a peer falsely marked as connected.

use std::{fs::{self, File, OpenOptions}, io::{self, Read, Write}, path::{Path, PathBuf}};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::replica::PeerId;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LastSync {
    pub at_unix: i64,
    pub succeeded: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Observation {
    pub connected: Option<bool>,
    pub last_sync: Option<LastSync>,
    pub last_pull: Option<LastSync>,
}

fn base(configuration: &Path) -> io::Result<PathBuf> {
    let root = configuration.parent().ok_or_else(|| io::Error::other("missing configuration parent"))?;
    if root.file_name().is_some_and(|name| name.to_string_lossy().parse::<u64>().is_ok())
        && root.parent().and_then(Path::file_name).is_some_and(|name| name == "generations") {
        return root.parent().and_then(Path::parent).map(Path::to_path_buf)
            .ok_or_else(|| io::Error::other("missing share root"));
    }
    Ok(root.to_owned())
}

fn peer_files(configuration: &Path, peer: PeerId) -> io::Result<(PathBuf, PathBuf, PathBuf)> {
    let root = base(configuration)?.join("peer-status");
    let id: String = peer.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok((root.join(format!("{id}.presence")), root.join(format!("{id}.json")), root))
}

/// Hold the returned shared lock for the lifetime of an authenticated session.
pub fn begin(configuration: &Path, peer: PeerId) -> io::Result<File> {
    let (presence, _, directory) = peer_files(configuration, peer)?;
    fs::create_dir_all(directory)?;
    let file = OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .open(presence)?;
    file.lock_shared()?;
    Ok(file)
}

/// Record the outcome after the authenticated session ends. This never stores
/// a key, address, filename or file contents.
pub fn finish(configuration: &Path, peer: PeerId, succeeded: bool) -> io::Result<()> {
    write_result(configuration, peer, succeeded, false)
}

/// Record the result of an authenticated file pull after the local receiver
/// has finished applying it. This is separate from any other TLS exchange.
pub fn finish_pull(configuration: &Path, peer: PeerId, succeeded: bool) -> io::Result<()> {
    write_result(configuration, peer, succeeded, true)
}

fn write_result(configuration: &Path, peer: PeerId, succeeded: bool, pull: bool) -> io::Result<()> {
    let (presence, status, directory) = peer_files(configuration, peer)?;
    let status = if pull { status.with_extension("pull.json") } else { status };
    fs::create_dir_all(&directory)?;
    let _presence = OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .open(presence)?;
    let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .open(directory.join("status-write.lock"))?;
    lock.lock()?;
    let value = LastSync { at_unix: OffsetDateTime::now_utc().unix_timestamp(), succeeded };
    let bytes = serde_json::to_vec(&value).map_err(io::Error::other)?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    temporary.write_all(&bytes)?;
    temporary.as_file().sync_all()?;
    temporary.persist(status).map_err(|error| error.error)?;
    Ok(())
}

fn read_result(status: &Path) -> Option<LastSync> {
    File::open(status).ok().and_then(|file| {
        let mut bytes = Vec::new();
        file.take(1025).read_to_end(&mut bytes).ok()?;
        if bytes.len() > 1024 { return None; }
        serde_json::from_slice::<LastSync>(&bytes).ok()
            .filter(|value| (0..=253_402_300_799).contains(&value.at_unix))
    })
}

pub fn observe(configuration: &Path, peer: PeerId) -> Observation {
    let Ok((presence, status, _)) = peer_files(configuration, peer) else {
        return Observation { connected: None, last_sync: None, last_pull: None };
    };
    let connected = match OpenOptions::new().read(true).write(true).open(presence) {
        Ok(file) => match file.try_lock() {
            Ok(()) => Some(false),
            Err(std::fs::TryLockError::WouldBlock) => Some(true),
            Err(std::fs::TryLockError::Error(_)) => None,
        },
        Err(_) => None,
    };
    let last_sync = read_result(&status);
    let last_pull = read_result(&status.with_extension("pull.json"));
    Observation { connected, last_sync, last_pull }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presence_lock_and_last_result_follow_session_lifetime() {
        let root = tempfile::tempdir().unwrap();
        let configuration = root.path().join("server.json");
        let peer = [7; 32];
        assert!(observe(&configuration, peer).connected.is_none());
        let active = begin(&configuration, peer).unwrap();
        assert_eq!(observe(&configuration, peer).connected, Some(true));
        finish(&configuration, peer, true).unwrap();
        assert!(observe(&configuration, peer).last_sync.unwrap().succeeded);
        assert!(observe(&configuration, peer).last_pull.is_none());
        finish_pull(&configuration, peer, false).unwrap();
        assert!(!observe(&configuration, peer).last_pull.unwrap().succeeded);
        finish(&configuration, peer, true).unwrap();
        assert!(!observe(&configuration, peer).last_pull.unwrap().succeeded);
        drop(active);
        assert_eq!(observe(&configuration, peer).connected, Some(false));
    }
}
