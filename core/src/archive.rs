use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    time::{SystemTime, UNIX_EPOCH},
};

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};

use crate::{
    blob::{Blob, BlobStore},
    materialize::{AppliedFile, FileIntent},
    replica::{ContentHash, EntryKind, EventId, ObjectId, PeerId},
    retention::{PeerState, Protection},
    store::{decode, decode_column, encode, Store, StoreError},
};

pub const RETENTION_SECONDS: i64 = 48 * 60 * 60;

#[derive(Debug, Serialize)]
pub struct SyncDetails {
    pub originals: Vec<ProtectedOriginal>,
    pub conflicts: Vec<FileConflict>,
    pub history: Vec<ArchivedFile>,
    pub history_bytes: u64,
    pub history_missing: u64,
}

pub fn history_storage(history: &[ArchivedFile], blobs: &BlobStore) -> io::Result<(u64, u64)> {
    let mut seen = BTreeSet::new();
    let mut bytes = 0_u64;
    let mut missing = 0_u64;
    for entry in history {
        if !seen.insert(entry.content.hash) {
            continue;
        }
        match blobs.open_candidate(entry.content.hash) {
            Ok(file) => {
                let metadata = file.metadata()?;
                if metadata.is_file() {
                    bytes = bytes.saturating_add(metadata.len());
                } else {
                    missing += 1;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => missing += 1,
            Err(error) => return Err(error),
        }
    }
    Ok((bytes, missing))
}

#[cfg(test)]
mod history_storage_tests {
    use super::*;

    #[test]
    fn counts_present_history_blobs_once_and_reports_missing_content() {
        let root = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(root.path().join("files")).unwrap();
        let present = Blob {
            hash: crate::sha256(b"archived"),
            length: 8,
        };
        let absent = Blob {
            hash: crate::sha256(b"absent"),
            length: 6,
        };
        blobs.put(present, &b"archived"[..]).unwrap();
        let event = EventId {
            peer: [1; 32],
            sequence: 1,
        };
        let entry = |content| ArchivedFile {
            object: [2; 16],
            event,
            replaced_by: event,
            content,
            path: None,
            archived_at: 0,
        };
        assert_eq!(
            history_storage(&[entry(present), entry(present), entry(absent)], &blobs).unwrap(),
            (8, 1)
        );
    }
}

#[derive(Debug, Serialize)]
pub struct FileConflict {
    pub object: String,
    pub versions: Vec<ConflictVersion>,
}

#[derive(Debug, Serialize)]
pub struct ConflictVersion {
    pub peer: String,
    pub sequence: u64,
    pub name: Option<String>,
    pub kind: &'static str,
    pub bytes: Option<u64>,
}

impl Store {
    pub(crate) fn retained_recovery_contents(&self) -> Result<BTreeSet<ContentHash>, StoreError> {
        let mut retained: BTreeSet<_> =
            self.active_protections().map(Protection::content).collect();
        retained.extend(self.replica().objects().flat_map(|object| {
            self.replica()
                .heads(object)
                .filter_map(|event| match event.change.entry()?.kind {
                    EntryKind::File(hash) => Some(hash),
                    EntryKind::Directory => None,
                })
        }));
        // Applied and staged revisions can still need their bodies after
        // every peer has confirmed the latest event.
        {
            let mut statement = self
                .connection
                .prepare("SELECT payload FROM applied_file")?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                let applied: AppliedFile = decode(&decode_column(row, 0)?)?;
                if let Some(blob) = applied.contents {
                    retained.insert(blob.hash);
                }
            }
        }
        {
            let mut statement = self.connection.prepare("SELECT payload FROM file_intent")?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                let intent: FileIntent = decode(&decode_column(row, 0)?)?;
                for blob in [intent.previous, intent.desired].into_iter().flatten() {
                    retained.insert(blob.hash);
                }
            }
        }
        Ok(retained)
    }

    pub fn file_conflicts(&self, blobs: &BlobStore) -> io::Result<Vec<FileConflict>> {
        let replica = self.replica();
        replica
            .objects()
            .filter(|&object| replica.has_conflict(object))
            .map(|object| {
                let versions = replica
                    .heads(object)
                    .map(|event| {
                        let entry = event.change.entry();
                        let (kind, bytes) = match entry.map(|entry| &entry.kind) {
                            Some(EntryKind::File(hash)) => {
                                let bytes = match blobs.open_candidate(*hash) {
                                    Ok(file) => {
                                        let metadata = file.metadata()?;
                                        metadata.is_file().then_some(metadata.len())
                                    }
                                    Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                                    Err(error) => return Err(error),
                                };
                                ("file", bytes)
                            }
                            Some(EntryKind::Directory) => ("directory", None),
                            None => ("deleted", None),
                        };
                        Ok(ConflictVersion {
                            peer: event
                                .id
                                .peer
                                .iter()
                                .map(|byte| format!("{byte:02x}"))
                                .collect(),
                            sequence: event.id.sequence,
                            name: entry.map(|entry| entry.name.clone()),
                            kind,
                            bytes,
                        })
                    })
                    .collect::<io::Result<_>>()?;
                Ok(FileConflict {
                    object: object.iter().map(|byte| format!("{byte:02x}")).collect(),
                    versions,
                })
            })
            .collect()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ArchivedFile {
    pub object: ObjectId,
    pub event: EventId,
    pub replaced_by: EventId,
    pub content: Blob,
    pub path: Option<Vec<String>>,
    pub archived_at: i64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ArchiveSelection {
    pub id: i64,
    pub event: EventId,
    pub replaced_by: EventId,
    pub archived_at: i64,
}

#[derive(Default, Debug, Eq, PartialEq)]
pub struct ProtectedStorage {
    pub files: u64,
    pub bytes: u64,
    pub missing: u64,
}

impl Store {
    pub(crate) fn active_protections(&self) -> impl Iterator<Item = &Protection> {
        self.protections()
            .filter(|protection| protection.is_active(self.replica()))
    }

    /// List unique contents required by unconfirmed peers or a live conflict.
    pub fn protected_originals(&self, blobs: &BlobStore) -> io::Result<Vec<ProtectedOriginal>> {
        let replica = self.replica();
        let mut originals = BTreeMap::<ContentHash, OriginalReferences>::new();
        for protection in self.active_protections() {
            let references = originals.entry(protection.content()).or_default();
            if let Some(event) = replica.get(protection.original()) {
                references.conflict |= replica.has_conflict(event.object);
                if let Some(entry) = event.change.entry() {
                    references.names.insert(entry.name.clone());
                }
            }
            for (peer, state) in protection.peer_states(replica.clock()) {
                let waiting = match state {
                    PeerState::AwaitingConfirmation => WaitingFor::Confirmation,
                    PeerState::AwaitingEvents { .. } => WaitingFor::Events,
                    PeerState::Applied => continue,
                };
                references
                    .waiting
                    .entry(peer)
                    .and_modify(|state| {
                        *state = (*state).max(waiting);
                    })
                    .or_insert(waiting);
            }
        }
        originals
            .into_iter()
            .map(|(hash, references)| {
                let bytes = match blobs.open_candidate(hash) {
                    Ok(file) => {
                        let metadata = file.metadata()?;
                        metadata.is_file().then_some(metadata.len())
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error),
                };
                Ok(ProtectedOriginal {
                    hash,
                    names: references.names,
                    bytes,
                    conflict: references.conflict,
                    waiting: references
                        .waiting
                        .into_iter()
                        .map(|(peer, state)| WaitingPeer {
                            peer: peer.iter().map(|byte| format!("{byte:02x}")).collect(),
                            state,
                        })
                        .collect(),
                })
            })
            .collect()
    }

    pub fn protected_storage(&self, blobs: &BlobStore) -> io::Result<ProtectedStorage> {
        Ok(ProtectedStorage::from_originals(
            &self.protected_originals(blobs)?,
        ))
    }
}

impl ProtectedStorage {
    pub(crate) fn from_originals(originals: &[ProtectedOriginal]) -> Self {
        let mut result = Self::default();
        for original in originals {
            if let Some(bytes) = original.bytes {
                result.files += 1;
                result.bytes = result.bytes.saturating_add(bytes);
            } else {
                result.missing += 1;
            }
        }
        result
    }
}

impl Store {
    /// Return only entries within the normal history window. Blob ownership
    /// is separate: a file may still be needed for conflict recovery.
    pub fn archives(&self, now: SystemTime) -> Result<Vec<ArchivedFile>, StoreError> {
        archives_on(&self.connection, now)
    }

    pub fn archive_choices(
        &self,
        now: SystemTime,
    ) -> Result<Vec<(ArchiveSelection, ArchivedFile)>, StoreError> {
        let threshold = unix_seconds(now)?.saturating_sub(RETENTION_SECONDS);
        let mut statement = self.connection.prepare(
            "SELECT id, object, recorded_at, payload FROM file_archive
             WHERE recorded_at > ?1 ORDER BY recorded_at DESC, id DESC",
        )?;
        let mut rows = statement.query([threshold])?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next()? {
            let record: ArchivedFile = decode(&decode_column(row, 3)?)?;
            if row.get::<_, Vec<u8>>(1)? != record.object
                || row.get::<_, i64>(2)? != record.archived_at
            {
                return Err(StoreError::InvalidRecord);
            }
            entries.push((
                ArchiveSelection {
                    id: row.get(0)?,
                    event: record.event,
                    replaced_by: record.replaced_by,
                    archived_at: record.archived_at,
                },
                record,
            ));
        }
        Ok(entries)
    }
}

pub(crate) fn archives_on(
    connection: &Connection,
    now: SystemTime,
) -> Result<Vec<ArchivedFile>, StoreError> {
    let threshold = unix_seconds(now)?.saturating_sub(RETENTION_SECONDS);
    let mut statement = connection.prepare(
        "SELECT object, recorded_at, payload FROM file_archive
             WHERE recorded_at > ?1 ORDER BY recorded_at DESC, id DESC",
    )?;
    let mut rows = statement.query([threshold])?;
    let mut entries = Vec::new();
    while let Some(row) = rows.next()? {
        let record: ArchivedFile = decode(&decode_column(row, 2)?)?;
        let object: Vec<u8> = row.get(0)?;
        if object != record.object || record.archived_at != row.get::<_, i64>(1)? {
            return Err(StoreError::InvalidRecord);
        }
        entries.push(record);
    }
    Ok(entries)
}

impl Store {
    /// Expire history metadata, without releasing protected conflict bases
    /// or deleting any physical blob.
    pub fn prune_archives(&self, now: SystemTime) -> Result<usize, StoreError> {
        let threshold = unix_seconds(now)?.saturating_sub(RETENTION_SECONDS);
        Ok(self.connection.execute(
            "DELETE FROM file_archive WHERE recorded_at <= ?1",
            [threshold],
        )?)
    }

    /// Remove explicitly selected history entries. This never removes a
    /// body still needed by a head, protected original, local recovery or
    /// another archive entry. Caller holds the state-directory write lock.
    pub(crate) fn delete_archives(
        &mut self,
        blobs: &BlobStore,
        selected: &[ArchiveSelection],
        now: SystemTime,
    ) -> Result<usize, StoreError> {
        self.refresh()?;
        let threshold = unix_seconds(now)?.saturating_sub(RETENTION_SECONDS);
        let mut ids = BTreeSet::new();
        let mut possible_blobs = BTreeSet::new();
        for selection in selected {
            if selection.id <= 0 || !ids.insert(selection.id) {
                return Err(StoreError::InvalidRecord);
            }
            let row = self
                .connection
                .query_row(
                    "SELECT object, recorded_at, payload FROM file_archive WHERE id = ?1",
                    [selection.id],
                    |row| {
                        Ok((
                            row.get::<_, Vec<u8>>(0)?,
                            row.get::<_, i64>(1)?,
                            decode_column(row, 2)?,
                        ))
                    },
                )
                .optional()?;
            let Some((object, recorded_at, payload)) = row else {
                return Err(StoreError::InvalidRecord);
            };
            let archive: ArchivedFile = decode(&payload)?;
            if object != archive.object
                || recorded_at != archive.archived_at
                || recorded_at <= threshold
                || selection.event != archive.event
                || selection.replaced_by != archive.replaced_by
                || selection.archived_at != archive.archived_at
            {
                return Err(StoreError::InvalidRecord);
            }
            possible_blobs.insert(archive.content.hash);
        }
        let mut retained = self.retained_recovery_contents()?;
        {
            let mut statement = self
                .connection
                .prepare("SELECT id, object, recorded_at, payload FROM file_archive")?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                let archive: ArchivedFile = decode(&decode_column(row, 3)?)?;
                if row.get::<_, Vec<u8>>(1)? != archive.object
                    || row.get::<_, i64>(2)? != archive.archived_at
                {
                    return Err(StoreError::InvalidRecord);
                }
                if !ids.contains(&row.get::<_, i64>(0)?) {
                    retained.insert(archive.content.hash);
                }
            }
        }
        let tx = self.connection.transaction()?;
        for id in ids {
            tx.execute("DELETE FROM file_archive WHERE id = ?1", [id])?;
        }
        for hash in possible_blobs {
            tx.execute(
                "INSERT OR IGNORE INTO pending_blob_gc (hash) VALUES (?1)",
                [hash.as_slice()],
            )?;
        }
        tx.commit()?;
        self.collect_pending_blob_gc(blobs, &retained)?;
        Ok(selected.len())
    }

    /// The sender holds its state-directory lock for the duration of the
    /// sweep, excluding any operation that writes blobs or publishes events.
    pub(crate) fn sweep_sender_archives(
        &mut self,
        blobs: &BlobStore,
        now: SystemTime,
    ) -> Result<(), StoreError> {
        self.refresh()?;
        let threshold = unix_seconds(now)?.saturating_sub(RETENTION_SECONDS);
        let mut retained = self.retained_recovery_contents()?;
        let mut expired = BTreeMap::<ContentHash, Vec<i64>>::new();
        {
            let mut statement = self
                .connection
                .prepare("SELECT id, recorded_at, object, payload FROM file_archive")?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                let record: ArchivedFile = decode(&decode_column(row, 3)?)?;
                if row.get::<_, i64>(1)? != record.archived_at
                    || row.get::<_, Vec<u8>>(2)? != record.object
                {
                    return Err(StoreError::InvalidRecord);
                }
                if record.archived_at > threshold {
                    retained.insert(record.content.hash);
                } else {
                    expired
                        .entry(record.content.hash)
                        .or_default()
                        .push(row.get(0)?);
                }
            }
        }
        let tx = self.connection.transaction()?;
        for (hash, rows) in expired {
            tx.execute(
                "INSERT OR IGNORE INTO pending_blob_gc (hash) VALUES (?1)",
                [hash.as_slice()],
            )?;
            for id in rows {
                tx.execute("DELETE FROM file_archive WHERE id = ?1", [id])?;
            }
        }
        tx.commit()?;

        // The archive row and pending cleanup are committed together. A crash
        // after removing the file leaves an idempotent retry for next sweep.
        self.collect_pending_blob_gc(blobs, &retained)
    }

    fn collect_pending_blob_gc(
        &mut self,
        blobs: &BlobStore,
        retained: &BTreeSet<ContentHash>,
    ) -> Result<(), StoreError> {
        let pending = {
            let mut statement = self.connection.prepare("SELECT hash FROM pending_blob_gc")?;
            let rows = statement.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for bytes in pending {
            let hash: ContentHash = bytes.try_into().map_err(|_| StoreError::InvalidRecord)?;
            if retained.contains(&hash) {
                continue;
            }
            blobs.remove_archived(hash).map_err(StoreError::Io)?;
            self.connection.execute("DELETE FROM pending_blob_gc WHERE hash = ?1", [hash.as_slice()])?;
        }
        Ok(())
    }
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct ProtectedOriginal {
    pub hash: crate::replica::ContentHash,
    pub names: BTreeSet<String>,
    /// None when the local store lacks the original contents.
    pub bytes: Option<u64>,
    pub conflict: bool,
    pub waiting: Vec<WaitingPeer>,
}

#[derive(Default)]
struct OriginalReferences {
    names: BTreeSet<String>,
    conflict: bool,
    waiting: BTreeMap<PeerId, WaitingFor>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct WaitingPeer {
    pub peer: String,
    pub state: WaitingFor,
}

// When one peer waits on multiple successors, show the least advanced state.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitingFor {
    Events,
    Confirmation,
}

pub(crate) fn record_archive(
    tx: &Transaction<'_>,
    object: ObjectId,
    previous: AppliedFile,
    successor: EventId,
    desired: Option<ContentHash>,
) -> Result<(), StoreError> {
    let Some(content) = previous
        .contents
        .filter(|previous| Some(previous.hash) != desired)
    else {
        return Ok(());
    };
    let record = ArchivedFile {
        object,
        content,
        event: previous.event,
        replaced_by: successor,
        path: previous.path,
        archived_at: unix_seconds(SystemTime::now())?,
    };
    tx.execute(
        "INSERT INTO file_archive (object, recorded_at, payload) VALUES (?1, ?2, ?3)",
        params![object.as_slice(), record.archived_at, encode(&record)?],
    )?;
    Ok(())
}

fn unix_seconds(time: SystemTime) -> Result<i64, StoreError> {
    let since_epoch = time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StoreError::InvalidRecord)?;
    i64::try_from(since_epoch.as_secs()).map_err(|_| StoreError::InvalidRecord)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::{PeerSigningKey, Role, Roster},
        publish::{publish_file, revise_file},
        retention::Confirmation,
        sha256,
    };
    use std::{fs, time::Duration};

    #[test]
    fn expired_sender_blob_is_kept_until_confirmed_and_no_longer_live() {
        let folder = tempfile::tempdir().unwrap();
        let source = folder.path().join("source.tja");
        let blobs = BlobStore::open(folder.path().join("files")).unwrap();
        let key = PeerSigningKey::from_bytes(&[9; 32]);
        let writer = key.verifying_key().to_bytes();
        let reader = PeerSigningKey::from_bytes(&[14; 32])
            .verifying_key()
            .to_bytes();
        let roster = Roster::new(
            [2; 16],
            1,
            [(writer, Role::Writer), (reader, Role::Reader)].into(),
        );
        let state = folder.path().join("state.db");
        let mut store = Store::open(&state, roster.membership().clone()).unwrap();
        let blob = Blob {
            hash: sha256(b"original"),
            length: 8,
        };
        fs::write(&source, b"original").unwrap();
        let first = publish_file(
            &source,
            &mut store,
            &roster,
            &key,
            &blobs,
            None,
            "first.tja",
        )
        .unwrap();
        let second = publish_file(
            &source,
            &mut store,
            &roster,
            &key,
            &blobs,
            None,
            "second.tja",
        )
        .unwrap();
        let deleted = revise_file(None, &mut store, &roster, &key, &blobs, first).unwrap();
        let after_expiry = || SystemTime::now() + Duration::from_secs(RETENTION_SECONDS as u64 + 1);
        store
            .sweep_sender_archives(&blobs, SystemTime::now())
            .unwrap();
        assert_eq!(store.archives(SystemTime::now()).unwrap().len(), 1);
        store.sweep_sender_archives(&blobs, after_expiry()).unwrap();
        assert_eq!(store.connection.query_row(
            "SELECT COUNT(*) FROM file_archive", [], |row| row.get::<_, i64>(0)
        ).unwrap(), 0);
        assert_eq!(store.connection.query_row(
            "SELECT COUNT(*) FROM pending_blob_gc", [], |row| row.get::<_, i64>(0)
        ).unwrap(), 1);
        assert!(blobs.open_verified(blob).is_ok());
        drop(store);
        let mut store = Store::open(&state, roster.membership().clone()).unwrap();
        let object = store.replica().get(deleted).unwrap().object;
        store
            .confirm_verified(Confirmation {
                generation: 1,
                peer: reader,
                object,
                successor: deleted,
                sent_through: 0,
            })
            .unwrap();
        store.sweep_sender_archives(&blobs, after_expiry()).unwrap();
        assert!(blobs.open_verified(blob).is_ok());
        let deleted = revise_file(None, &mut store, &roster, &key, &blobs, second).unwrap();
        let object = store.replica().get(deleted).unwrap().object;
        store.sweep_sender_archives(&blobs, after_expiry()).unwrap();
        assert!(blobs.open_verified(blob).is_ok());
        store
            .confirm_verified(Confirmation {
                generation: 1,
                peer: reader,
                object,
                successor: deleted,
                sent_through: 0,
            })
            .unwrap();
        store.sweep_sender_archives(&blobs, after_expiry()).unwrap();
        store.sweep_sender_archives(&blobs, after_expiry()).unwrap();
        assert_eq!(
            blobs.open_verified(blob).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(store.connection.query_row(
            "SELECT COUNT(*) FROM pending_blob_gc", [], |row| row.get::<_, i64>(0)
        ).unwrap(), 0);
        assert!(store.replica().get(deleted).is_some());
        assert!(store.archives(SystemTime::now()).unwrap().is_empty());
    }

    #[test]
    fn pending_blob_cleanup_is_retried_after_restart() {
        let folder = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(folder.path().join("files")).unwrap();
        let key = PeerSigningKey::from_bytes(&[25; 32]);
        let peer = key.verifying_key().to_bytes();
        let roster = Roster::new([26; 16], 1, [(peer, Role::Writer)].into());
        let path = folder.path().join("state.db");
        let store = Store::open(&path, roster.membership().clone()).unwrap();
        let data = b"expired archive body";
        let blob = Blob { hash: sha256(data), length: data.len() as u64 };
        blobs.put(blob, data.as_slice()).unwrap();
        store.connection.execute(
            "INSERT INTO pending_blob_gc (hash) VALUES (?1)", [blob.hash.as_slice()]
        ).unwrap();
        drop(store);

        let mut reopened = Store::open(&path, roster.membership().clone()).unwrap();
        reopened.sweep_sender_archives(&blobs, SystemTime::now()).unwrap();
        assert_eq!(blobs.open_candidate(blob.hash).unwrap_err().kind(), io::ErrorKind::NotFound);
        let pending: i64 = reopened.connection.query_row(
            "SELECT COUNT(*) FROM pending_blob_gc", [], |row| row.get(0)
        ).unwrap();
        assert_eq!(pending, 0);
    }

    #[test]
    fn expired_blobs_remain_while_applied_or_pending_recovery_references_them() {
        let folder = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(folder.path().join("files")).unwrap();
        let key = PeerSigningKey::from_bytes(&[9; 32]);
        let writer = key.verifying_key().to_bytes();
        let roster = Roster::new([2; 16], 1, [(writer, Role::Writer)].into());
        let state = folder.path().join("state.sqlite");
        let mut store = Store::open(&state, roster.membership().clone()).unwrap();
        let applied_blob = Blob {
            hash: sha256(b"applied"),
            length: 7,
        };
        let pending_blob = Blob {
            hash: sha256(b"pending"),
            length: 7,
        };
        blobs.put(applied_blob, &b"applied"[..]).unwrap();
        blobs.put(pending_blob, &b"pending"[..]).unwrap();
        let event = EventId {
            peer: writer,
            sequence: 1,
        };
        let successor = EventId {
            peer: writer,
            sequence: 2,
        };
        let applied = AppliedFile {
            event,
            contents: Some(applied_blob),
            path: Some(vec!["song.tja".into()]),
        };
        let intent = FileIntent {
            object: [4; 16],
            event: successor,
            previous: None,
            desired: Some(pending_blob),
        };
        let tx = store.connection.transaction().unwrap();
        record_archive(&tx, [3; 16], applied.clone(), successor, None).unwrap();
        record_archive(
            &tx,
            [4; 16],
            AppliedFile {
                contents: Some(pending_blob),
                ..applied.clone()
            },
            successor,
            None,
        )
        .unwrap();
        tx.execute(
            "INSERT INTO applied_file (object, payload) VALUES (?1, ?2)",
            params![[3_u8; 16].as_slice(), encode(&applied).unwrap()],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO file_intent (object, payload) VALUES (?1, ?2)",
            params![intent.object.as_slice(), encode(&intent).unwrap()],
        )
        .unwrap();
        tx.commit().unwrap();

        drop(store);
        let mut store = Store::open(&state, roster.membership().clone()).unwrap();
        let expired = SystemTime::now() + Duration::from_secs(RETENTION_SECONDS as u64 + 1);
        store.sweep_sender_archives(&blobs, expired).unwrap();
        blobs.open_verified(applied_blob).unwrap();
        blobs.open_verified(pending_blob).unwrap();

        store
            .connection
            .execute("DELETE FROM applied_file", [])
            .unwrap();
        store
            .connection
            .execute("DELETE FROM file_intent", [])
            .unwrap();
        store.sweep_sender_archives(&blobs, expired).unwrap();
        assert_eq!(
            blobs.open_verified(applied_blob).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            blobs.open_verified(pending_blob).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn manual_history_deletion_reclaims_only_last_unreferenced_copy() {
        let folder = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(folder.path().join("files")).unwrap();
        let key = PeerSigningKey::from_bytes(&[9; 32]);
        let writer = key.verifying_key().to_bytes();
        let roster = Roster::new([2; 16], 1, [(writer, Role::Writer)].into());
        let mut store = Store::open(":memory:", roster.membership().clone()).unwrap();
        let blob = Blob {
            hash: sha256(b"shared"),
            length: 6,
        };
        blobs.put(blob, &b"shared"[..]).unwrap();
        let tx = store.connection.transaction().unwrap();
        for (index, object) in [[3; 16], [4; 16]].into_iter().enumerate() {
            let event = EventId {
                peer: writer,
                sequence: index as u64 + 1,
            };
            let successor = EventId {
                peer: writer,
                sequence: index as u64 + 3,
            };
            record_archive(
                &tx,
                object,
                AppliedFile {
                    event,
                    contents: Some(blob),
                    path: Some(vec![format!("{index}.tja")]),
                },
                successor,
                None,
            )
            .unwrap();
        }
        tx.commit().unwrap();
        let choices = store.archive_choices(SystemTime::now()).unwrap();
        assert_eq!(choices.len(), 2);
        let mut stale = choices[0].0;
        stale.archived_at = 0;
        assert!(store
            .delete_archives(&blobs, &[choices[0].0, stale], SystemTime::now())
            .is_err());
        assert_eq!(store.archive_choices(SystemTime::now()).unwrap().len(), 2);
        store
            .delete_archives(&blobs, &[choices[0].0], SystemTime::now())
            .unwrap();
        blobs.open_verified(blob).unwrap();
        store
            .delete_archives(&blobs, &[choices[1].0], SystemTime::now())
            .unwrap();
        assert_eq!(
            blobs.open_verified(blob).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}
