use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::SystemTime,
};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::{
    archive::{archives_on, record_archive},
    auth::Roster,
    compaction::{self, CompactionPlan, LocalHistorySnapshot, RejoinBundle},
    generation::{CheckpointProtection, GenerationAncestor, GenerationBaseline, GenerationCheckpoint},
    materialize::AppliedFile,
    replica::{
        Apply, Change, ContentHash, EntryKind, Event, EventId, ObjectId, PeerId, Reject, Replica,
        ReplicaSnapshot, VersionVector,
    },
    retention::{Confirmation, Protection},
};

const SCHEMA_VERSION: u32 = 10;
const MAX_RECORD_BYTES: usize = 2 * 1024 * 1024 + 256;
const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Membership {
    pub share: [u8; 16],
    pub generation: u64,
    pub members: BTreeSet<PeerId>,
}

#[derive(Debug)]
pub enum StoreError {
    Sql(rusqlite::Error),
    Io(std::io::Error),
    Decode(postcard::Error),
    UnsupportedSchema(u32),
    WrongMembership,
    WrongBaseline,
    NonMember,
    InvalidConfirmation,
    InvalidHistoryAck,
    PendingFileOperations,
    InvalidHistorySnapshot,
    StaleHistorySnapshot,
    InvalidCompactionPlan,
    InvalidRecord,
    RollbackDetected,
    OversizedRecord,
    Rejected(Reject),
}

impl From<rusqlite::Error> for StoreError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sql(value)
    }
}

impl From<postcard::Error> for StoreError {
    fn from(value: postcard::Error) -> Self {
        Self::Decode(value)
    }
}

#[derive(Deserialize, Serialize)]
enum Record {
    Event(Event),
    Confirmation(Confirmation),
    SignedEvent { event: Event, wire: Vec<u8> },
}

#[derive(Default)]
struct Index {
    offset: i64,
    replica: Replica,
    event_order: Vec<EventId>,
    signed_events: BTreeMap<EventId, Vec<u8>>,
    protections: BTreeMap<(ObjectId, EventId, EventId), Protection>,
    baseline: Option<(VersionVector, Roster)>,
    prior: Option<Box<GenerationAncestor>>,
}

pub struct Store {
    pub(crate) connection: Connection,
    membership: Membership,
    index: Index,
    event_witness: Option<PathBuf>,
    pruned: bool,
    pruned_plan: Option<CompactionPlan>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactReplayPreview {
    pub prefix_events: usize,
    pub tail_events: usize,
}

impl Store {
    pub fn open(path: impl AsRef<Path>, membership: Membership) -> Result<Self, StoreError> {
        Self::open_internal(path.as_ref(), membership, None, None)
    }

    /// Open an isolated trial database whose journal prefix has been removed.
    /// `expected` must come from an independently verified compaction review;
    /// this does not activate pruning in a host or persist that proof.
    pub fn open_pruned_trial(
        path: impl AsRef<Path>,
        roster: &Roster,
        expected_digest: ContentHash,
        expected_frontier: VersionVector,
    ) -> Result<Self, StoreError> {
        Self::open_internal(
            path.as_ref(), roster.membership().clone(), None,
            Some((roster.clone(), expected_digest, expected_frontier)),
        )
    }

    /// Open a pruned database only when the saved plan, local snapshot, all
    /// peer signatures, and a separately supplied anchor agree. The caller
    /// must obtain the anchor from the trusted external location.
    pub fn open_pruned_verified(
        path: impl AsRef<Path>,
        roster: &Roster,
        local_peer: PeerId,
        external_anchor_wire: &[u8],
    ) -> Result<Self, StoreError> {
        let connection = Connection::open_with_flags(
            path.as_ref(), OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let plan = read_compaction_plan_on(&connection)?
            .ok_or(StoreError::InvalidCompactionPlan)?;
        let (tip, digest, payload): (i64, Vec<u8>, Vec<u8>) = connection.query_row(
            "SELECT journal_tip, digest, payload FROM history_snapshot WHERE id = 1",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional()?.ok_or(StoreError::InvalidHistorySnapshot)?;
        if tip != plan.journal_tip || payload.len() > MAX_SNAPSHOT_BYTES
            || digest.as_slice() != crate::sha256(&payload)
        {
            return Err(StoreError::InvalidHistorySnapshot);
        }
        let snapshot: LocalHistorySnapshot =
            decode(&payload).map_err(|_| StoreError::InvalidHistorySnapshot)?;
        if encode(&snapshot)? != payload {
            return Err(StoreError::InvalidHistorySnapshot);
        }
        compaction::verify_pruned_compaction_proof(
            roster, &plan, &snapshot, local_peer, external_anchor_wire,
        ).map_err(|_| StoreError::InvalidCompactionPlan)?;
        drop(connection);
        let mut store = Self::open_pruned_trial(
            path, roster, plan.snapshot_digest, plan.frontier.clone(),
        )?;
        if store.stored_compaction_plan()?.as_ref() != Some(&plan) {
            return Err(StoreError::InvalidCompactionPlan);
        }
        store.pruned_plan = Some(plan);
        Ok(store)
    }

    /// Create a separate, empty database that starts at a verified rejoin
    /// baseline. Existing database paths are never opened for writing here.
    pub(crate) fn stage_rejoin_database(
        path: &Path,
        roster: &Roster,
        plan: &CompactionPlan,
        snapshot: &LocalHistorySnapshot,
        local_peer: PeerId,
        owner_anchor_wire: &[u8],
    ) -> Result<(), StoreError> {
        compaction::verify_pruned_compaction_proof(
            roster, plan, snapshot, local_peer, owner_anchor_wire,
        ).map_err(|_| StoreError::InvalidCompactionPlan)?;
        let snapshot_bytes = postcard::to_allocvec(snapshot)?;
        if snapshot_bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(StoreError::InvalidHistorySnapshot);
        }
        let plan_bytes = encode(plan)?;
        let file = OpenOptions::new().write(true).create_new(true).open(path)
            .map_err(StoreError::Io)?;
        drop(file);
        drop(Self::open(path, roster.membership().clone())?);
        let mut connection = Connection::open(path)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO history_snapshot (id, journal_tip, digest, payload) VALUES (1, 0, ?1, ?2)",
            params![plan.snapshot_digest.as_slice(), snapshot_bytes],
        )?;
        tx.execute(
            "INSERT INTO compaction_plan (id, digest, payload) VALUES (1, ?1, ?2)",
            params![crate::sha256(&plan_bytes).as_slice(), plan_bytes],
        )?;
        for wire in &plan.acknowledgements {
            let ack = roster.verify_history_ack(wire)
                .map_err(|_| StoreError::InvalidHistoryAck)?;
            tx.execute(
                "INSERT INTO history_ack (peer, wire) VALUES (?1, ?2)",
                params![ack.peer.as_slice(), wire],
            )?;
        }
        tx.commit()?;
        drop(connection);
        drop(Self::open_pruned_verified(
            path, roster, local_peer, owner_anchor_wire,
        )?);
        Ok(())
    }

    /// Exercise compact-baseline startup without changing the on-disk journal.
    /// The saved snapshot is checked against complete history before the live
    /// index is replaced. A later ordinary `open` still replays all records.
    pub fn open_compact_trial(
        path: impl AsRef<Path>,
        roster: &Roster,
    ) -> Result<Self, StoreError> {
        let mut store = Self::open(path, roster.membership().clone())?;
        let (_, compact) = store.compact_replay_on(roster)?;
        store.index = compact;
        Ok(store)
    }

    /// Bind this database to a verified baseline. Supply the same verified
    /// bundle on restart to reconstruct inherited history before replay.
    pub fn open_with_baseline(
        path: impl AsRef<Path>,
        baseline: GenerationBaseline,
    ) -> Result<Self, StoreError> {
        let (roster, checkpoint, replica, digest, prior) = baseline.into_store_parts();
        if checkpoint.frontier != *replica.clock() {
            return Err(StoreError::WrongBaseline);
        }
        Self::open_internal(
            path.as_ref(),
            roster.membership().clone(),
            Some((checkpoint, replica, roster, digest, prior)),
            None,
        )
    }

    fn open_internal(
        path: &Path,
        membership: Membership,
        baseline: Option<(GenerationCheckpoint, Replica, Roster, ContentHash, GenerationAncestor)>,
        compact: Option<(Roster, ContentHash, VersionVector)>,
    ) -> Result<Self, StoreError> {
        let pruned_trial = compact.is_some();
        let mut connection = Connection::open(path)?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: u32 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
        match version {
            0 => {
                tx.execute_batch(
                    "CREATE TABLE membership (id INTEGER PRIMARY KEY CHECK (id = 1), value BLOB NOT NULL);
                     CREATE TABLE journal (position INTEGER PRIMARY KEY, record BLOB NOT NULL);",
                )?;
                tx.execute(
                    "INSERT INTO membership (id, value) VALUES (1, ?1)",
                    [encode(&membership)?],
                )?;
            }
            1..=SCHEMA_VERSION => {
                let stored =
                    tx.query_row("SELECT value FROM membership WHERE id = 1", [], |row| {
                        decode_column(row, 0)
                    })?;
                if decode::<Membership>(&stored)? != membership {
                    return Err(StoreError::WrongMembership);
                }
            }
            _ => return Err(StoreError::UnsupportedSchema(version)),
        }

        if version < 2 {
            tx.execute_batch(
                "CREATE TABLE file_intent (
                    object BLOB PRIMARY KEY,
                    payload BLOB NOT NULL
                );",
            )?;
        }
        if version < 3 {
            tx.execute_batch(
                "ALTER TABLE file_intent ADD COLUMN path BLOB;
                 CREATE TABLE applied_file (
                    object BLOB PRIMARY KEY,
                    payload BLOB NOT NULL
                 );",
            )?;
        }
        if version < 4 {
            tx.execute_batch(
                "CREATE TABLE file_archive (
                    id INTEGER PRIMARY KEY,
                    object BLOB NOT NULL,
                    recorded_at INTEGER NOT NULL,
                    payload BLOB NOT NULL
                );
                CREATE INDEX file_archive_expiry ON file_archive(recorded_at);",
            )?;
        }
        if version < 5 {
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS generation_baseline (
                    id INTEGER PRIMARY KEY CHECK (id = 1), digest BLOB NOT NULL
                );",
            )?;
        }
        if version < 6 {
            tx.execute_batch(
                "CREATE TABLE signed_confirmation (
                    peer BLOB NOT NULL,
                    object BLOB NOT NULL,
                    successor_peer BLOB NOT NULL,
                    successor_sequence BLOB NOT NULL,
                    sent_through BLOB NOT NULL,
                    wire BLOB NOT NULL,
                    PRIMARY KEY (peer, object, successor_peer, successor_sequence)
                );",
            )?;
            tx.pragma_update(None, "user_version", 6)?;
        }
        if version < 7 {
            tx.execute_batch("CREATE TABLE pending_blob_gc (hash BLOB PRIMARY KEY NOT NULL);")?;
        }
        if version < 8 {
            tx.execute_batch(
                "CREATE TABLE history_ack (
                    peer BLOB PRIMARY KEY NOT NULL,
                    wire BLOB NOT NULL
                );",
            )?;
        }
        if version < 9 {
            tx.execute_batch(
                "CREATE TABLE history_snapshot (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    journal_tip INTEGER NOT NULL,
                    digest BLOB NOT NULL,
                    payload BLOB NOT NULL
                );",
            )?;
        }
        if version < 10 {
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS compaction_plan (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    digest BLOB NOT NULL,
                    payload BLOB NOT NULL
                );",
            )?;
        }
        if version < SCHEMA_VERSION {
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }

        let stored: Option<Vec<u8>> = tx
            .query_row(
                "SELECT digest FROM generation_baseline WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let mut index = Index::default();
        match (stored, baseline) {
            (None, None) => {}
            (stored, Some((checkpoint, replica, roster, digest, prior))) => {
                if let Some(stored) = stored {
                    if stored != digest {
                        return Err(StoreError::WrongBaseline);
                    }
                } else {
                    let has_events: bool = tx.query_row(
                        "SELECT EXISTS (SELECT 1 FROM journal)
                             OR EXISTS (SELECT 1 FROM file_intent)
                             OR EXISTS (SELECT 1 FROM applied_file)
                             OR EXISTS (SELECT 1 FROM file_archive)
                             OR EXISTS (SELECT 1 FROM pending_blob_gc)
                             OR EXISTS (SELECT 1 FROM history_snapshot)
                             OR EXISTS (SELECT 1 FROM compaction_plan)",
                        [],
                        |row| row.get(0),
                    )?;
                    if has_events {
                        return Err(StoreError::WrongBaseline);
                    }
                    tx.execute(
                        "INSERT INTO generation_baseline VALUES (1, ?1)",
                        [digest.as_slice()],
                    )?;
                    for archive in &checkpoint.archives {
                        tx.execute(
                            "INSERT INTO file_archive (object, recorded_at, payload) VALUES (?1, ?2, ?3)",
                            params![archive.object.as_slice(), archive.archived_at, encode(archive)?],
                        )?;
                    }
                }
                index = Index::from_baseline(checkpoint, replica, roster, prior)?;
            }
            (Some(_), None) => return Err(StoreError::WrongBaseline),
        }

        if let Some((roster, expected_digest, expected_frontier)) = compact {
            if index.baseline.is_some() || roster.membership() != &membership {
                return Err(StoreError::WrongBaseline);
            }
            let (tip, digest, payload): (i64, Vec<u8>, Vec<u8>) = tx.query_row(
                "SELECT journal_tip, digest, payload FROM history_snapshot WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            ).optional()?.ok_or(StoreError::InvalidHistorySnapshot)?;
            if tip < 0 || payload.len() > MAX_SNAPSHOT_BYTES
                || digest.as_slice() != expected_digest
                || crate::sha256(&payload) != expected_digest
            {
                return Err(StoreError::InvalidHistorySnapshot);
            }
            let snapshot: LocalHistorySnapshot =
                decode(&payload).map_err(|_| StoreError::InvalidHistorySnapshot)?;
            if encode(&snapshot)? != payload || snapshot.replica.frontier != expected_frontier {
                return Err(StoreError::InvalidHistorySnapshot);
            }
            let replica = snapshot.restore_replica(&roster)
                .map_err(|_| StoreError::InvalidHistorySnapshot)?;
            let prefix_present: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM journal WHERE position <= ?1)",
                [tip], |row| row.get(0),
            )?;
            if prefix_present {
                return Err(StoreError::InvalidHistorySnapshot);
            }
            index = Index {
                offset: tip,
                replica,
                protections: snapshot.protections.into_iter().map(|protection| {
                    ((protection.object(), protection.successor(), protection.original()), protection)
                }).collect(),
                baseline: Some((expected_frontier, roster)),
                ..Index::default()
            };
        }

        index.refresh(&tx, &membership)?;
        if !pruned_trial && index.baseline.is_none() {
            let snapshot_tip: Option<i64> = tx.query_row(
                "SELECT journal_tip FROM history_snapshot WHERE id = 1",
                [], |row| row.get(0),
            ).optional()?;
            if snapshot_tip.is_some_and(|tip| tip > index.offset) {
                return Err(StoreError::InvalidHistorySnapshot);
            }
        }
        tx.commit()?;
        Ok(Self {
            connection,
            membership,
            index,
            event_witness: None,
            pruned: pruned_trial,
            pruned_plan: None,
        })
    }

    /// Bind a host database to signed event witnesses outside its generation
    /// directory. Existing witnesses must all be present in this database;
    /// otherwise an older database was restored or a commit was interrupted.
    /// In either case, stop local publication until state is recovered.
    pub fn enable_event_witness(&mut self, path: impl AsRef<Path>) -> Result<(), StoreError> {
        fs::create_dir_all(path.as_ref()).map_err(StoreError::Io)?;
        let path = path.as_ref().canonicalize().map_err(StoreError::Io)?;
        let _lock = lock_witness(&path)?;
        self.refresh()?;
        let mut expected = BTreeMap::new();
        for &id in &self.index.event_order {
            if let Some(wire) = self.index.signed_events.get(&id) {
                expected.insert(event_witness_name(wire), wire.clone());
            }
        }
        for entry in fs::read_dir(&path).map_err(StoreError::Io)? {
            let entry = entry.map_err(StoreError::Io)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                return Err(StoreError::RollbackDetected);
            };
            if !name.ends_with(".witness") {
                continue;
            }
            if !entry.file_type().map_err(StoreError::Io)?.is_file() {
                return Err(StoreError::RollbackDetected);
            }
            let actual = read_witness(&entry.path())?;
            if let Some(wire) = expected.get(name) {
                if actual.as_slice() != wire.as_slice() {
                    return Err(StoreError::RollbackDetected);
                }
            } else if !self.is_pruned_prefix_witness(name, &actual) {
                return Err(StoreError::RollbackDetected);
            }
        }
        for (name, wire) in expected {
            write_witness(&path, &name, &wire)?;
        }
        self.event_witness = Some(path);
        Ok(())
    }

    /// Recheck every event witness without repairing missing files. This is
    /// required before a future destructive journal transition.
    pub fn verify_event_witness(&mut self) -> Result<(), StoreError> {
        let path = self.event_witness.as_ref().ok_or(StoreError::RollbackDetected)?.clone();
        let _lock = lock_witness(&path)?;
        self.refresh()?;
        let mut expected = BTreeMap::new();
        for &id in &self.index.event_order {
            let wire = self.index.signed_events.get(&id).ok_or(StoreError::InvalidRecord)?;
            expected.insert(event_witness_name(wire), wire);
        }
        for entry in fs::read_dir(&path).map_err(StoreError::Io)? {
            let entry = entry.map_err(StoreError::Io)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { return Err(StoreError::RollbackDetected) };
            if !name.ends_with(".witness") {
                continue;
            }
            if !entry.file_type().map_err(StoreError::Io)?.is_file() {
                return Err(StoreError::RollbackDetected);
            }
            let actual = read_witness(&entry.path())?;
            if let Some(wire) = expected.remove(name) {
                if actual.as_slice() != wire.as_slice() {
                    return Err(StoreError::RollbackDetected);
                }
            } else if !self.is_pruned_prefix_witness(name, &actual) {
                return Err(StoreError::RollbackDetected);
            }
        }
        if !expected.is_empty() {
            return Err(StoreError::RollbackDetected);
        }
        Ok(())
    }

    fn is_pruned_prefix_witness(&self, name: &str, wire: &[u8]) -> bool {
        if !self.pruned || event_witness_name(wire) != name {
            return false;
        }
        let Some((frontier, roster)) = self.index.baseline.as_ref() else {
            return false;
        };
        roster.verify_event(wire).ok().is_some_and(|event| {
            event.id.sequence > 0
                && event.id.sequence <= frontier.get(&event.id.peer).copied().unwrap_or(0)
        })
    }

    pub(crate) fn membership(&self) -> &Membership {
        &self.membership
    }

    pub(crate) fn authenticated_compaction_plan(&self) -> Option<&CompactionPlan> {
        self.pruned_plan.as_ref()
    }

    pub(crate) fn database_path(&self) -> Option<&Path> {
        self.connection.path().map(Path::new)
    }

    pub(crate) fn event_witness_path(&self) -> Option<&Path> {
        self.event_witness.as_deref()
    }

    /// SQLite creates a consistent copy, including any pending WAL contents.
    /// The caller must hold the host state lock and supply a new output path.
    pub(crate) fn snapshot_database(&mut self, output: &Path) -> Result<(), StoreError> {
        self.refresh()?;
        if output.try_exists().map_err(StoreError::Io)? {
            return Err(StoreError::InvalidRecord);
        }
        let path = output.to_str().ok_or(StoreError::InvalidRecord)?;
        self.connection.execute("VACUUM INTO ?1", [path])?;
        Ok(())
    }

    /// Export only a baseline that this Store opened with a verified plan and
    /// external anchor. The receiver must independently verify the bundle and
    /// keep its own filesystem and recovery state untouched until rejoin review.
    pub fn export_rejoin_bundle(&self) -> Result<RejoinBundle, StoreError> {
        let plan = self.pruned_plan.as_ref().ok_or(StoreError::InvalidCompactionPlan)?;
        let (tip, digest, payload): (i64, Vec<u8>, Vec<u8>) = self.connection.query_row(
            "SELECT journal_tip, digest, payload FROM history_snapshot WHERE id = 1",
            [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional()?.ok_or(StoreError::InvalidHistorySnapshot)?;
        if tip != plan.journal_tip || payload.len() > MAX_SNAPSHOT_BYTES
            || digest.as_slice() != plan.snapshot_digest
            || crate::sha256(&payload) != plan.snapshot_digest
        {
            return Err(StoreError::InvalidHistorySnapshot);
        }
        let snapshot: LocalHistorySnapshot =
            decode(&payload).map_err(|_| StoreError::InvalidHistorySnapshot)?;
        if postcard::to_allocvec(&snapshot)? != payload || snapshot.replica.frontier != plan.frontier {
            return Err(StoreError::InvalidHistorySnapshot);
        }
        Ok(RejoinBundle { plan: plan.clone(), snapshot })
    }

    pub(crate) fn event_order(&self) -> &[EventId] {
        &self.index.event_order
    }

    pub(crate) fn baseline_frontier(&self) -> Option<&VersionVector> {
        self.index.baseline.as_ref().map(|(frontier, _)| frontier)
    }

    pub(crate) fn has_signed_content(&self, hash: ContentHash) -> bool {
        self.index.signed_events.keys().any(|&id| {
            self.index
                .replica
                .get(id)
                .and_then(|event| event.change.entry())
                .is_some_and(|entry| entry.kind == EntryKind::File(hash))
        }) || self.pruned_plan.as_ref().is_some_and(|_| {
            self.index.replica.objects().any(|object| {
                self.index.replica.heads(object).any(|event| {
                    event.change.entry().is_some_and(|entry| entry.kind == EntryKind::File(hash))
                })
            })
        })
    }

    /// Permit a file event from retained signed history or a current head
    /// authenticated by the compact baseline. Superseded unsigned events do
    /// not gain content access merely because their hash is still cached.
    pub(crate) fn authenticated_file_hash(&self, id: EventId) -> Option<ContentHash> {
        let event = self.index.replica.get(id)?;
        let EntryKind::File(hash) = &event.change.entry()?.kind else { return None };
        if self.signed_event(id).is_some() || self.pruned_plan.as_ref().is_some_and(|plan| {
            id.sequence <= plan.frontier.get(&id.peer).copied().unwrap_or(0)
                && self.index.replica.heads(event.object).any(|head| head.id == id)
        }) {
            Some(*hash)
        } else {
            None
        }
    }

    /// Original signed event for forwarding to another peer.
    pub fn signed_event(&self, id: EventId) -> Option<&[u8]> {
        self.index.signed_events.get(&id).map(Vec::as_slice)
    }

    pub fn replica(&self) -> &Replica {
        &self.index.replica
    }

    pub fn protections(&self) -> impl Iterator<Item = &Protection> {
        self.index.protections.values()
    }

    /// Read commits made by another handle before querying this handle's index.
    pub fn refresh(&mut self) -> Result<(), StoreError> {
        self.index.refresh(&self.connection, &self.membership)
    }

    pub(crate) fn journal_tip(&mut self) -> Result<i64, StoreError> {
        self.refresh()?;
        Ok(self.index.offset)
    }

    pub(crate) fn persist_compaction_plan(
        &mut self,
        plan: &CompactionPlan,
    ) -> Result<(), StoreError> {
        let tx = self.connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.index.refresh(&tx, &self.membership)?;
        let snapshot: Option<(i64, Vec<u8>)> = tx.query_row(
            "SELECT journal_tip, digest FROM history_snapshot WHERE id = 1",
            [], |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        let mut query = tx.prepare("SELECT wire FROM history_ack ORDER BY peer")?;
        let acknowledgements = query.query_map([], |row| row.get(0))?
            .collect::<Result<Vec<Vec<u8>>, _>>()?;
        drop(query);
        if plan.share != self.membership.share
            || plan.generation != self.membership.generation
            || &plan.frontier != self.index.replica.clock()
            || plan.journal_tip != self.index.offset
            || snapshot.as_ref().is_none_or(|(tip, digest)| {
                *tip != plan.journal_tip || digest.as_slice() != plan.snapshot_digest
            })
            || acknowledgements != plan.acknowledgements
        {
            return Err(StoreError::InvalidCompactionPlan);
        }
        let payload = encode(plan)?;
        let digest = crate::sha256(&payload);
        tx.execute(
            "INSERT INTO compaction_plan (id, digest, payload) VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET digest = excluded.digest, payload = excluded.payload",
            params![digest.as_slice(), payload],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn stored_compaction_plan(&self) -> Result<Option<CompactionPlan>, StoreError> {
        read_compaction_plan_on(&self.connection)
    }

    pub fn generation_checkpoint(
        &mut self,
        now: SystemTime,
    ) -> Result<GenerationCheckpoint, StoreError> {
        if self.index.baseline.is_some() && self.index.prior.is_none() {
            // A compact replay baseline has no signed migration ancestry.
            return Err(StoreError::WrongBaseline);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.index.refresh(&tx, &self.membership)?;
        let pending: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM file_intent)", [], |row| row.get(0),
        )?;
        if pending {
            return Err(StoreError::PendingFileOperations);
        }
        let replica = &self.index.replica;
        if self.index.event_order.iter().any(|id| !self.index.signed_events.contains_key(id)) {
            return Err(StoreError::InvalidRecord);
        }
        let events: Vec<_> = self
            .index
            .signed_events
            .keys()
            .map(|&id| replica.get(id).cloned().ok_or(StoreError::InvalidRecord))
            .collect::<Result<_, _>>()?;
        let signed_events = events
            .iter()
            .map(|event| {
                self.index
                    .signed_events
                    .get(&event.id)
                    .cloned()
                    .ok_or(StoreError::InvalidRecord)
            })
            .collect::<Result<_, _>>()?;
        let mut heads: Vec<_> = replica
            .objects()
            .flat_map(|object| replica.heads(object).map(|event| event.id))
            .collect();
        heads.sort_unstable();
        let mut protected: Vec<_> = self
            .index
            .protections
            .values()
            .filter(|protection| protection.is_active(replica))
            .map(|protection| CheckpointProtection {
                original: protection.original(),
                successor: protection.successor(),
                hash: protection.content(),
            })
            .collect();
        protected.sort_unstable();
        Ok(GenerationCheckpoint {
            version: GenerationCheckpoint::VERSION,
            share: self.membership.share,
            generation: self.membership.generation,
            frontier: replica.clock().clone(),
            events,
            signed_events,
            heads,
            protected,
            archives: archives_on(&tx, now)?,
            prior: self.index.prior.clone(),
        })
    }

    /// Capture all causal events still referenced by local recovery tables
    /// together with the compact live replica and active protection state.
    /// Nothing is removed from the journal by this operation.
    pub fn local_history_snapshot(
        &mut self,
        roster: &Roster,
    ) -> Result<LocalHistorySnapshot, StoreError> {
        if roster.membership() != &self.membership {
            return Err(StoreError::WrongMembership);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.index.refresh(&tx, &self.membership)?;
        let snapshot = capture_local_snapshot_on(&tx, &self.index, &self.membership, roster)?;
        tx.commit()?;
        Ok(snapshot)
    }

    /// Save a draft snapshot atomically with its current journal tip. This
    /// does not authorize pruning; external witnesses and all-peer agreement
    /// are checked separately before any destructive compaction step.
    pub fn save_local_history_snapshot(
        &mut self,
        roster: &Roster,
    ) -> Result<ContentHash, StoreError> {
        if roster.membership() != &self.membership {
            return Err(StoreError::WrongMembership);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.index.refresh(&tx, &self.membership)?;
        let snapshot = capture_local_snapshot_on(&tx, &self.index, &self.membership, roster)?;
        let payload = encode(&snapshot)?;
        if payload.len() > MAX_SNAPSHOT_BYTES {
            return Err(StoreError::OversizedRecord);
        }
        let digest = crate::sha256(&payload);
        tx.execute(
            "INSERT INTO history_snapshot (id, journal_tip, digest, payload) VALUES (1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET journal_tip = excluded.journal_tip,
                digest = excluded.digest, payload = excluded.payload",
            params![self.index.offset, digest.as_slice(), payload],
        )?;
        tx.commit()?;
        Ok(digest)
    }

    /// Accept a saved draft only if it still matches the complete current
    /// journal and local recovery tables. A stale draft is never activated.
    pub fn load_local_history_snapshot(
        &mut self,
        roster: &Roster,
    ) -> Result<Option<LocalHistorySnapshot>, StoreError> {
        if roster.membership() != &self.membership {
            return Err(StoreError::WrongMembership);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.index.refresh(&tx, &self.membership)?;
        let saved: Option<(i64, Vec<u8>, Vec<u8>)> = tx
            .query_row(
                "SELECT journal_tip, digest, payload FROM history_snapshot WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((tip, digest, payload)) = saved else {
            return Ok(None);
        };
        if payload.len() > MAX_SNAPSHOT_BYTES || digest.as_slice() != crate::sha256(&payload) {
            return Err(StoreError::InvalidHistorySnapshot);
        }
        let snapshot: LocalHistorySnapshot =
            decode(&payload).map_err(|_| StoreError::InvalidHistorySnapshot)?;
        if encode(&snapshot)? != payload || snapshot.restore_replica(roster).is_err() {
            return Err(StoreError::InvalidHistorySnapshot);
        }
        if tip != self.index.offset
            || snapshot != capture_local_snapshot_on(&tx, &self.index, &self.membership, roster)?
        {
            return Err(StoreError::StaleHistorySnapshot);
        }
        tx.commit()?;
        Ok(Some(snapshot))
    }

    /// Reconstruct a saved prefix from its compact snapshot, replay every
    /// later journal record, and compare the result with full journal replay.
    /// This reads only; the normal startup path and journal remain unchanged.
    pub fn preview_compact_replay(
        &mut self,
        roster: &Roster,
    ) -> Result<CompactReplayPreview, StoreError> {
        self.compact_replay_on(roster).map(|(preview, _)| preview)
    }

    fn compact_replay_on(
        &mut self,
        roster: &Roster,
    ) -> Result<(CompactReplayPreview, Index), StoreError> {
        if roster.membership() != &self.membership || self.index.baseline.is_some() {
            return Err(StoreError::WrongMembership);
        }
        let tx = self.connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.index.refresh(&tx, &self.membership)?;
        let (tip, digest, payload): (i64, Vec<u8>, Vec<u8>) = tx.query_row(
            "SELECT journal_tip, digest, payload FROM history_snapshot WHERE id = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).optional()?.ok_or(StoreError::InvalidHistorySnapshot)?;
        if tip < 0 || tip > self.index.offset
            || payload.len() > MAX_SNAPSHOT_BYTES
            || digest.as_slice() != crate::sha256(&payload)
        {
            return Err(StoreError::InvalidHistorySnapshot);
        }
        let snapshot: LocalHistorySnapshot =
            decode(&payload).map_err(|_| StoreError::InvalidHistorySnapshot)?;
        if encode(&snapshot)? != payload {
            return Err(StoreError::InvalidHistorySnapshot);
        }
        let replica = snapshot.restore_replica(roster)
            .map_err(|_| StoreError::InvalidHistorySnapshot)?;
        let mut prefix = Index::default();
        {
            let mut query = tx.prepare(
                "SELECT position, record FROM journal WHERE position <= ?1 ORDER BY position",
            )?;
            let rows = query.query_map([tip], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?;
            for row in rows {
                let (position, bytes) = row?;
                if prefix.offset.checked_add(1) != Some(position) {
                    return Err(StoreError::InvalidHistorySnapshot);
                }
                prefix.record(decode(&bytes)?, &self.membership)?;
                prefix.offset = position;
            }
        }
        if prefix.offset != tip || prefix.replica.clock() != replica.clock() {
            return Err(StoreError::InvalidHistorySnapshot);
        }
        for &id in &prefix.event_order {
            let wire = prefix.signed_events.get(&id).ok_or(StoreError::InvalidHistorySnapshot)?;
            if roster.verify_event(wire).ok().as_ref() != prefix.replica.get(id) {
                return Err(StoreError::InvalidHistorySnapshot);
            }
        }
        let references = snapshot.replica.references.iter().map(|event| event.id);
        if ReplicaSnapshot::capture_with_references(&prefix.replica, references)
            .map_err(|_| StoreError::InvalidHistorySnapshot)? != snapshot.replica
        {
            return Err(StoreError::InvalidHistorySnapshot);
        }
        let active = |index: &Index| {
            let mut values: Vec<_> = index.protections.values()
                .filter(|protection| protection.is_active(&index.replica))
                .cloned().collect();
            values.sort_unstable_by_key(|protection| {
                (protection.object(), protection.successor(), protection.original())
            });
            values
        };
        if active(&prefix) != snapshot.protections {
            return Err(StoreError::InvalidHistorySnapshot);
        }
        let mut compact = Index {
            offset: tip,
            replica,
            protections: snapshot.protections.into_iter().map(|protection| {
                ((protection.object(), protection.successor(), protection.original()), protection)
            }).collect(),
            baseline: Some((snapshot.replica.frontier, roster.clone())),
            ..Index::default()
        };
        compact.refresh(&tx, &self.membership)?;
        if compact.offset != self.index.offset
            || ReplicaSnapshot::capture(&compact.replica) != ReplicaSnapshot::capture(&self.index.replica)
            || active(&compact) != active(&self.index)
            || compact.event_order.as_slice() != &self.index.event_order[prefix.event_order.len()..]
        {
            return Err(StoreError::InvalidHistorySnapshot);
        }
        let preview = CompactReplayPreview {
            prefix_events: prefix.event_order.len(),
            tail_events: compact.event_order.len(),
        };
        tx.commit()?;
        Ok((preview, compact))
    }

    /// Atomically remove a reviewed journal prefix from an isolated store.
    /// The caller must hold the host state lock and have just revalidated the
    /// physical root, all-peer agreement, external anchor, and event witnesses.
    /// This is kept internal until the host recovery path is complete.
    pub(crate) fn prune_journal_with_plan(
        &mut self,
        roster: &Roster,
        plan: &CompactionPlan,
    ) -> Result<(), StoreError> {
        if self.pruned || roster.membership() != &self.membership {
            return Err(StoreError::InvalidCompactionPlan);
        }
        let (_, compact) = self.compact_replay_on(roster)?;
        if compact.offset != plan.journal_tip || compact.replica.clock() != &plan.frontier {
            return Err(StoreError::InvalidCompactionPlan);
        }
        let tx = self.connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.index.refresh(&tx, &self.membership)?;
        let saved: Option<(i64, Vec<u8>)> = tx.query_row(
            "SELECT journal_tip, digest FROM history_snapshot WHERE id = 1",
            [], |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional()?;
        let pending: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM file_intent)", [], |row| row.get(0),
        )?;
        if self.index.offset != plan.journal_tip
            || self.index.replica.clock() != &plan.frontier
            || pending
            || saved.as_ref().is_none_or(|(tip, digest)| {
                *tip != plan.journal_tip || digest.as_slice() != plan.snapshot_digest
            })
            || read_compaction_plan_on(&tx)?.as_ref() != Some(plan)
        {
            return Err(StoreError::InvalidCompactionPlan);
        }
        tx.execute("DELETE FROM journal WHERE position <= ?1", [plan.journal_tip])?;
        tx.commit()?;
        self.index = compact;
        self.pruned = true;
        self.pruned_plan = Some(plan.clone());
        Ok(())
    }

    pub(crate) fn begin_indexed_write(
        &mut self,
    ) -> Result<(rusqlite::Transaction<'_>, &Replica), StoreError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.index.refresh(&tx, &self.membership)?;
        Ok((tx, &self.index.replica))
    }

    /// Accepts values only after the caller verifies their authentication.
    /// Missing dependencies leave the event uncommitted for the caller to retry.
    pub fn apply_verified(&mut self, event: Event) -> Result<Apply, StoreError> {
        self.apply_record(event, None, None)
    }

    pub(crate) fn apply_signed(
        &mut self,
        event: Event,
        wire: Vec<u8>,
    ) -> Result<Apply, StoreError> {
        self.apply_record(event, Some(wire), None)
    }

    /// Commit a locally authored revision of the published snapshot together
    /// with its history and the publishing peer's own confirmation.
    pub(crate) fn apply_publication(
        &mut self,
        event: Event,
        wire: Vec<u8>,
        previous: AppliedFile,
    ) -> Result<Apply, StoreError> {
        self.apply_record(event, Some(wire), Some(previous))
    }

    fn apply_record(
        &mut self,
        event: Event,
        wire: Option<Vec<u8>>,
        previous: Option<AppliedFile>,
    ) -> Result<Apply, StoreError> {
        let _witness_lock = if wire.is_some() {
            self.event_witness
                .as_ref()
                .map(|path| lock_witness(path))
                .transpose()?
        } else {
            None
        };
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.index.refresh(&tx, &self.membership)?;
        self.index
            .validate_scope(&event, &self.membership, wire.as_deref())?;
        let outcome = self
            .index
            .replica
            .validate(&event)
            .map_err(StoreError::Rejected)?;
        if outcome == Apply::Added {
            let confirmation = if let Some(previous) = previous {
                let desired = match &event.change {
                    Change::Revise { base, entry } if *base == previous.event => {
                        match entry.as_ref().map(|entry| &entry.kind) {
                            Some(EntryKind::File(hash)) => Some(*hash),
                            None => None,
                            Some(EntryKind::Directory) => return Err(StoreError::InvalidRecord),
                        }
                    }
                    _ => return Err(StoreError::InvalidRecord),
                };
                record_archive(&tx, event.object, previous, event.id, desired)?;
                Some(Record::Confirmation(Confirmation {
                    generation: self.membership.generation,
                    peer: event.id.peer,
                    object: event.object,
                    successor: event.id,
                    sent_through: event.id.sequence,
                }))
            } else {
                None
            };
            if let (Some(path), Some(signed)) = (&self.event_witness, &wire) {
                write_witness(path, &event_witness_name(signed), signed)?;
            }
            let record = match wire {
                Some(wire) => Record::SignedEvent { event, wire },
                None => Record::Event(event),
            };
            let mut position = append(&tx, &record)?;
            if let Some(confirmation) = &confirmation {
                position = append(&tx, confirmation)?;
            }
            tx.commit()?;
            self.index.record(record, &self.membership)?;
            if let Some(confirmation) = confirmation {
                self.index.record(confirmation, &self.membership)?;
            }
            self.index.offset = position;
        }
        Ok(outcome)
    }

    /// A single verified acknowledgement may advance several original
    /// versions superseded by the same resolution.
    pub fn confirm_verified(&mut self, confirmation: Confirmation) -> Result<(), StoreError> {
        self.confirm_verified_inner(confirmation, None)
    }

    pub fn confirm_verified_signed(
        &mut self,
        confirmation: Confirmation,
        wire: &[u8],
    ) -> Result<(), StoreError> {
        self.confirm_verified_inner(confirmation, Some(wire))
    }

    pub fn signed_confirmations_page(
        &self,
        after: i64,
        limit: usize,
    ) -> Result<Vec<(i64, Vec<u8>)>, StoreError> {
        let mut query = self.connection.prepare(
            "SELECT rowid, wire FROM signed_confirmation WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
        )?;
        let rows = query.query_map(params![after, limit.min(128) as i64], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Save an authenticated acknowledgement only while this database is at
    /// the candidate frontier and has no pending file operation. A later
    /// event leaves the old wire stored but agreement checks reject it.
    pub(crate) fn persist_history_ack(
        &mut self,
        peer: PeerId,
        frontier: &VersionVector,
        wire: &[u8],
    ) -> Result<(), StoreError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.index.refresh(&tx, &self.membership)?;
        let pending: bool =
            tx.query_row("SELECT EXISTS (SELECT 1 FROM file_intent)", [], |row| {
                row.get(0)
            })?;
        if !self.membership.members.contains(&peer)
            || self.index.replica.clock() != frontier
            || pending
        {
            return Err(StoreError::InvalidHistoryAck);
        }
        tx.execute(
            "INSERT INTO history_ack (peer, wire) VALUES (?1, ?2)
             ON CONFLICT(peer) DO UPDATE SET wire = excluded.wire",
            params![peer.as_slice(), wire],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn stored_history_acks(&self) -> Result<Vec<Vec<u8>>, StoreError> {
        let mut query = self
            .connection
            .prepare("SELECT wire FROM history_ack ORDER BY peer")?;
        let rows = query.query_map([], |row| row.get(0))?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub(crate) fn stored_history_ack(&self, peer: PeerId) -> Result<Option<Vec<u8>>, StoreError> {
        self.connection
            .query_row(
                "SELECT wire FROM history_ack WHERE peer = ?1",
                [peer.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    fn confirm_verified_inner(
        &mut self,
        confirmation: Confirmation,
        wire: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        self.index.refresh(&tx, &self.membership)?;
        self.index
            .validate_confirmation(confirmation, &self.membership)?;
        let already_confirmed = self
            .index
            .protections
            .range(
                (confirmation.object, confirmation.successor, FIRST_EVENT)
                    ..=(confirmation.object, confirmation.successor, LAST_EVENT),
            )
            .all(|(_, protection)| {
                !protection.is_active(&self.index.replica)
                    || protection
                        .confirmed_through(confirmation.peer)
                        .is_some_and(|through| through >= confirmation.sent_through)
            });
        if let Some(wire) = wire {
            tx.execute(
                "INSERT INTO signed_confirmation
                 (peer, object, successor_peer, successor_sequence, sent_through, wire)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(peer, object, successor_peer, successor_sequence)
                 DO UPDATE SET sent_through = excluded.sent_through, wire = excluded.wire
                 WHERE excluded.sent_through > signed_confirmation.sent_through",
                params![
                    confirmation.peer.as_slice(),
                    confirmation.object.as_slice(),
                    confirmation.successor.peer.as_slice(),
                    confirmation.successor.sequence.to_be_bytes().to_vec(),
                    confirmation.sent_through.to_be_bytes().to_vec(),
                    wire,
                ],
            )?;
        }
        if already_confirmed {
            tx.commit()?;
            return Ok(());
        }

        let record = Record::Confirmation(confirmation);
        let position = append(&tx, &record)?;
        tx.commit()?;
        self.index.record(record, &self.membership)?;
        self.index.offset = position;
        Ok(())
    }
}

fn capture_local_snapshot_on(
    connection: &Connection,
    index: &Index,
    membership: &Membership,
    roster: &Roster,
) -> Result<LocalHistorySnapshot, StoreError> {
    if index.baseline.is_some() {
        return Err(StoreError::WrongBaseline);
    }
    for &id in &index.event_order {
        let wire = index
            .signed_events
            .get(&id)
            .ok_or(StoreError::InvalidRecord)?;
        if roster.verify_event(wire).ok().as_ref() != index.replica.get(id) {
            return Err(StoreError::InvalidRecord);
        }
    }
    let pending: bool =
        connection.query_row("SELECT EXISTS (SELECT 1 FROM file_intent)", [], |row| {
            row.get(0)
        })?;
    if pending {
        return Err(StoreError::PendingFileOperations);
    }
    let replica = &index.replica;
    let mut references = BTreeSet::new();
    let mut protections: Vec<_> = index
        .protections
        .values()
        .filter(|protection| protection.is_active(replica))
        .cloned()
        .collect();
    protections.sort_unstable_by_key(|protection| {
        (
            protection.object(),
            protection.successor(),
            protection.original(),
        )
    });
    for protection in &protections {
        references.insert(protection.original());
        references.insert(protection.successor());
    }
    {
        let mut query = connection.prepare("SELECT object, payload FROM file_archive")?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let archive: crate::archive::ArchivedFile = decode(&decode_column(row, 1)?)?;
            if row.get::<_, Vec<u8>>(0)? != archive.object
                || replica
                    .get(archive.event)
                    .is_none_or(|event| event.object != archive.object)
                || replica
                    .get(archive.replaced_by)
                    .is_none_or(|event| event.object != archive.object)
            {
                return Err(StoreError::InvalidRecord);
            }
            references.insert(archive.event);
            references.insert(archive.replaced_by);
        }
    }
    {
        let mut query = connection.prepare("SELECT object, payload FROM applied_file")?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let applied: AppliedFile = decode(&decode_column(row, 1)?)?;
            let object: Vec<u8> = row.get(0)?;
            if replica
                .get(applied.event)
                .is_none_or(|event| event.object.as_slice() != object)
            {
                return Err(StoreError::InvalidRecord);
            }
            references.insert(applied.event);
        }
    }
    let compact = ReplicaSnapshot::capture_with_references(replica, references)
        .map_err(|_| StoreError::InvalidRecord)?;
    Ok(LocalHistorySnapshot {
        version: LocalHistorySnapshot::VERSION,
        share: membership.share,
        generation: membership.generation,
        replica: compact,
        protections,
    })
}

impl Index {
    fn from_baseline(
        checkpoint: GenerationCheckpoint,
        replica: Replica,
        roster: Roster,
        prior: GenerationAncestor,
    ) -> Result<Self, StoreError> {
        let membership = roster.membership();
        let mut protections = BTreeMap::new();
        for reference in checkpoint.protected {
            let object = replica
                .get(reference.original)
                .ok_or(StoreError::InvalidRecord)?
                .object;
            protections.insert(
                (object, reference.successor, reference.original),
                Protection::new(
                    membership.generation,
                    object,
                    reference.original,
                    reference.successor,
                    reference.hash,
                    &membership.members,
                ),
            );
        }
        Ok(Self {
            replica,
            signed_events: checkpoint
                .events
                .into_iter()
                .map(|event| event.id)
                .zip(checkpoint.signed_events)
                .collect(),
            protections,
            baseline: Some((checkpoint.frontier, roster)),
            prior: Some(Box::new(prior)),
            ..Self::default()
        })
    }

    fn validate_scope(
        &self,
        event: &Event,
        membership: &Membership,
        signed: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        if !membership.members.contains(&event.id.peer) {
            return Err(StoreError::NonMember);
        }
        if let Some((frontier, roster)) = &self.baseline {
            if signed
                .and_then(|wire| roster.verify_event(wire).ok())
                .as_ref()
                != Some(event)
                || frontier
                    .iter()
                    .any(|(peer, sequence)| event.context.get(peer).unwrap_or(&0) < sequence)
            {
                return Err(StoreError::WrongBaseline);
            }
        }
        if !event.context.iter().all(|(peer, sequence)| {
            membership.members.contains(peer)
                || self
                    .baseline
                    .as_ref()
                    .and_then(|(frontier, _)| frontier.get(peer))
                    == Some(sequence)
        }) {
            return Err(StoreError::NonMember);
        }
        Ok(())
    }
    fn refresh(
        &mut self,
        connection: &Connection,
        membership: &Membership,
    ) -> Result<(), StoreError> {
        let mut statement = connection.prepare(
            "SELECT position, record FROM journal WHERE position > ?1 ORDER BY position",
        )?;
        let mut rows = statement.query([self.offset])?;
        while let Some(row) = rows.next()? {
            let position: i64 = row.get(0)?;
            if self.offset.checked_add(1) != Some(position) {
                return Err(StoreError::InvalidRecord);
            }
            let record = decode::<Record>(&decode_column(row, 1)?)?;
            self.record(record, membership)?;
            self.offset = position;
        }
        Ok(())
    }

    fn record(&mut self, record: Record, membership: &Membership) -> Result<(), StoreError> {
        let (record, signature) = match record {
            Record::SignedEvent { event, wire } => {
                let id = event.id;
                (Record::Event(event), Some((id, wire)))
            }
            record => (record, None),
        };
        match record {
            Record::SignedEvent { .. } => unreachable!(),
            Record::Event(event) => {
                self.validate_scope(
                    &event,
                    membership,
                    signature.as_ref().map(|(_, wire)| wire.as_slice()),
                )?;
                if self.replica.validate(&event) != Ok(Apply::Added) {
                    return Err(StoreError::InvalidRecord);
                }

                match &event.change {
                    Change::Create(_) => {}
                    Change::Revise { base, .. } => self.protect(*base, &event, membership),
                    Change::Resolve { bases, .. } => {
                        for &base in bases {
                            self.protect(base, &event, membership);
                        }
                    }
                }
                self.event_order.push(event.id);
                self.replica.record(event);
                if let Some((id, wire)) = signature {
                    self.signed_events.insert(id, wire);
                }
            }
            Record::Confirmation(ack) => {
                self.validate_confirmation(ack, membership)?;
                for ((_, successor, _), protection) in self.protections.range_mut(
                    (ack.object, ack.successor, FIRST_EVENT)
                        ..=(ack.object, ack.successor, LAST_EVENT),
                ) {
                    debug_assert_eq!(*successor, ack.successor);
                    // Once every peer has applied the replacement, a later
                    // acknowledgement cannot make the old blob necessary again.
                    if protection.is_active(&self.replica) {
                        protection.confirm(ack);
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_confirmation(
        &self,
        ack: Confirmation,
        membership: &Membership,
    ) -> Result<(), StoreError> {
        if ack.generation != membership.generation
            || !membership.members.contains(&ack.peer)
            || (ack.peer == ack.successor.peer && ack.sent_through < ack.successor.sequence)
            || (self
                .protections
                .range(
                    (ack.object, ack.successor, FIRST_EVENT)
                        ..=(ack.object, ack.successor, LAST_EVENT),
                )
                .next()
                .is_none()
                && !self.baseline.as_ref().is_some_and(|(frontier, _)| {
                    frontier.get(&ack.successor.peer).copied().unwrap_or(0)
                        >= ack.successor.sequence
                }))
        {
            return Err(StoreError::InvalidConfirmation);
        }
        Ok(())
    }

    fn protect(&mut self, base: EventId, successor: &Event, membership: &Membership) {
        if let Some(EntryKind::File(hash)) = self
            .replica
            .get(base)
            .and_then(|event| event.change.entry())
            .map(|entry| &entry.kind)
        {
            if successor
                .change
                .entry()
                .is_some_and(|entry| entry.kind == EntryKind::File(*hash))
            {
                return;
            }
            self.protections.insert(
                (successor.object, successor.id, base),
                Protection::new(
                    membership.generation,
                    successor.object,
                    base,
                    successor.id,
                    *hash,
                    &membership.members,
                ),
            );
        }
    }
}

const FIRST_EVENT: EventId = EventId {
    peer: [0; 32],
    sequence: 0,
};
const LAST_EVENT: EventId = EventId {
    peer: [255; 32],
    sequence: u64::MAX,
};

fn event_witness_name(wire: &[u8]) -> String {
    let digest = crate::sha256(wire);
    let mut name = String::with_capacity(32 * 2 + ".witness".len());
    for byte in digest {
        name.push_str(&format!("{byte:02x}"));
    }
    name.push_str(".witness");
    name
}

fn lock_witness(directory: &Path) -> Result<File, StoreError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join("witness.lock"))
        .map_err(StoreError::Io)?;
    file.lock().map_err(StoreError::Io)?;
    Ok(file)
}

fn read_witness(path: &Path) -> Result<Vec<u8>, StoreError> {
    let file = File::open(path).map_err(StoreError::Io)?;
    if file.metadata().map_err(StoreError::Io)?.len() > MAX_RECORD_BYTES as u64 {
        return Err(StoreError::RollbackDetected);
    }
    let mut wire = Vec::new();
    file.take(MAX_RECORD_BYTES as u64 + 1)
        .read_to_end(&mut wire)
        .map_err(StoreError::Io)?;
    if wire.len() > MAX_RECORD_BYTES {
        return Err(StoreError::RollbackDetected);
    }
    Ok(wire)
}

fn write_witness(directory: &Path, name: &str, wire: &[u8]) -> Result<(), StoreError> {
    let path = directory.join(name);
    let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return if read_witness(&path)?.as_slice() == wire {
                Ok(())
            } else {
                Err(StoreError::RollbackDetected)
            };
        }
        Err(error) => return Err(StoreError::Io(error)),
    };
    file.write_all(wire).map_err(StoreError::Io)?;
    file.sync_all().map_err(StoreError::Io)?;
    #[cfg(unix)]
    File::open(directory)
        .and_then(|dir| dir.sync_all())
        .map_err(StoreError::Io)?;
    Ok(())
}

fn append(connection: &Connection, record: &Record) -> Result<i64, StoreError> {
    // SQLite may reuse rowid 1 after the complete old prefix is pruned.
    // The saved snapshot tip is a durable lower bound for future positions.
    let last: i64 = connection.query_row(
        "SELECT max(coalesce((SELECT max(position) FROM journal), 0),
                    coalesce((SELECT journal_tip FROM history_snapshot WHERE id = 1), 0))",
        [], |row| row.get(0),
    )?;
    let position = last.checked_add(1).ok_or(StoreError::InvalidRecord)?;
    connection.execute(
        "INSERT INTO journal (position, record) VALUES (?1, ?2)",
        params![position, encode(record)?],
    )?;
    Ok(position)
}

fn read_compaction_plan_on(connection: &Connection) -> Result<Option<CompactionPlan>, StoreError> {
    let saved: Option<(Vec<u8>, Vec<u8>)> = connection.query_row(
        "SELECT digest, payload FROM compaction_plan WHERE id = 1",
        [], |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional()?;
    let Some((digest, payload)) = saved else { return Ok(None) };
    if payload.len() > MAX_RECORD_BYTES || digest.as_slice() != crate::sha256(&payload) {
        return Err(StoreError::InvalidCompactionPlan);
    }
    let plan: CompactionPlan = decode(&payload).map_err(|_| StoreError::InvalidCompactionPlan)?;
    if encode(&plan)? != payload {
        return Err(StoreError::InvalidCompactionPlan);
    }
    Ok(Some(plan))
}

pub(crate) fn encode(value: &impl Serialize) -> Result<Vec<u8>, StoreError> {
    let bytes = postcard::to_allocvec(value)?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(StoreError::OversizedRecord);
    }
    Ok(bytes)
}

pub(crate) fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, StoreError> {
    let (record, rest) = postcard::take_from_bytes(bytes)?;
    if !rest.is_empty() {
        return Err(StoreError::InvalidRecord);
    }
    Ok(record)
}

pub(crate) fn decode_column(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Vec<u8>> {
    let column = row.get_ref(index)?;
    let value = column.as_blob().map_err(|_| {
        rusqlite::Error::InvalidColumnType(index, "record".into(), column.data_type())
    })?;
    if value.len() > MAX_RECORD_BYTES {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(value.to_vec())
}

#[cfg(test)]
mod compact_confirmation_tests {
    use super::*;
    use crate::auth::{PeerSigningKey, Role};

    #[test]
    fn compacted_protection_accepts_only_older_confirmations() {
        let key = PeerSigningKey::from_bytes(&[191; 32]);
        let peer = key.verifying_key().to_bytes();
        let roster = Roster::new([192; 16], 1, [(peer, Role::Writer)].into());
        let index = Index {
            baseline: Some(([(peer, 2)].into(), roster.clone())),
            ..Index::default()
        };
        let acknowledgement = Confirmation {
            generation: 1,
            peer,
            object: [193; 16],
            successor: EventId { peer, sequence: 2 },
            sent_through: 2,
        };
        assert!(index.validate_confirmation(acknowledgement, roster.membership()).is_ok());
        assert!(matches!(
            index.validate_confirmation(Confirmation {
                successor: EventId { peer, sequence: 3 },
                ..acknowledgement
            }, roster.membership()),
            Err(StoreError::InvalidConfirmation)
        ));
    }
}
