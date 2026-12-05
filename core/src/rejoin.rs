//! Preserve a lagging peer's old state before any compact-baseline activation.
//! This module only creates and verifies a new archive; it never replaces the
//! active database, cache, witnesses, or source folder.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

use rusqlite::{Connection, OpenFlags};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    auth::Roster,
    compaction::{self, CompactionReadinessError, RejoinBundle, RejoinError},
    replica::{PeerId, Replica, VersionVector},
    source_review,
    store::{Store, StoreError},
};

const MAX_BUNDLE_BYTES: usize = 66 * 1024 * 1024;
const MAX_REPORT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ArchivedStateFile {
    pub name: String,
    pub bytes: u64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RejoinStateArchiveReport {
    pub version: u8,
    pub share: [u8; 16],
    pub generation: u64,
    pub local_frontier: Vec<(String, u64)>,
    pub baseline_frontier: Vec<(String, u64)>,
    pub database: ArchivedStateFile,
    pub bundle: ArchivedStateFile,
    pub source_all_manifest: ArchivedStateFile,
    pub source_manifest: ArchivedStateFile,
    pub blobs: Vec<ArchivedStateFile>,
    pub witnesses: Vec<ArchivedStateFile>,
}

impl RejoinStateArchiveReport {
    pub const VERSION: u8 = 2;
}

#[derive(Debug)]
pub enum RejoinStateArchiveError {
    Review(RejoinError),
    Proof(CompactionReadinessError),
    Store(StoreError),
    Io(io::Error),
    InvalidArchive,
    UnsafeDestination,
    ChangedSinceArchive,
}

/// Authenticate an archive using the other-peer witness in its signed plan.
/// A caller must separately verify the sending peer's configured anchor.
pub fn verify_archive_for_owner(
    roster: &Roster,
    archive: &Path,
    expected_owner: PeerId,
) -> Result<(RejoinStateArchiveReport, RejoinBundle), RejoinStateArchiveError> {
    let bytes = read_bounded(&archive.join("bundle.bin"), MAX_BUNDLE_BYTES)?;
    let (bundle, trailing) = postcard::take_from_bytes::<RejoinBundle>(&bytes)
        .map_err(|_| RejoinStateArchiveError::InvalidArchive)?;
    if !trailing.is_empty() || bundle.plan.owner != expected_owner {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    let report = verify_old_state_archive(
        roster, archive, expected_owner, &bundle.plan.anchor_wire,
    )?;
    Ok((report, bundle))
}

/// Refuse activation when the active old database changed after the backup.
pub fn verify_current_database_against_archive(
    store: &mut Store,
    report: &RejoinStateArchiveReport,
) -> Result<(), RejoinStateArchiveError> {
    let temporary = tempfile::tempdir().map_err(RejoinStateArchiveError::Io)?;
    let copy = temporary.path().join("old-sync.db");
    store.snapshot_database(&copy).map_err(RejoinStateArchiveError::Store)?;
    if file_digest(&copy, "old-sync.db")? != report.database {
        return Err(RejoinStateArchiveError::ChangedSinceArchive);
    }
    Ok(())
}

/// Build and re-open a new receiver-owned baseline database from a fully
/// verified old-state archive. The active state and source are read only.
pub fn stage_database_from_archive(
    roster: &Roster,
    key: &SigningKey,
    source_root: &Path,
    state_root: &Path,
    archive: &Path,
    output: &Path,
    expected_owner: PeerId,
    owner_anchor_wire: &[u8],
) -> Result<(), RejoinStateArchiveError> {
    let source_root = fs::canonicalize(source_root).map_err(RejoinStateArchiveError::Io)?;
    let state_root = fs::canonicalize(state_root).map_err(RejoinStateArchiveError::Io)?;
    let archive = fs::canonicalize(archive).map_err(RejoinStateArchiveError::Io)?;
    let parent = output.parent().ok_or(RejoinStateArchiveError::UnsafeDestination)?;
    let parent = fs::canonicalize(parent).map_err(RejoinStateArchiveError::Io)?;
    let name = output.file_name().ok_or(RejoinStateArchiveError::UnsafeDestination)?;
    let output = parent.join(name);
    if output.starts_with(&source_root) || output.starts_with(&state_root)
        || output.starts_with(&archive) || output.try_exists().map_err(RejoinStateArchiveError::Io)?
    {
        return Err(RejoinStateArchiveError::UnsafeDestination);
    }
    let (_, bundle) = verify_archive_for_owner(roster, &archive, expected_owner)?;
    let (plan, snapshot) = compaction::prepare_local_rejoin_baseline(
        roster, &bundle, key, owner_anchor_wire,
    ).map_err(RejoinStateArchiveError::Proof)?;
    Store::stage_rejoin_database(
        &output, roster, &plan, &snapshot, key.verifying_key().to_bytes(), owner_anchor_wire,
    ).map_err(RejoinStateArchiveError::Store)
}

/// Save a consistent SQLite copy, all cached bodies and event witnesses, and
/// the entire supported physical source tree. The host must hold its state lock and stop
/// source edits for the duration. An incomplete output remains clearly
/// incomplete because report.json is written only after every copy verifies.
pub fn archive_old_state(
    roster: &Roster,
    store: &mut Store,
    source_root: &Path,
    state_root: &Path,
    blobs_root: &Path,
    output: &Path,
    bundle: &RejoinBundle,
    expected_owner: PeerId,
    external_anchor_wire: &[u8],
) -> Result<RejoinStateArchiveReport, RejoinStateArchiveError> {
    let preview = compaction::preview_rejoin(
        roster,
        store,
        source_root,
        bundle,
        expected_owner,
        external_anchor_wire,
    )
    .map_err(RejoinStateArchiveError::Review)?;
    if store.event_witness_path().is_some() {
        store
            .verify_event_witness()
            .map_err(RejoinStateArchiveError::Store)?;
    }
    let source_root = fs::canonicalize(source_root).map_err(RejoinStateArchiveError::Io)?;
    let state_root = fs::canonicalize(state_root).map_err(RejoinStateArchiveError::Io)?;
    let blobs_root = fs::canonicalize(blobs_root).map_err(RejoinStateArchiveError::Io)?;
    let database = store
        .database_path()
        .ok_or(RejoinStateArchiveError::UnsafeDestination)?;
    let database = fs::canonicalize(database).map_err(RejoinStateArchiveError::Io)?;
    if !database.starts_with(&state_root) || !blobs_root.starts_with(&state_root) {
        return Err(RejoinStateArchiveError::UnsafeDestination);
    }
    let witness = store
        .event_witness_path()
        .map(fs::canonicalize)
        .transpose()
        .map_err(RejoinStateArchiveError::Io)?;
    let parent = output
        .parent()
        .ok_or(RejoinStateArchiveError::UnsafeDestination)?;
    let parent = fs::canonicalize(parent).map_err(RejoinStateArchiveError::Io)?;
    let name = output
        .file_name()
        .ok_or(RejoinStateArchiveError::UnsafeDestination)?;
    let output = parent.join(name);
    if output.starts_with(&source_root)
        || output.starts_with(&state_root)
        || witness
            .as_ref()
            .is_some_and(|path| output.starts_with(path))
        || output.try_exists().map_err(RejoinStateArchiveError::Io)?
    {
        return Err(RejoinStateArchiveError::UnsafeDestination);
    }
    fs::create_dir(&output).map_err(RejoinStateArchiveError::Io)?;

    let db_output = output.join("old-sync.db");
    store
        .snapshot_database(&db_output)
        .map_err(RejoinStateArchiveError::Store)?;
    let database = file_digest(&db_output, "old-sync.db")?;
    let bundle_bytes =
        postcard::to_allocvec(bundle).map_err(|_| RejoinStateArchiveError::InvalidArchive)?;
    if bundle_bytes.len() > MAX_BUNDLE_BYTES {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    write_new(&output.join("bundle.bin"), &bundle_bytes)?;
    let bundle_file = file_digest(&output.join("bundle.bin"), "bundle.bin")?;
    source_review::archive(
        &source_root, &Replica::default(), &output.join("source-all"), None,
    ).map_err(RejoinStateArchiveError::Io)?;
    let source_all_manifest = file_digest(
        &output.join("source-all/manifest.json"), "manifest.json",
    )?;
    compaction::archive_rejoin_source_differences(
        roster,
        store,
        &source_root,
        &output.join("source-differences"),
        bundle,
        expected_owner,
        external_anchor_wire,
    )
    .map_err(RejoinStateArchiveError::Review)?;
    let source_manifest = file_digest(
        &output.join("source-differences/manifest.json"),
        "manifest.json",
    )?;
    let blobs = copy_flat(&blobs_root, &output.join("files"))?;
    let witnesses = if let Some(witness) = witness {
        copy_flat(&witness, &output.join("witness"))?
    } else {
        Vec::new()
    };
    let report = RejoinStateArchiveReport {
        version: RejoinStateArchiveReport::VERSION,
        share: roster.membership().share,
        generation: roster.membership().generation,
        local_frontier: readable_frontier(&preview.local_frontier),
        baseline_frontier: readable_frontier(&preview.baseline_frontier),
        database,
        bundle: bundle_file,
        source_all_manifest,
        source_manifest,
        blobs,
        witnesses,
    };
    let report_bytes =
        serde_json::to_vec_pretty(&report).map_err(|_| RejoinStateArchiveError::InvalidArchive)?;
    if report_bytes.len() > MAX_REPORT_BYTES {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    write_new(&output.join("report.json"), &report_bytes)?;
    verify_old_state_archive(roster, &output, expected_owner, external_anchor_wire)
}

/// Recheck a saved archive against its manifest and signed rejoin proof.
/// The external anchor remains an independent input, never trusted from the
/// archive alone. This check does not activate the saved database.
pub fn verify_old_state_archive(
    roster: &Roster,
    archive: &Path,
    expected_owner: PeerId,
    external_anchor_wire: &[u8],
) -> Result<RejoinStateArchiveReport, RejoinStateArchiveError> {
    let report_bytes = read_bounded(&archive.join("report.json"), MAX_REPORT_BYTES)?;
    let report: RejoinStateArchiveReport = serde_json::from_slice(&report_bytes)
        .map_err(|_| RejoinStateArchiveError::InvalidArchive)?;
    if report.version != RejoinStateArchiveReport::VERSION
        || report.share != roster.membership().share
        || report.generation != roster.membership().generation
        || !valid_readable_frontier(&report.local_frontier)
        || !valid_readable_frontier(&report.baseline_frontier)
    {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    verify_file(
        &archive.join("old-sync.db"),
        &report.database,
        "old-sync.db",
    )?;
    verify_file(&archive.join("bundle.bin"), &report.bundle, "bundle.bin")?;
    verify_file(
        &archive.join("source-all/manifest.json"),
        &report.source_all_manifest,
        "manifest.json",
    )?;
    verify_file(
        &archive.join("source-differences/manifest.json"),
        &report.source_manifest,
        "manifest.json",
    )?;
    let bytes = read_bounded(&archive.join("bundle.bin"), MAX_BUNDLE_BYTES)?;
    let (bundle, trailing) = postcard::take_from_bytes::<RejoinBundle>(&bytes)
        .map_err(|_| RejoinStateArchiveError::InvalidArchive)?;
    if !trailing.is_empty() || postcard::to_allocvec(&bundle).ok().as_deref() != Some(&bytes) {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    compaction::verify_rejoin_bundle(roster, &bundle, expected_owner, external_anchor_wire)
        .map_err(|_| RejoinStateArchiveError::InvalidArchive)?;
    if readable_frontier(&bundle.plan.frontier) != report.baseline_frontier {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    source_review::verify_archive(&archive.join("source-differences"))
        .map_err(RejoinStateArchiveError::Io)?;
    source_review::verify_archive(&archive.join("source-all"))
        .map_err(RejoinStateArchiveError::Io)?;
    verify_flat(&archive.join("files"), &report.blobs)?;
    if report.witnesses.is_empty() {
        if archive.join("witness").exists() {
            verify_flat(&archive.join("witness"), &report.witnesses)?;
        }
    } else {
        verify_flat(&archive.join("witness"), &report.witnesses)?;
    }
    let connection = Connection::open_with_flags(
        archive.join("old-sync.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(|_| RejoinStateArchiveError::InvalidArchive)?;
    let integrity: String = connection
        .pragma_query_value(None, "integrity_check", |row| row.get(0))
        .map_err(|_| RejoinStateArchiveError::InvalidArchive)?;
    if integrity != "ok" {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    let membership_bytes: Vec<u8> = connection
        .query_row("SELECT value FROM membership WHERE id = 1", [], |row| {
            row.get(0)
        })
        .map_err(|_| RejoinStateArchiveError::InvalidArchive)?;
    let membership: crate::store::Membership = crate::store::decode(&membership_bytes)
        .map_err(|_| RejoinStateArchiveError::InvalidArchive)?;
    if &membership != roster.membership() {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    Ok(report)
}

pub(crate) fn copy_flat(
    source: &Path,
    destination: &Path,
) -> Result<Vec<ArchivedStateFile>, RejoinStateArchiveError> {
    fs::create_dir(destination).map_err(RejoinStateArchiveError::Io)?;
    let mut entries = fs::read_dir(source)
        .map_err(RejoinStateArchiveError::Io)?
        .collect::<io::Result<Vec<_>>>()
        .map_err(RejoinStateArchiveError::Io)?;
    entries.sort_by_key(|entry| entry.file_name());
    let mut result = Vec::new();
    for entry in entries {
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| RejoinStateArchiveError::InvalidArchive)?;
        valid_name(&name)?;
        if !entry
            .file_type()
            .map_err(RejoinStateArchiveError::Io)?
            .is_file()
        {
            return Err(RejoinStateArchiveError::InvalidArchive);
        }
        let target = destination.join(&name);
        fs::copy(entry.path(), &target).map_err(RejoinStateArchiveError::Io)?;
        let original = file_digest(&entry.path(), &name)?;
        let copied = file_digest(&target, &name)?;
        if original != copied {
            return Err(RejoinStateArchiveError::InvalidArchive);
        }
        result.push(copied);
    }
    Ok(result)
}

fn verify_flat(
    directory: &Path,
    expected: &[ArchivedStateFile],
) -> Result<(), RejoinStateArchiveError> {
    if !fs::symlink_metadata(directory)
        .map_err(RejoinStateArchiveError::Io)?
        .is_dir()
    {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    let mut actual = fs::read_dir(directory)
        .map_err(RejoinStateArchiveError::Io)?
        .collect::<io::Result<Vec<_>>>()
        .map_err(RejoinStateArchiveError::Io)?;
    actual.sort_by_key(|entry| entry.file_name());
    if actual.len() != expected.len() {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    for (entry, file) in actual.iter().zip(expected) {
        valid_name(&file.name)?;
        if entry.file_name().to_str() != Some(file.name.as_str())
            || !entry
                .file_type()
                .map_err(RejoinStateArchiveError::Io)?
                .is_file()
        {
            return Err(RejoinStateArchiveError::InvalidArchive);
        }
        verify_file(&entry.path(), file, &file.name)?;
    }
    Ok(())
}

fn valid_name(name: &str) -> Result<(), RejoinStateArchiveError> {
    if name.is_empty()
        || name.len() > 128
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    Ok(())
}

fn readable_frontier(frontier: &VersionVector) -> Vec<(String, u64)> {
    frontier
        .iter()
        .map(|(peer, &sequence)| {
            (
                peer.iter().map(|byte| format!("{byte:02x}")).collect(),
                sequence,
            )
        })
        .collect()
}

fn valid_readable_frontier(entries: &[(String, u64)]) -> bool {
    entries.len() <= 1024
        && entries.iter().all(|(peer, sequence)| {
            peer.len() == 64 && peer.bytes().all(|byte| byte.is_ascii_hexdigit()) && *sequence != 0
        })
        && entries.windows(2).all(|pair| pair[0].0 < pair[1].0)
}

fn verify_file(
    path: &Path,
    expected: &ArchivedStateFile,
    name: &str,
) -> Result<(), RejoinStateArchiveError> {
    if expected.name != name || file_digest(path, name)? != *expected {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    Ok(())
}

fn file_digest(path: &Path, name: &str) -> Result<ArchivedStateFile, RejoinStateArchiveError> {
    let metadata = fs::symlink_metadata(path).map_err(RejoinStateArchiveError::Io)?;
    if !metadata.is_file() {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    let mut file = File::open(path).map_err(RejoinStateArchiveError::Io)?;
    let mut hash = Sha256::new();
    let mut bytes = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(RejoinStateArchiveError::Io)?;
        if count == 0 {
            break;
        }
        bytes = bytes
            .checked_add(count as u64)
            .ok_or(RejoinStateArchiveError::InvalidArchive)?;
        hash.update(&buffer[..count]);
    }
    if bytes != metadata.len() {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    Ok(ArchivedStateFile {
        name: name.into(),
        bytes,
        sha256: hash.finalize().into(),
    })
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), RejoinStateArchiveError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(RejoinStateArchiveError::Io)?;
    file.write_all(bytes).map_err(RejoinStateArchiveError::Io)?;
    file.sync_all().map_err(RejoinStateArchiveError::Io)
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, RejoinStateArchiveError> {
    if !fs::symlink_metadata(path)
        .map_err(RejoinStateArchiveError::Io)?
        .is_file()
    {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    let file = File::open(path).map_err(RejoinStateArchiveError::Io)?;
    if file.metadata().map_err(RejoinStateArchiveError::Io)?.len() > limit as u64 {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(RejoinStateArchiveError::Io)?;
    if bytes.len() > limit {
        return Err(RejoinStateArchiveError::InvalidArchive);
    }
    Ok(bytes)
}
