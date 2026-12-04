//! Signed agreement on a candidate history checkpoint. Collecting these
//! proofs does not authorize pruning until each peer has reconciled its local
//! files and a restorable snapshot has been verified.

use std::{collections::BTreeSet, io, path::Path};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    auth::{AuthError, Roster},
    blob::{Blob, BlobStore},
    projection::Projection,
    recovery::{self, RecoveryError},
    replica::{ContentHash, EventId, PeerId, Replica, ReplicaSnapshot, SnapshotError, VersionVector},
    retention::Protection,
    source_review,
    store::{encode, Store, StoreError},
};

pub const ACK_VERSION: u8 = 4;
pub const MAX_ACK_PEERS: usize = 1024;
const CANDIDATE_DOMAIN: &[u8] = b"p2p-file-sync/history-candidate/v1\0";

/// Local recovery state that can outlive the old event journal. Referenced
/// events include protected originals and events named by local SQL tables.
/// The local file and archive tables remain in the same database.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LocalHistorySnapshot {
    pub version: u8,
    pub share: [u8; 16],
    pub generation: u64,
    pub replica: ReplicaSnapshot,
    pub protections: Vec<Protection>,
}

impl LocalHistorySnapshot {
    pub const VERSION: u8 = 1;

    pub fn restore_replica(&self, roster: &Roster) -> Result<Replica, SnapshotError> {
        if self.version != Self::VERSION
            || self.share != roster.membership().share
            || self.generation != roster.membership().generation
        {
            return Err(SnapshotError::Invalid);
        }
        let replica = self.replica.restore()?;
        let mut previous = None;
        for protection in &self.protections {
            let key = (
                protection.object(),
                protection.successor(),
                protection.original(),
            );
            if previous.is_some_and(|last| last >= key)
                || !protection.valid_snapshot(
                    self.generation,
                    &roster.membership().members,
                    &replica,
                )
            {
                return Err(SnapshotError::Invalid);
            }
            previous = Some(key);
        }
        Ok(replica)
    }
}

#[derive(Debug)]
pub enum CandidateError {
    Authentication(AuthError),
    Store(StoreError),
    WrongScope,
    InheritedHistory,
    PendingFileOperations,
    UnsignedEvent,
    InvalidSignedEvent,
}

impl From<AuthError> for CandidateError {
    fn from(value: AuthError) -> Self {
        Self::Authentication(value)
    }
}

impl From<StoreError> for CandidateError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

#[derive(Debug)]
pub enum ReadinessError {
    Candidate(CandidateError),
    Store(StoreError),
    Io(io::Error),
    RootDifferences(Vec<Vec<String>>),
    UnresolvedSharedState,
    MissingContent(ContentHash, io::Error),
    ChangedDuringReview,
    Authentication(AuthError),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactionReadiness {
    pub frontier: VersionVector,
    pub checkpoint: ContentHash,
    pub snapshot_digest: ContentHash,
    pub event_count: usize,
}

/// Durable evidence for one proposed pruning boundary. Keeping this record
/// does not activate the snapshot or remove any journal entries.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CompactionPlan {
    pub version: u8,
    pub share: [u8; 16],
    pub generation: u64,
    pub owner: PeerId,
    pub frontier: VersionVector,
    pub checkpoint: ContentHash,
    pub snapshot_digest: ContentHash,
    pub journal_tip: i64,
    pub acknowledgements: Vec<Vec<u8>>,
    pub anchor_wire: Vec<u8>,
    pub anchor_peer: PeerId,
    pub prefix_hash_states: Vec<recovery::PrefixHashState>,
    pub seal_wire: Vec<u8>,
}

/// Metadata a lagging peer can inspect before reinitializing. The snapshot
/// describes the sender's shared state; its local protections and file table
/// must never be installed as the receiver's local recovery state.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RejoinBundle {
    pub plan: CompactionPlan,
    pub snapshot: LocalHistorySnapshot,
}

#[derive(Debug, Eq, PartialEq)]
pub struct RejoinPreview {
    pub local_frontier: VersionVector,
    pub baseline_frontier: VersionVector,
    pub local_events_after_baseline: Vec<EventId>,
    pub differing_paths: Vec<Vec<String>>,
    pub local_prefix_verified: bool,
}

#[derive(Debug)]
pub enum RejoinError {
    Proof(CompactionReadinessError),
    Store(StoreError),
    Recovery(RecoveryError),
    Files(io::Error),
    WrongScope,
    UnsafeArchiveDestination,
}

impl CompactionPlan {
    pub const VERSION: u8 = 4;

    fn unsigned_digest(&self) -> Result<ContentHash, StoreError> {
        let mut unsigned = self.clone();
        unsigned.seal_wire.clear();
        Ok(crate::sha256(&encode(&unsigned)?))
    }

    fn verify_seal(
        &self,
        roster: &Roster,
        local_peer: PeerId,
    ) -> Result<(), CompactionReadinessError> {
        if self.owner != local_peer || self.version != Self::VERSION {
            return Err(CompactionReadinessError::ChangedDuringReview);
        }
        let (author, digest) = roster.verify_compaction_plan_digest(&self.seal_wire)
            .map_err(CompactionReadinessError::Authentication)?;
        if author != self.owner
            || digest != self.unsigned_digest().map_err(CompactionReadinessError::Store)?
        {
            return Err(CompactionReadinessError::ChangedDuringReview);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum CompactionReadinessError {
    Authentication(AuthError),
    Files(ReadinessError),
    Store(StoreError),
    Agreement(AgreementError),
    Recovery(RecoveryError),
    MissingSnapshot,
    MissingPlan,
    MissingExternalAnchor,
    AnchorIsLocalPeer,
    ChangedDuringReview,
}

/// Save the exact proofs accepted by a full physical and cryptographic
/// preflight. The host must hold its state lock through this call.
pub fn seal_compaction_plan(
    roster: &Roster,
    store: &mut Store,
    key: &SigningKey,
    root: &Path,
    contents: &BlobStore,
    anchor_wire: &[u8],
    anchor_peer: PeerId,
) -> Result<CompactionPlan, CompactionReadinessError> {
    let ready = verify_compaction_readiness(
        roster, store, key, root, contents, anchor_wire, anchor_peer,
    )?;
    let acknowledgements = store.stored_history_acks()
        .map_err(CompactionReadinessError::Store)?;
    verify_checkpoint_agreement(
        roster, acknowledgements.iter().map(Vec::as_slice),
        &ready.frontier, ready.checkpoint,
    ).map_err(CompactionReadinessError::Agreement)?;
    let plan = CompactionPlan {
        version: CompactionPlan::VERSION,
        share: roster.membership().share,
        generation: roster.membership().generation,
        owner: key.verifying_key().to_bytes(),
        frontier: ready.frontier,
        checkpoint: ready.checkpoint,
        snapshot_digest: ready.snapshot_digest,
        journal_tip: store.journal_tip().map_err(CompactionReadinessError::Store)?,
        acknowledgements,
        anchor_wire: anchor_wire.to_vec(),
        anchor_peer,
        prefix_hash_states: recovery::prefix_hash_states(store, roster)
            .map_err(CompactionReadinessError::Recovery)?,
        seal_wire: Vec::new(),
    };
    let mut plan = plan;
    plan.seal_wire = roster.sign_compaction_plan_digest(
        key, &plan.unsigned_digest().map_err(CompactionReadinessError::Store)?,
    ).map_err(CompactionReadinessError::Authentication)?;
    store.persist_compaction_plan(&plan)
        .map_err(CompactionReadinessError::Store)?;
    Ok(plan)
}

/// Verify a saved proposal against all currently retained history. A changed
/// journal, snapshot, roster, peer proof, or anchor invalidates the proposal.
pub fn verify_sealed_compaction_plan(
    roster: &Roster,
    store: &mut Store,
    local_peer: PeerId,
) -> Result<Option<CompactionPlan>, CompactionReadinessError> {
    let Some(plan) = store.stored_compaction_plan()
        .map_err(CompactionReadinessError::Store)? else { return Ok(None) };
    plan.verify_seal(roster, local_peer)?;
    if plan.share != roster.membership().share
        || plan.generation != roster.membership().generation
        || plan.journal_tip != store.journal_tip().map_err(CompactionReadinessError::Store)?
    {
        return Err(CompactionReadinessError::ChangedDuringReview);
    }
    if plan.anchor_peer == local_peer {
        return Err(CompactionReadinessError::AnchorIsLocalPeer);
    }
    let snapshot = store.load_local_history_snapshot(roster)
        .map_err(CompactionReadinessError::Store)?
        .ok_or(CompactionReadinessError::MissingSnapshot)?;
    if crate::sha256(&encode(&snapshot).map_err(CompactionReadinessError::Store)?)
        != plan.snapshot_digest
        || snapshot.replica.frontier != plan.frontier
    {
        return Err(CompactionReadinessError::ChangedDuringReview);
    }
    store.preview_compact_replay(roster)
        .map_err(CompactionReadinessError::Store)?;
    let (frontier, checkpoint) = local_history_candidate(roster, store)
        .map_err(|error| CompactionReadinessError::Agreement(AgreementError::Candidate(error)))?;
    if frontier != plan.frontier || checkpoint != plan.checkpoint {
        return Err(CompactionReadinessError::ChangedDuringReview);
    }
    verify_checkpoint_agreement(
        roster, plan.acknowledgements.iter().map(Vec::as_slice),
        &plan.frontier, plan.checkpoint,
    ).map_err(CompactionReadinessError::Agreement)?;
    verify_shared_snapshot_agreement(roster, &plan.acknowledgements, &snapshot)
        .map_err(CompactionReadinessError::Agreement)?;
    if store.stored_history_acks().map_err(CompactionReadinessError::Store)?
        != plan.acknowledgements
    {
        return Err(CompactionReadinessError::ChangedDuringReview);
    }
    recovery::verify_anchor_at_frontier(
        roster, store, &plan.anchor_wire, plan.anchor_peer,
    ).map_err(CompactionReadinessError::Recovery)?;
    if recovery::prefix_hash_states(store, roster)
        .map_err(CompactionReadinessError::Recovery)? != plan.prefix_hash_states
    {
        return Err(CompactionReadinessError::ChangedDuringReview);
    }
    Ok(Some(plan))
}

/// Exercise the full database transition on an isolated state directory.
/// The host does not expose this while post-compaction peer catch-up remains
/// incomplete. The caller must serialize state and source-folder edits.
pub(crate) fn prune_verified_history(
    roster: &Roster,
    store: &mut Store,
    key: &SigningKey,
    root: &Path,
    contents: &BlobStore,
    anchor_wire: &[u8],
    anchor_peer: PeerId,
) -> Result<CompactionPlan, CompactionReadinessError> {
    let ready = verify_compaction_readiness(
        roster, store, key, root, contents, anchor_wire, anchor_peer,
    )?;
    let plan = verify_sealed_compaction_plan(
        roster, store, key.verifying_key().to_bytes(),
    )?.ok_or(CompactionReadinessError::MissingPlan)?;
    if plan.anchor_wire != anchor_wire
        || plan.anchor_peer != anchor_peer
        || plan.frontier != ready.frontier
        || plan.checkpoint != ready.checkpoint
        || plan.snapshot_digest != ready.snapshot_digest
    {
        return Err(CompactionReadinessError::ChangedDuringReview);
    }
    store.prune_journal_with_plan(roster, &plan)
        .map_err(CompactionReadinessError::Store)?;
    Ok(plan)
}

/// Validate the cryptographic materials retained after a journal prefix is
/// gone. The complete prefix and anchor digests must have matched before
/// pruning; this check cannot reconstruct those deleted bytes.
pub fn verify_pruned_compaction_proof(
    roster: &Roster,
    plan: &CompactionPlan,
    snapshot: &LocalHistorySnapshot,
    local_peer: PeerId,
    external_anchor_wire: &[u8],
) -> Result<(), CompactionReadinessError> {
    plan.verify_seal(roster, local_peer)?;
    if plan.share != roster.membership().share
        || plan.generation != roster.membership().generation
        || plan.journal_tip < 0
        || plan.anchor_peer == local_peer
        || plan.anchor_wire != external_anchor_wire
        || snapshot.replica.frontier != plan.frontier
        || snapshot.restore_replica(roster).is_err()
        || crate::sha256(&encode(snapshot).map_err(CompactionReadinessError::Store)?)
            != plan.snapshot_digest
    {
        return Err(CompactionReadinessError::ChangedDuringReview);
    }
    verify_checkpoint_agreement(
        roster, plan.acknowledgements.iter().map(Vec::as_slice),
        &plan.frontier, plan.checkpoint,
    ).map_err(CompactionReadinessError::Agreement)?;
    verify_shared_snapshot_agreement(roster, &plan.acknowledgements, snapshot)
        .map_err(CompactionReadinessError::Agreement)?;
    recovery::verify_anchor_frontier_signature(
        roster, external_anchor_wire, plan.anchor_peer, &plan.frontier,
    ).map_err(CompactionReadinessError::Recovery)?;
    recovery::verify_compaction_hash_states(
        roster, &plan.prefix_hash_states, external_anchor_wire, plan.anchor_peer, &plan.frontier,
    ).map_err(CompactionReadinessError::Recovery)?;
    Ok(())
}

/// Authenticate a prospective rejoin baseline without changing the local
/// database or destination. The external anchor must be obtained separately.
pub fn verify_rejoin_bundle(
    roster: &Roster,
    bundle: &RejoinBundle,
    expected_owner: PeerId,
    external_anchor_wire: &[u8],
) -> Result<Replica, CompactionReadinessError> {
    if bundle.plan.owner != expected_owner {
        return Err(CompactionReadinessError::ChangedDuringReview);
    }
    verify_pruned_compaction_proof(
        roster, &bundle.plan, &bundle.snapshot, expected_owner, external_anchor_wire,
    )?;
    bundle.snapshot.restore_replica(roster)
        .map_err(|_| CompactionReadinessError::ChangedDuringReview)
}

/// Build a receiver-owned compact baseline in a new state directory. The
/// sender's local protections and file table are deliberately not inherited.
/// The peer-held owner anchor must match the exact agreed frontier.
pub(crate) fn prepare_local_rejoin_baseline(
    roster: &Roster,
    bundle: &RejoinBundle,
    key: &SigningKey,
    owner_anchor_wire: &[u8],
) -> Result<(CompactionPlan, LocalHistorySnapshot), CompactionReadinessError> {
    let owner = bundle.plan.owner;
    let local_peer = key.verifying_key().to_bytes();
    if local_peer == owner {
        return Err(CompactionReadinessError::AnchorIsLocalPeer);
    }
    let incoming = verify_rejoin_bundle(
        roster, bundle, owner, &bundle.plan.anchor_wire,
    )?;
    recovery::verify_compaction_hash_states(
        roster, &bundle.plan.prefix_hash_states, owner_anchor_wire,
        owner, &bundle.plan.frontier,
    ).map_err(CompactionReadinessError::Recovery)?;
    let snapshot = LocalHistorySnapshot {
        version: LocalHistorySnapshot::VERSION,
        share: roster.membership().share,
        generation: roster.membership().generation,
        replica: ReplicaSnapshot::capture(&incoming),
        protections: Vec::new(),
    };
    let mut plan = CompactionPlan {
        version: CompactionPlan::VERSION,
        share: roster.membership().share,
        generation: roster.membership().generation,
        owner: local_peer,
        frontier: bundle.plan.frontier.clone(),
        checkpoint: bundle.plan.checkpoint,
        snapshot_digest: crate::sha256(&encode(&snapshot).map_err(CompactionReadinessError::Store)?),
        journal_tip: 0,
        acknowledgements: bundle.plan.acknowledgements.clone(),
        anchor_wire: owner_anchor_wire.to_vec(),
        anchor_peer: owner,
        prefix_hash_states: bundle.plan.prefix_hash_states.clone(),
        seal_wire: Vec::new(),
    };
    plan.seal_wire = roster.sign_compaction_plan_digest(
        key, &plan.unsigned_digest().map_err(CompactionReadinessError::Store)?,
    ).map_err(CompactionReadinessError::Authentication)?;
    verify_pruned_compaction_proof(roster, &plan, &snapshot, local_peer, owner_anchor_wire)?;
    Ok((plan, snapshot))
}

/// Inspect a lagging peer before changing its database or files. Every local
/// event beyond the signed baseline and every physical difference is reported
/// for later isolation; a partial old history is never treated as agreement.
pub fn preview_rejoin(
    roster: &Roster,
    store: &mut Store,
    root: &Path,
    bundle: &RejoinBundle,
    expected_owner: PeerId,
    external_anchor_wire: &[u8],
) -> Result<RejoinPreview, RejoinError> {
    if store.membership() != roster.membership() {
        return Err(RejoinError::WrongScope);
    }
    let incoming = verify_rejoin_bundle(roster, bundle, expected_owner, external_anchor_wire)
        .map_err(RejoinError::Proof)?;
    store.refresh().map_err(RejoinError::Store)?;
    let local_frontier = store.replica().clock().clone();
    let baseline_frontier = bundle.plan.frontier.clone();
    let local_prefix_verified = baseline_frontier.iter().all(|(peer, sequence)| {
        local_frontier.get(peer).copied().unwrap_or(0) >= *sequence
    });
    if local_prefix_verified {
        recovery::verify_anchor(roster, store, external_anchor_wire, bundle.plan.anchor_peer)
            .map_err(RejoinError::Recovery)?;
    }
    let local_events_after_baseline = store.event_order().iter().copied()
        .filter(|id| id.sequence > baseline_frontier.get(&id.peer).copied().unwrap_or(0))
        .collect();
    let differing_paths = source_review::candidates(root, &incoming).map_err(RejoinError::Files)?;
    Ok(RejoinPreview {
        local_frontier, baseline_frontier, local_events_after_baseline,
        differing_paths, local_prefix_verified,
    })
}

/// Copy physical differences against the verified incoming baseline to a
/// new archive. The old database, source folder, and signed events stay in
/// place. The host must hold its state lock and prevent concurrent edits.
pub(crate) fn archive_rejoin_source_differences(
    roster: &Roster,
    store: &mut Store,
    root: &Path,
    output: &Path,
    bundle: &RejoinBundle,
    expected_owner: PeerId,
    external_anchor_wire: &[u8],
) -> Result<source_review::SourceArchiveReport, RejoinError> {
    let preview = preview_rejoin(
        roster, store, root, bundle, expected_owner, external_anchor_wire,
    )?;
    let root = std::fs::canonicalize(root).map_err(RejoinError::Files)?;
    let parent = output.parent().ok_or(RejoinError::UnsafeArchiveDestination)?;
    let parent = std::fs::canonicalize(parent).map_err(RejoinError::Files)?;
    let name = output.file_name().ok_or(RejoinError::UnsafeArchiveDestination)?;
    let output = parent.join(name);
    if output.starts_with(&root) || output.exists() {
        return Err(RejoinError::UnsafeArchiveDestination);
    }
    let incoming = bundle.snapshot.restore_replica(roster)
        .map_err(|_| RejoinError::Proof(CompactionReadinessError::ChangedDuringReview))?;
    let origin = source_review::RecoveryOrigin::from_clock(&preview.local_frontier)
        .map_err(RejoinError::Files)?;
    source_review::archive(&root, &incoming, &output, Some(origin))
        .map_err(RejoinError::Files)?;
    source_review::verify_archive(&output).map_err(RejoinError::Files)
}

/// Read-only preflight for a future compact journal activation. Even a ready
/// result does not remove events or activate a compact baseline. The host must
/// serialize local state and physical root edits throughout this call.
pub fn verify_compaction_readiness(
    roster: &Roster,
    store: &mut Store,
    key: &SigningKey,
    root: &Path,
    contents: &BlobStore,
    anchor_wire: &[u8],
    anchor_peer: PeerId,
) -> Result<CompactionReadiness, CompactionReadinessError> {
    if anchor_peer == key.verifying_key().to_bytes() {
        return Err(CompactionReadinessError::AnchorIsLocalPeer);
    }
    store.verify_event_witness().map_err(CompactionReadinessError::Store)?;
    let local_wire = sign_reconciled_history_ack(roster, store, key, root, contents)
        .map_err(CompactionReadinessError::Files)?;
    let local = roster.verify_history_ack(&local_wire)
        .map_err(|error| CompactionReadinessError::Files(ReadinessError::Authentication(error)))?;
    let snapshot = store.load_local_history_snapshot(roster)
        .map_err(CompactionReadinessError::Store)?
        .ok_or(CompactionReadinessError::MissingSnapshot)?;
    store.preview_compact_replay(roster)
        .map_err(CompactionReadinessError::Store)?;
    if snapshot.restore_replica(roster)
        .map_err(|_| CompactionReadinessError::ChangedDuringReview)?
        .clock() != &local.frontier
        || shared_snapshot_digest_from_snapshot(roster, &snapshot)
            .map_err(CompactionReadinessError::Store)? != local.shared_snapshot_digest
    {
        return Err(CompactionReadinessError::ChangedDuringReview);
    }
    verify_stored_history_agreement(roster, store)
        .map_err(CompactionReadinessError::Agreement)?;
    recovery::verify_anchor_at_frontier(roster, store, anchor_wire, anchor_peer)
        .map_err(CompactionReadinessError::Recovery)?;
    if sign_reconciled_history_ack(roster, store, key, root, contents)
        .map_err(CompactionReadinessError::Files)? != local_wire
    {
        return Err(CompactionReadinessError::ChangedDuringReview);
    }
    let snapshot_digest = crate::sha256(&encode(&snapshot).map_err(CompactionReadinessError::Store)?);
    Ok(CompactionReadiness {
        frontier: local.frontier,
        checkpoint: local.checkpoint,
        snapshot_digest,
        event_count: store.event_order().len(),
    })
}

/// Sign only after the physical root matches every unambiguous shared head
/// and all live, applied, or protected bodies are verified in the local cache.
/// The host must still hold its state lock and check its recovery-review gate.
pub fn sign_reconciled_history_ack(
    roster: &Roster,
    store: &mut Store,
    key: &SigningKey,
    root: &Path,
    contents: &BlobStore,
) -> Result<Vec<u8>, ReadinessError> {
    let candidate = local_history_candidate(roster, store).map_err(ReadinessError::Candidate)?;
    let projection = Projection::new(store.replica());
    for object in store.replica().objects() {
        if store.replica().has_conflict(object) {
            return Err(ReadinessError::UnresolvedSharedState);
        }
        if store.replica().heads(object).next().is_some_and(|head| head.change.entry().is_some())
            && projection.path(object).is_err()
        {
            return Err(ReadinessError::UnresolvedSharedState);
        }
    }
    let differences =
        source_review::candidates(root, store.replica()).map_err(ReadinessError::Io)?;
    if !differences.is_empty() {
        return Err(ReadinessError::RootDifferences(differences));
    }
    let retained = store
        .retained_recovery_contents()
        .map_err(ReadinessError::Store)?;
    for hash in retained {
        let file = contents
            .open_candidate(hash)
            .map_err(|error| ReadinessError::MissingContent(hash, error))?;
        let metadata = file
            .metadata()
            .map_err(|error| ReadinessError::MissingContent(hash, error))?;
        if !metadata.is_file() {
            return Err(ReadinessError::MissingContent(
                hash,
                io::Error::new(io::ErrorKind::InvalidData, "content is not a file"),
            ));
        }
        drop(file);
        contents
            .open_verified(Blob {
                hash,
                length: metadata.len(),
            })
            .map_err(|error| ReadinessError::MissingContent(hash, error))?;
    }
    let differences = source_review::candidates(root, store.replica()).map_err(ReadinessError::Io)?;
    if !differences.is_empty() {
        return Err(ReadinessError::RootDifferences(differences));
    }
    if local_history_candidate(roster, store).map_err(ReadinessError::Candidate)? != candidate {
        return Err(ReadinessError::ChangedDuringReview);
    }
    let (frontier, checkpoint) = candidate;
    let acknowledgement = HistoryAcknowledgement {
        version: ACK_VERSION,
        share: roster.membership().share,
        generation: roster.membership().generation,
        peer: key.verifying_key().to_bytes(),
        frontier,
        checkpoint,
        shared_snapshot_digest: shared_snapshot_digest(store.replica())
            .map_err(ReadinessError::Store)?,
    };
    roster
        .sign_history_ack(key, &acknowledgement)
        .map_err(ReadinessError::Authentication)
}

/// Hash the complete signed history at one durable local frontier. Equal
/// frontiers with different event bytes produce different candidates. This
/// deliberately refuses inherited history until compact checkpoints have a
/// canonical digest of their own. The caller must still reconcile local
/// filesystem edits before signing the returned candidate.
pub fn local_history_candidate(
    roster: &Roster,
    store: &mut Store,
) -> Result<(VersionVector, ContentHash), CandidateError> {
    if store.membership() != roster.membership() {
        return Err(CandidateError::WrongScope);
    }
    store.refresh()?;
    if store.baseline_frontier().is_some() {
        return Err(CandidateError::InheritedHistory);
    }
    if !store
        .pending_files()
        .map_err(|_| CandidateError::PendingFileOperations)?
        .is_empty()
    {
        return Err(CandidateError::PendingFileOperations);
    }
    let frontier = store.replica().clock().clone();
    let mut ids = store.event_order().to_vec();
    ids.sort_unstable();
    let mut hash = Sha256::new();
    hash.update(CANDIDATE_DOMAIN);
    hash.update(roster.membership().share);
    hash.update(roster.membership().generation.to_be_bytes());
    hash.update((ids.len() as u64).to_be_bytes());
    for id in ids {
        let wire = store
            .signed_event(id)
            .ok_or(CandidateError::UnsignedEvent)?;
        if roster.verify_event(wire).ok().as_ref() != store.replica().get(id) {
            return Err(CandidateError::InvalidSignedEvent);
        }
        hash.update(id.peer);
        hash.update(id.sequence.to_be_bytes());
        hash.update((wire.len() as u64).to_be_bytes());
        hash.update(wire);
    }
    let snapshot = ReplicaSnapshot::capture(store.replica());
    let snapshot_bytes = encode(&snapshot)?;
    hash.update((snapshot_bytes.len() as u64).to_be_bytes());
    hash.update(&snapshot_bytes);
    Ok((frontier, hash.finalize().into()))
}

/// Issue an acknowledgement for the locally verified candidate. The host
/// must first durably reconcile its source and target files; this function
/// checks the event history and pending file intents, not external files.
pub fn sign_local_history_ack(
    roster: &Roster,
    store: &mut Store,
    key: &SigningKey,
) -> Result<Vec<u8>, CandidateError> {
    let (frontier, checkpoint) = local_history_candidate(roster, store)?;
    let acknowledgement = HistoryAcknowledgement {
        version: ACK_VERSION,
        share: roster.membership().share,
        generation: roster.membership().generation,
        peer: key.verifying_key().to_bytes(),
        frontier,
        checkpoint,
        shared_snapshot_digest: shared_snapshot_digest(store.replica())?,
    };
    Ok(roster.sign_history_ack(key, &acknowledgement)?)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HistoryAcknowledgement {
    pub version: u8,
    pub share: [u8; 16],
    pub generation: u64,
    pub peer: PeerId,
    pub frontier: VersionVector,
    pub checkpoint: ContentHash,
    pub shared_snapshot_digest: ContentHash,
}

impl HistoryAcknowledgement {
    pub fn valid_for(&self, share: [u8; 16], generation: u64, peer: PeerId) -> bool {
        self.version == ACK_VERSION
            && self.share == share
            && self.generation == generation
            && self.peer == peer
            && self.frontier.len() <= MAX_ACK_PEERS
            && self.frontier.values().all(|&sequence| sequence != 0)
    }

    pub fn matches_candidate(&self, frontier: &VersionVector, checkpoint: ContentHash) -> bool {
        &self.frontier == frontier && self.checkpoint == checkpoint
    }
}

fn shared_snapshot_digest(replica: &Replica) -> Result<ContentHash, StoreError> {
    Ok(crate::sha256(&encode(&ReplicaSnapshot::capture(replica))?))
}

fn shared_snapshot_digest_from_snapshot(
    roster: &Roster,
    snapshot: &LocalHistorySnapshot,
) -> Result<ContentHash, StoreError> {
    let replica = snapshot.restore_replica(roster)
        .map_err(|_| StoreError::InvalidCompactionPlan)?;
    shared_snapshot_digest(&replica)
}

fn verify_shared_snapshot_agreement(
    roster: &Roster,
    wires: &[Vec<u8>],
    snapshot: &LocalHistorySnapshot,
) -> Result<(), AgreementError> {
    let digest = shared_snapshot_digest_from_snapshot(roster, snapshot)
        .map_err(AgreementError::Store)?;
    for wire in wires {
        let ack = roster.verify_history_ack(wire)
            .map_err(AgreementError::Authentication)?;
        if ack.shared_snapshot_digest != digest {
            return Err(AgreementError::WrongCandidate);
        }
    }
    Ok(())
}

#[derive(Debug)]
pub enum AgreementError {
    Authentication(AuthError),
    Candidate(CandidateError),
    Store(StoreError),
    WrongCandidate,
    DuplicatePeer,
    MissingPeer,
}

/// Accept a peer's signed confirmation only when the local signed history is
/// exactly the same candidate. This stores proof, not permission to prune.
pub fn receive_history_ack(
    roster: &Roster,
    store: &mut Store,
    wire: &[u8],
) -> Result<(), AgreementError> {
    let acknowledgement = roster
        .verify_history_ack(wire)
        .map_err(AgreementError::Authentication)?;
    let (frontier, checkpoint) =
        local_history_candidate(roster, store).map_err(AgreementError::Candidate)?;
    if !acknowledgement.matches_candidate(&frontier, checkpoint)
        || acknowledgement.shared_snapshot_digest != shared_snapshot_digest(store.replica())
            .map_err(AgreementError::Store)?
    {
        return Err(AgreementError::WrongCandidate);
    }
    store
        .persist_history_ack(acknowledgement.peer, &frontier, wire)
        .map_err(AgreementError::Store)
}

/// Recheck every stored proof against the current local history and roster.
/// A missing peer or a newer local event makes the agreement incomplete.
pub fn verify_stored_history_agreement(
    roster: &Roster,
    store: &mut Store,
) -> Result<(), AgreementError> {
    let (frontier, checkpoint) =
        local_history_candidate(roster, store).map_err(AgreementError::Candidate)?;
    let wires = store.stored_history_acks().map_err(AgreementError::Store)?;
    verify_checkpoint_agreement(
        roster,
        wires.iter().map(Vec::as_slice),
        &frontier,
        checkpoint,
    )?;
    let digest = shared_snapshot_digest(store.replica()).map_err(AgreementError::Store)?;
    for wire in wires {
        if roster.verify_history_ack(&wire)
            .map_err(AgreementError::Authentication)?.shared_snapshot_digest != digest
        {
            return Err(AgreementError::WrongCandidate);
        }
    }
    Ok(())
}

/// Require one matching signature from every member in the current roster.
/// The caller must separately prove each peer completed local reconciliation.
pub fn verify_checkpoint_agreement<'a>(
    roster: &Roster,
    wires: impl IntoIterator<Item = &'a [u8]>,
    frontier: &VersionVector,
    checkpoint: ContentHash,
) -> Result<(), AgreementError> {
    let mut confirmed = BTreeSet::new();
    let mut shared_digest = None;
    for wire in wires {
        let acknowledgement = roster
            .verify_history_ack(wire)
            .map_err(AgreementError::Authentication)?;
        if !acknowledgement.matches_candidate(frontier, checkpoint) {
            return Err(AgreementError::WrongCandidate);
        }
        if shared_digest.is_some_and(|digest| digest != acknowledgement.shared_snapshot_digest) {
            return Err(AgreementError::WrongCandidate);
        }
        shared_digest = Some(acknowledgement.shared_snapshot_digest);
        if !confirmed.insert(acknowledgement.peer) {
            return Err(AgreementError::DuplicatePeer);
        }
    }
    if confirmed != roster.membership().members {
        return Err(AgreementError::MissingPeer);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read, Write};
    use crate::archive::ArchivedFile;
    use crate::auth::{AuthError, PeerSigningKey, Role, Roster};
    use crate::blob::Blob;
    use crate::catchup::{outgoing_page, receive_page, CatchupError};
    use crate::materialize::AppliedFile;
    use crate::replica::{Apply, Change, Entry, EntryKind, Event, EventId};
    use crate::retention::Confirmation;
    use crate::store::Store;

    struct SplitStream {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for SplitStream {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> { self.input.read(bytes) }
    }

    impl Write for SplitStream {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { self.output.write(bytes) }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }

    #[test]
    fn compact_trial_restarts_and_applies_new_signed_events_without_pruning() {
        let writer = PeerSigningKey::from_bytes(&[201; 32]);
        let peer = writer.verifying_key().to_bytes();
        let roster = Roster::new([202; 16], 1, [(peer, Role::Writer)].into());
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("sync.db");
        let pruned_path = folder.path().join("pruned-trial.db");
        let first = Event {
            id: EventId { peer, sequence: 1 },
            context: VersionVector::new(),
            object: [203; 16],
            change: Change::Create(Entry {
                parent: None,
                name: "song.tja".into(),
                kind: EntryKind::File([204; 32]),
            }),
        };
        let digest = {
            let mut store = Store::open(&path, roster.membership().clone()).unwrap();
            roster.receive(&mut store, &roster.sign_event(&writer, &first).unwrap()).unwrap();
            store.save_local_history_snapshot(&roster).unwrap()
        };
        std::fs::copy(&path, &pruned_path).unwrap();
        rusqlite::Connection::open(&pruned_path).unwrap()
            .execute("DELETE FROM journal WHERE position <= 1", []).unwrap();
        assert!(Store::open(&pruned_path, roster.membership().clone()).is_err());
        assert!(Store::open_pruned_trial(
            &pruned_path, &roster, [0; 32], [(peer, 1)].into(),
        ).is_err());
        assert!(Store::open_pruned_trial(
            &pruned_path, &roster, digest, [(peer, 2)].into(),
        ).is_err());
        assert!(Store::open_pruned_trial(
            &path, &roster, digest, [(peer, 1)].into(),
        ).is_err());
        let mut pruned = Store::open_pruned_trial(
            &pruned_path, &roster, digest, [(peer, 1)].into(),
        ).unwrap();
        let mut trial = Store::open_compact_trial(&path, &roster).unwrap();
        assert_eq!(trial.baseline_frontier().cloned(), Some([(peer, 1)].into()));
        assert!(trial.signed_event(first.id).is_none());
        let second = Event {
            id: EventId { peer, sequence: 2 },
            context: [(peer, 1)].into(),
            object: first.object,
            change: Change::Revise {
                base: first.id,
                entry: Some(Entry {
                    parent: None,
                    name: "renamed.tja".into(),
                    kind: EntryKind::File([205; 32]),
                }),
            },
        };
        roster.receive(&mut trial, &roster.sign_event(&writer, &second).unwrap()).unwrap();
        roster.receive(&mut pruned, &roster.sign_event(&writer, &second).unwrap()).unwrap();
        assert_eq!(
            crate::projection::Projection::new(trial.replica()).path(first.object).unwrap(),
            vec!["renamed.tja"]
        );
        drop(trial);
        drop(pruned);
        let full = Store::open(&path, roster.membership().clone()).unwrap();
        assert!(full.signed_event(first.id).is_some());
        assert_eq!(full.replica().get(second.id), Some(&second));
        let trial = Store::open_compact_trial(&path, &roster).unwrap();
        assert_eq!(ReplicaSnapshot::capture(trial.replica()), ReplicaSnapshot::capture(full.replica()));
        assert_eq!(trial.protections().collect::<Vec<_>>(), full.protections().collect::<Vec<_>>());
        let pruned = Store::open_pruned_trial(
            &pruned_path, &roster, digest, [(peer, 1)].into(),
        ).unwrap();
        assert_eq!(ReplicaSnapshot::capture(pruned.replica()), ReplicaSnapshot::capture(full.replica()));
        assert_eq!(pruned.protections().collect::<Vec<_>>(), full.protections().collect::<Vec<_>>());
    }

    #[test]
    fn compaction_preflight_requires_snapshot_every_peer_and_current_external_anchor() {
        let writer = PeerSigningKey::from_bytes(&[131; 32]);
        let reader = PeerSigningKey::from_bytes(&[132; 32]);
        let writer_id = writer.verifying_key().to_bytes();
        let reader_id = reader.verifying_key().to_bytes();
        let roster = Roster::new(
            [133; 16],
            1,
            [(writer_id, Role::Writer), (reader_id, Role::Reader)].into(),
        );
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path().join("source");
        std::fs::create_dir(&root).unwrap();
        let bytes = b"verified chart";
        std::fs::write(root.join("song.tja"), bytes).unwrap();
        let contents = BlobStore::open(folder.path().join("files")).unwrap();
        contents.put(Blob { hash: crate::sha256(bytes), length: bytes.len() as u64 }, &bytes[..])
            .unwrap();
        let mut first = Store::open(folder.path().join("first.db"), roster.membership().clone()).unwrap();
        let mut second = Store::open(folder.path().join("second.db"), roster.membership().clone()).unwrap();
        let stale_anchor = recovery::sign_anchor(&roster, &mut second, &reader).unwrap();
        let stale_owner_anchor = recovery::sign_anchor(&roster, &mut first, &writer).unwrap();
        let event = Event {
            id: EventId { peer: writer_id, sequence: 1 },
            context: VersionVector::new(),
            object: [134; 16],
            change: Change::Create(Entry {
                parent: None,
                name: "song.tja".into(),
                kind: EntryKind::File(crate::sha256(bytes)),
            }),
        };
        let wire = roster.sign_event(&writer, &event).unwrap();
        for store in [&mut first, &mut second] {
            roster.receive(store, &wire).unwrap();
        }
        let witnesses = folder.path().join("witnesses");
        first.enable_event_witness(&witnesses).unwrap();
        let current_anchor = recovery::sign_anchor(&roster, &mut second, &reader).unwrap();
        let writer_ack = sign_reconciled_history_ack(&roster, &mut first, &writer, &root, &contents).unwrap();
        receive_history_ack(&roster, &mut first, &writer_ack).unwrap();
        let reader_ack = sign_reconciled_history_ack(&roster, &mut second, &reader, &root, &contents).unwrap();

        assert!(matches!(
            verify_compaction_readiness(&roster, &mut first, &writer, &root, &contents, &current_anchor, reader_id),
            Err(CompactionReadinessError::MissingSnapshot)
        ));
        first.save_local_history_snapshot(&roster).unwrap();
        assert!(matches!(
            verify_compaction_readiness(&roster, &mut first, &writer, &root, &contents, &current_anchor, reader_id),
            Err(CompactionReadinessError::Agreement(AgreementError::MissingPeer))
        ));
        receive_history_ack(&roster, &mut first, &reader_ack).unwrap();
        assert!(matches!(
            verify_compaction_readiness(&roster, &mut first, &writer, &root, &contents, &stale_anchor, reader_id),
            Err(CompactionReadinessError::Recovery(RecoveryError::AnchorNotAtFrontier))
        ));
        assert!(matches!(
            verify_compaction_readiness(&roster, &mut first, &writer, &root, &contents, &current_anchor, writer_id),
            Err(CompactionReadinessError::AnchorIsLocalPeer)
        ));
        let ready = verify_compaction_readiness(
            &roster, &mut first, &writer, &root, &contents, &current_anchor, reader_id,
        ).unwrap();
        assert_eq!(ready.frontier[&writer_id], 1);
        assert_eq!(ready.event_count, 1);
        assert!(verify_sealed_compaction_plan(&roster, &mut first, writer_id).unwrap().is_none());
        let plan = seal_compaction_plan(
            &roster, &mut first, &writer, &root, &contents, &current_anchor, reader_id,
        ).unwrap();
        assert_eq!(plan.acknowledgements.len(), 2);
        let atomic_path = folder.path().join("atomic-prune.db");
        std::fs::copy(folder.path().join("first.db"), &atomic_path).unwrap();
        let atomic_witnesses = folder.path().join("atomic-witnesses");
        std::fs::create_dir(&atomic_witnesses).unwrap();
        for entry in std::fs::read_dir(&witnesses).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|extension| extension == "witness") {
                std::fs::copy(&path, atomic_witnesses.join(path.file_name().unwrap())).unwrap();
            }
        }
        let mut atomic = Store::open(&atomic_path, roster.membership().clone()).unwrap();
        atomic.enable_event_witness(&atomic_witnesses).unwrap();
        atomic.connection.execute_batch(
            "CREATE TRIGGER reject_prune BEFORE DELETE ON journal
             BEGIN SELECT RAISE(ABORT, 'simulated interruption'); END;",
        ).unwrap();
        assert!(matches!(
            prune_verified_history(
                &roster, &mut atomic, &writer, &root, &contents, &current_anchor, reader_id,
            ),
            Err(CompactionReadinessError::Store(StoreError::Sql(_)))
        ));
        assert_eq!(atomic.event_order(), &[event.id]);
        assert!(Store::open(&atomic_path, roster.membership().clone()).is_ok());
        atomic.connection.execute_batch("DROP TRIGGER reject_prune").unwrap();
        assert_eq!(
            prune_verified_history(
                &roster, &mut atomic, &writer, &root, &contents, &current_anchor, reader_id,
            ).unwrap(),
            plan,
        );
        assert!(atomic.event_order().is_empty());
        atomic.verify_event_witness().unwrap();
        recovery::verify_anchor(&roster, &mut atomic, &current_anchor, reader_id).unwrap();
        assert!(Store::open(&atomic_path, roster.membership().clone()).is_err());
        drop(atomic);
        let mut atomic = Store::open_pruned_verified(
            &atomic_path, &roster, writer_id, &current_anchor,
        ).unwrap();
        atomic.enable_event_witness(&atomic_witnesses).unwrap();
        atomic.verify_event_witness().unwrap();
        assert_eq!(ReplicaSnapshot::capture(atomic.replica()), ReplicaSnapshot::capture(first.replica()));
        drop(atomic);
        let host_state_root = folder.path().join("host-state");
        let host_generation = host_state_root.join("generation");
        std::fs::create_dir_all(&host_generation).unwrap();
        std::fs::copy(&atomic_path, host_generation.join("sync.db")).unwrap();
        std::fs::write(folder.path().join("anchor.bin"), &current_anchor).unwrap();
        let anchor = crate::host::RecoveryAnchorConfig {
            file: "anchor.bin".into(),
            peer: reader_id.iter().map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        };
        assert!(crate::host::open_host_store(
            &host_generation, &contents, &roster, folder.path(), None, None,
        ).is_err());
        let (mut host_store, generation_digest) = crate::host::open_host_store(
            &host_generation, &contents, &roster, folder.path(), None,
            Some((&anchor, writer_id, &host_state_root)),
        ).unwrap();
        assert!(generation_digest.is_none());
        host_store.enable_event_witness(&atomic_witnesses).unwrap();
        recovery::verify_anchor(&roster, &mut host_store, &current_anchor, reader_id).unwrap();
        assert_eq!(ReplicaSnapshot::capture(host_store.replica()), ReplicaSnapshot::capture(first.replica()));
        drop(host_store);
        std::fs::write(folder.path().join("anchor.bin"), &stale_anchor).unwrap();
        assert!(crate::host::open_host_store(
            &host_generation, &contents, &roster, folder.path(), None,
            Some((&anchor, writer_id, &host_state_root)),
        ).is_err());
        std::fs::write(folder.path().join("anchor.bin"), &current_anchor).unwrap();
        std::fs::write(host_state_root.join("inside-anchor.bin"), &current_anchor).unwrap();
        let inside_anchor = crate::host::RecoveryAnchorConfig {
            file: "host-state/inside-anchor.bin".into(),
            peer: anchor.peer.clone(),
        };
        assert!(crate::host::open_host_store(
            &host_generation, &contents, &roster, folder.path(), None,
            Some((&inside_anchor, writer_id, &host_state_root)),
        ).is_err());
        let pruned_path = folder.path().join("pruned-with-proof.db");
        std::fs::copy(folder.path().join("first.db"), &pruned_path).unwrap();
        rusqlite::Connection::open(&pruned_path).unwrap().execute(
            "DELETE FROM journal WHERE position <= ?1", [plan.journal_tip],
        ).unwrap();
        assert!(Store::open_pruned_verified(
            &pruned_path, &roster, writer_id, &stale_anchor,
        ).is_err());
        assert!(Store::open_pruned_verified(
            &pruned_path, &roster, reader_id, &current_anchor,
        ).is_err());
        let mut pruned = Store::open_pruned_verified(
            &pruned_path, &roster, writer_id, &current_anchor,
        ).unwrap();
        assert!(matches!(first.export_rejoin_bundle(), Err(StoreError::InvalidCompactionPlan)));
        let bundle = pruned.export_rejoin_bundle().unwrap();
        let restored = verify_rejoin_bundle(&roster, &bundle, writer_id, &current_anchor).unwrap();
        assert_eq!(ReplicaSnapshot::capture(&restored), ReplicaSnapshot::capture(first.replica()));
        let owner_anchor = recovery::sign_anchor(&roster, &mut first, &writer).unwrap();
        assert!(prepare_local_rejoin_baseline(
            &roster, &bundle, &reader, &stale_owner_anchor,
        ).is_err());
        let (local_plan, local_snapshot) = prepare_local_rejoin_baseline(
            &roster, &bundle, &reader, &owner_anchor,
        ).unwrap();
        assert!(local_snapshot.protections.is_empty());
        let staged_path = folder.path().join("staged-rejoin.db");
        Store::stage_rejoin_database(
            &staged_path, &roster, &local_plan, &local_snapshot,
            reader_id, &owner_anchor,
        ).unwrap();
        assert!(Store::stage_rejoin_database(
            &staged_path, &roster, &local_plan, &local_snapshot,
            reader_id, &owner_anchor,
        ).is_err());
        let staged = Store::open_pruned_verified(
            &staged_path, &roster, reader_id, &owner_anchor,
        ).unwrap();
        assert_eq!(ReplicaSnapshot::capture(staged.replica()), ReplicaSnapshot::capture(first.replica()));
        assert_eq!(staged.protections().count(), 0);
        let file_hash = crate::sha256(bytes);
        assert!(pruned.has_signed_content(file_hash));
        assert_eq!(staged.authenticated_file_hash(event.id), Some(file_hash));
        let request = [b"P2P1".as_slice(), &[3], &32_u32.to_be_bytes(), file_hash.as_slice()].concat();
        let mut server_stream = SplitStream { input: Cursor::new(request.clone()), output: Vec::new() };
        crate::wire::ShareSession::default().serve_next(
            &mut server_stream, &mut pruned, &contents, &roster,
        ).unwrap();
        let mut client_stream = SplitStream { input: Cursor::new(server_stream.output), output: Vec::new() };
        assert_eq!(crate::wire::pull_manifest(&mut client_stream, &staged, event.id)
            .unwrap().file().hash, file_hash);
        assert_eq!(client_stream.output, request);
        let mut forged = bundle.clone();
        for event in forged.snapshot.replica.heads.iter_mut()
            .chain(forged.snapshot.replica.anchors.iter_mut())
        {
            if let Change::Create(entry) = &mut event.change {
                entry.kind = EntryKind::File([222; 32]);
            }
        }
        forged.plan.snapshot_digest = crate::sha256(&encode(&forged.snapshot).unwrap());
        forged.plan.seal_wire = roster.sign_compaction_plan_digest(
            &writer, &forged.plan.unsigned_digest().unwrap(),
        ).unwrap();
        assert!(matches!(
            verify_rejoin_bundle(&roster, &forged, writer_id, &current_anchor),
            Err(CompactionReadinessError::Agreement(AgreementError::WrongCandidate))
        ));
        let ready_preview = preview_rejoin(
            &roster, &mut second, &root, &bundle, writer_id, &current_anchor,
        ).unwrap();
        assert!(ready_preview.local_prefix_verified);
        assert!(ready_preview.local_events_after_baseline.is_empty());
        assert!(ready_preview.differing_paths.is_empty());
        let mut empty_peer = Store::open(
            folder.path().join("empty-peer.db"), roster.membership().clone(),
        ).unwrap();
        let behind_preview = preview_rejoin(
            &roster, &mut empty_peer, &root, &bundle, writer_id, &current_anchor,
        ).unwrap();
        assert!(!behind_preview.local_prefix_verified);
        std::fs::write(root.join("offline.tja"), b"local unsent edit").unwrap();
        let changed_preview = preview_rejoin(
            &roster, &mut second, &root, &bundle, writer_id, &current_anchor,
        ).unwrap();
        assert_eq!(changed_preview.differing_paths, vec![vec!["offline.tja".to_string()]]);
        assert!(matches!(
            archive_rejoin_source_differences(
                &roster, &mut second, &root, &root.join("inside-archive"),
                &bundle, writer_id, &current_anchor,
            ),
            Err(RejoinError::UnsafeArchiveDestination)
        ));
        let archive_path = folder.path().join("rejoin-source-archive");
        let archive = archive_rejoin_source_differences(
            &roster, &mut second, &root, &archive_path,
            &bundle, writer_id, &current_anchor,
        ).unwrap();
        assert_eq!(archive.files.len(), 1);
        assert_eq!(archive.files[0].path, vec!["offline.tja".to_string()]);
        assert_eq!(std::fs::read(archive_path.join("source/offline.tja")).unwrap(), b"local unsent edit");
        let outside = tempfile::tempdir().unwrap();
        let state_archive_path = outside.path().join("old-state");
        let unsafe_state_archive = folder.path().join("inside-state");
        assert!(matches!(
            crate::rejoin::archive_old_state(
                &roster, &mut first, &root, folder.path(), &folder.path().join("files"),
                &unsafe_state_archive, &bundle, writer_id, &current_anchor,
            ),
            Err(crate::rejoin::RejoinStateArchiveError::UnsafeDestination)
        ));
        assert!(!unsafe_state_archive.exists());
        let original_db = std::fs::read(folder.path().join("first.db")).unwrap();
        let state_archive = crate::rejoin::archive_old_state(
            &roster, &mut first, &root, folder.path(), &folder.path().join("files"),
            &state_archive_path, &bundle, writer_id, &current_anchor,
        ).unwrap();
        assert_eq!(state_archive.blobs.len(), 1);
        assert!(!state_archive.witnesses.is_empty());
        assert_eq!(state_archive.local_frontier.len(), bundle.plan.frontier.len());
        assert_eq!(std::fs::read(folder.path().join("first.db")).unwrap(), original_db);
        assert!(contents.open_verified(Blob {
            hash: crate::sha256(bytes), length: bytes.len() as u64,
        }).is_ok());
        assert_eq!(std::fs::read(state_archive_path.join("source-differences/source/offline.tja")).unwrap(), b"local unsent edit");
        assert_eq!(std::fs::read(state_archive_path.join("source-all/source/song.tja")).unwrap(), bytes);
        assert_eq!(std::fs::read(state_archive_path.join("source-all/source/offline.tja")).unwrap(), b"local unsent edit");
        assert_eq!(
            crate::rejoin::verify_old_state_archive(
                &roster, &state_archive_path, writer_id, &current_anchor,
            ).unwrap(), state_archive,
        );
        std::fs::write(state_archive_path.join("source-all/source/song.tja"), b"changed archive").unwrap();
        assert!(crate::rejoin::verify_old_state_archive(
            &roster, &state_archive_path, writer_id, &current_anchor,
        ).is_err());
        std::fs::write(state_archive_path.join("source-all/source/song.tja"), bytes).unwrap();
        let saved_blob = std::fs::read_dir(state_archive_path.join("files"))
            .unwrap().next().unwrap().unwrap().path();
        let original_saved_blob = std::fs::read(&saved_blob).unwrap();
        std::fs::write(&saved_blob, b"corrupted blob").unwrap();
        assert!(crate::rejoin::verify_old_state_archive(
            &roster, &state_archive_path, writer_id, &current_anchor,
        ).is_err());
        std::fs::write(&saved_blob, original_saved_blob).unwrap();
        let saved_db = std::fs::read(state_archive_path.join("old-sync.db")).unwrap();
        std::fs::write(state_archive_path.join("old-sync.db"), b"corrupted database").unwrap();
        assert!(crate::rejoin::verify_old_state_archive(
            &roster, &state_archive_path, writer_id, &current_anchor,
        ).is_err());
        std::fs::write(state_archive_path.join("old-sync.db"), saved_db).unwrap();
        let saved_witness = std::fs::read_dir(state_archive_path.join("witness"))
            .unwrap().filter_map(|entry| entry.ok())
            .find(|entry| entry.path().extension().is_some_and(|extension| extension == "witness"))
            .unwrap().path();
        std::fs::write(&saved_witness, b"corrupted witness").unwrap();
        assert!(crate::rejoin::verify_old_state_archive(
            &roster, &state_archive_path, writer_id, &current_anchor,
        ).is_err());
        assert!(archive_rejoin_source_differences(
            &roster, &mut second, &root, &archive_path,
            &bundle, writer_id, &current_anchor,
        ).is_err());
        std::fs::remove_file(root.join("offline.tja")).unwrap();
        assert_eq!(std::fs::read(archive_path.join("source/offline.tja")).unwrap(), b"local unsent edit");
        let mut diverged_prefix = Store::open(
            folder.path().join("diverged-prefix.db"), roster.membership().clone(),
        ).unwrap();
        let mut changed_first = event.clone();
        changed_first.object = [141; 16];
        roster.receive(&mut diverged_prefix, &roster.sign_event(&writer, &changed_first).unwrap()).unwrap();
        assert!(matches!(
            preview_rejoin(&roster, &mut diverged_prefix, &root, &bundle, writer_id, &current_anchor),
            Err(RejoinError::Recovery(RecoveryError::Diverged(_)))
        ));
        let owner_anchor = recovery::sign_anchor(&roster, &mut first, &writer).unwrap();
        let request = [b"P2P1".as_slice(), &[23], &0_u32.to_be_bytes()].concat();
        let mut server_stream = SplitStream { input: Cursor::new(request.clone()), output: Vec::new() };
        assert_eq!(
            crate::wire::ShareSession::default().serve_next(
                &mut server_stream, &mut pruned, &contents, &roster,
            ).unwrap(),
            crate::wire::SessionProgress::Continue,
        );
        let response = server_stream.output;
        let mut client_stream = SplitStream {
            input: Cursor::new(response.clone()), output: Vec::new(),
        };
        assert_eq!(
            crate::wire::pull_rejoin_bundle(
                &mut client_stream, &roster, writer_id, &owner_anchor,
            ).unwrap(), bundle,
        );
        assert_eq!(client_stream.output, request);
        let mut stale_stream = SplitStream { input: Cursor::new(response), output: Vec::new() };
        assert!(crate::wire::pull_rejoin_bundle(
            &mut stale_stream, &roster, writer_id, &stale_owner_anchor,
        ).is_err());
        let mut unavailable_stream = SplitStream { input: Cursor::new(request), output: Vec::new() };
        crate::wire::ShareSession::default().serve_next(
            &mut unavailable_stream, &mut first, &contents, &roster,
        ).unwrap();
        assert_eq!(&unavailable_stream.output[..], &[b'P', b'2', b'P', b'1', 25, 0, 0, 0, 0]);
        let mut unavailable_client = SplitStream {
            input: Cursor::new(unavailable_stream.output), output: Vec::new(),
        };
        assert!(matches!(
            crate::wire::pull_rejoin_bundle(
                &mut unavailable_client, &roster, writer_id, &owner_anchor,
            ),
            Err(crate::wire::WireError::UnavailableBaseline)
        ));
        assert!(verify_rejoin_bundle(&roster, &bundle, reader_id, &current_anchor).is_err());
        assert!(verify_rejoin_bundle(&roster, &bundle, writer_id, &stale_anchor).is_err());
        let mut altered_bundle = bundle.clone();
        altered_bundle.snapshot.replica.heads[0].object = [140; 16];
        assert!(verify_rejoin_bundle(&roster, &altered_bundle, writer_id, &current_anchor).is_err());
        assert_eq!(ReplicaSnapshot::capture(pruned.replica()), ReplicaSnapshot::capture(first.replica()));
        let pruned_witnesses = folder.path().join("pruned-witnesses");
        std::fs::create_dir(&pruned_witnesses).unwrap();
        for entry in std::fs::read_dir(&witnesses).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|extension| extension == "witness") {
                std::fs::copy(&path, pruned_witnesses.join(path.file_name().unwrap())).unwrap();
            }
        }
        pruned.enable_event_witness(&pruned_witnesses).unwrap();
        pruned.verify_event_witness().unwrap();
        recovery::verify_anchor(&roster, &mut pruned, &current_anchor, reader_id).unwrap();
        assert!(matches!(
            recovery::verify_anchor(&roster, &mut pruned, &stale_anchor, reader_id),
            Err(RecoveryError::InvalidAnchor)
        ));
        std::fs::write(pruned_witnesses.join("unexpected.witness"), b"invalid").unwrap();
        assert!(matches!(pruned.verify_event_witness(), Err(StoreError::RollbackDetected)));
        std::fs::remove_file(pruned_witnesses.join("unexpected.witness")).unwrap();
        pruned.verify_event_witness().unwrap();
        let tail = Event {
            id: EventId { peer: writer_id, sequence: 2 },
            context: [(writer_id, 1)].into(),
            object: [137; 16],
            change: Change::Create(Entry {
                parent: None,
                name: "tail.tja".into(),
                kind: EntryKind::File([138; 32]),
            }),
        };
        let tail_wire = roster.sign_event(&writer, &tail).unwrap();
        roster.receive(&mut pruned, &tail_wire).unwrap();
        let mut divergent = Store::open(
            folder.path().join("divergent.db"), roster.membership().clone(),
        ).unwrap();
        roster.receive(&mut divergent, &wire).unwrap();
        let mut other_tail = tail.clone();
        other_tail.object = [139; 16];
        let other_wire = roster.sign_event(&writer, &other_tail).unwrap();
        roster.receive(&mut divergent, &other_wire).unwrap();
        let divergent_anchor = recovery::sign_anchor(&roster, &mut divergent, &writer).unwrap();
        assert!(matches!(
            recovery::verify_remote_author(&roster, &mut pruned, &divergent_anchor, writer_id),
            Err(RecoveryError::Diverged(id)) if id == tail.id
        ));
        assert!(matches!(
            outgoing_page(&mut pruned, &VersionVector::new()),
            Err(CatchupError::BeforeBaseline)
        ));
        let page = outgoing_page(&mut pruned, second.replica().clock()).unwrap();
        assert_eq!(page.events, vec![tail_wire.as_slice()]);
        assert!(!page.has_more);
        let received = receive_page(&mut second, &roster, &page.events).unwrap();
        assert_eq!(received.added, 1);
        assert_eq!(received.deferred, 0);
        let ahead_preview = preview_rejoin(
            &roster, &mut second, &root, &bundle, writer_id, &current_anchor,
        ).unwrap();
        assert_eq!(ahead_preview.local_events_after_baseline, vec![tail.id]);
        let next_anchor = recovery::sign_anchor(&roster, &mut second, &reader).unwrap();
        assert_eq!(
            recovery::sign_anchor(&roster, &mut pruned, &reader).unwrap(), next_anchor,
        );
        recovery::verify_anchor(&roster, &mut pruned, &next_anchor, reader_id).unwrap();
        recovery::verify_anchor_advance(
            &roster, &mut pruned, &current_anchor, &next_anchor, reader_id,
        ).unwrap();
        let writer_anchor = recovery::sign_anchor(&roster, &mut second, &writer).unwrap();
        recovery::verify_remote_author(&roster, &mut pruned, &writer_anchor, writer_id).unwrap();
        pruned.verify_event_witness().unwrap();
        let tail_name = format!(
            "{}.witness",
            crate::sha256(&tail_wire).iter().map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        );
        std::fs::remove_file(pruned_witnesses.join(&tail_name)).unwrap();
        assert!(matches!(pruned.verify_event_witness(), Err(StoreError::RollbackDetected)));
        pruned.enable_event_witness(&pruned_witnesses).unwrap();
        pruned.verify_event_witness().unwrap();
        drop(pruned);
        let mut pruned = Store::open_pruned_verified(
            &pruned_path, &roster, writer_id, &current_anchor,
        ).unwrap();
        pruned.enable_event_witness(&pruned_witnesses).unwrap();
        pruned.verify_event_witness().unwrap();
        assert_eq!(pruned.replica().get(tail.id), Some(&tail));
        recovery::verify_anchor(&roster, &mut pruned, &current_anchor, reader_id).unwrap();
        drop(pruned);
        let forged_path = folder.path().join("forged-pruned.db");
        std::fs::copy(&pruned_path, &forged_path).unwrap();
        let mut forged = first.local_history_snapshot(&roster).unwrap();
        for event in forged.replica.heads.iter_mut().chain(forged.replica.anchors.iter_mut()) {
            if let Change::Create(entry) = &mut event.change {
                entry.name = "forged.tja".into();
            }
        }
        forged.restore_replica(&roster).unwrap();
        let forged_payload = encode(&forged).unwrap();
        let forged_digest = crate::sha256(&forged_payload);
        rusqlite::Connection::open(&forged_path).unwrap().execute(
            "UPDATE history_snapshot SET digest = ?1, payload = ?2 WHERE id = 1",
            rusqlite::params![forged_digest.as_slice(), forged_payload],
        ).unwrap();
        assert!(matches!(
            Store::open_pruned_verified(&forged_path, &roster, writer_id, &current_anchor),
            Err(StoreError::InvalidCompactionPlan)
        ));
        let mut reopened = Store::open(folder.path().join("first.db"), roster.membership().clone()).unwrap();
        assert_eq!(verify_sealed_compaction_plan(&roster, &mut reopened, writer_id).unwrap(), Some(plan.clone()));
        reopened.connection.execute(
            "UPDATE compaction_plan SET payload = X'FF' WHERE id = 1", [],
        ).unwrap();
        assert!(matches!(
            verify_sealed_compaction_plan(&roster, &mut reopened, writer_id),
            Err(CompactionReadinessError::Store(StoreError::InvalidCompactionPlan))
        ));
        reopened.persist_compaction_plan(&plan).unwrap();
        let mut wrong_anchor = plan.clone();
        wrong_anchor.anchor_wire = stale_anchor.clone();
        reopened.persist_compaction_plan(&wrong_anchor).unwrap();
        assert!(matches!(
            verify_sealed_compaction_plan(&roster, &mut reopened, writer_id),
            Err(CompactionReadinessError::ChangedDuringReview)
        ));
        wrong_anchor.seal_wire = roster.sign_compaction_plan_digest(
            &writer, &wrong_anchor.unsigned_digest().unwrap(),
        ).unwrap();
        reopened.persist_compaction_plan(&wrong_anchor).unwrap();
        assert!(matches!(
            verify_sealed_compaction_plan(&roster, &mut reopened, writer_id),
            Err(CompactionReadinessError::Recovery(RecoveryError::AnchorNotAtFrontier))
        ));
        wrong_anchor.anchor_wire = recovery::sign_anchor(&roster, &mut reopened, &writer).unwrap();
        wrong_anchor.anchor_peer = writer_id;
        wrong_anchor.seal_wire = roster.sign_compaction_plan_digest(
            &writer, &wrong_anchor.unsigned_digest().unwrap(),
        ).unwrap();
        reopened.persist_compaction_plan(&wrong_anchor).unwrap();
        assert!(matches!(
            verify_sealed_compaction_plan(&roster, &mut reopened, writer_id),
            Err(CompactionReadinessError::AnchorIsLocalPeer)
        ));
        reopened.persist_compaction_plan(&plan).unwrap();
        assert_eq!(verify_sealed_compaction_plan(&roster, &mut reopened, writer_id).unwrap(), Some(plan));
        reopened.connection.execute_batch(
            "CREATE TRIGGER reject_plan_update BEFORE UPDATE ON compaction_plan
             BEGIN SELECT RAISE(ABORT, 'simulated interrupted write'); END;",
        ).unwrap();
        let intact = reopened.stored_compaction_plan().unwrap().unwrap();
        assert!(matches!(reopened.persist_compaction_plan(&intact), Err(StoreError::Sql(_))));
        assert_eq!(reopened.stored_compaction_plan().unwrap(), Some(intact));
        reopened.connection.execute_batch("DROP TRIGGER reject_plan_update").unwrap();
        let witness = std::fs::read_dir(&witnesses).unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|extension| extension == "witness"))
            .unwrap();
        std::fs::remove_file(&witness).unwrap();
        assert!(matches!(
            verify_compaction_readiness(&roster, &mut first, &writer, &root, &contents, &current_anchor, reader_id),
            Err(CompactionReadinessError::Store(StoreError::RollbackDetected))
        ));
        first.enable_event_witness(&witnesses).unwrap();
        std::fs::write(root.join("song.tja"), b"local change").unwrap();
        assert!(matches!(
            verify_compaction_readiness(&roster, &mut first, &writer, &root, &contents, &current_anchor, reader_id),
            Err(CompactionReadinessError::Files(ReadinessError::RootDifferences(_)))
        ));
        let later = Event {
            id: EventId { peer: writer_id, sequence: 2 },
            context: [(writer_id, 1)].into(),
            object: [135; 16],
            change: Change::Create(Entry {
                parent: None,
                name: "later.tja".into(),
                kind: EntryKind::File([136; 32]),
            }),
        };
        roster.receive(&mut reopened, &roster.sign_event(&writer, &later).unwrap()).unwrap();
        assert!(matches!(
            verify_sealed_compaction_plan(&roster, &mut reopened, writer_id),
            Err(CompactionReadinessError::ChangedDuringReview)
        ));
    }

    #[test]
    fn history_ack_requires_reconciled_root_and_verified_content() {
        let key = PeerSigningKey::from_bytes(&[121; 32]);
        let other = PeerSigningKey::from_bytes(&[124; 32]);
        let peer = key.verifying_key().to_bytes();
        let other_peer = other.verifying_key().to_bytes();
        let roster = Roster::new(
            [122; 16],
            1,
            [(peer, Role::Writer), (other_peer, Role::Writer)].into(),
        );
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path().join("source");
        std::fs::create_dir(&root).unwrap();
        let contents = BlobStore::open(folder.path().join("files")).unwrap();
        let empty = BlobStore::open(folder.path().join("empty")).unwrap();
        let bytes = b"reconciled chart";
        let blob = Blob {
            hash: crate::sha256(bytes),
            length: bytes.len() as u64,
        };
        contents.put(blob, &bytes[..]).unwrap();
        std::fs::write(root.join("song.tja"), bytes).unwrap();
        let mut store =
            Store::open(folder.path().join("sync.db"), roster.membership().clone()).unwrap();
        let event = Event {
            id: EventId { peer, sequence: 1 },
            context: VersionVector::new(),
            object: [123; 16],
            change: Change::Create(Entry {
                parent: None,
                name: "song.tja".into(),
                kind: EntryKind::File(blob.hash),
            }),
        };
        roster
            .receive(&mut store, &roster.sign_event(&key, &event).unwrap())
            .unwrap();
        let signed =
            sign_reconciled_history_ack(&roster, &mut store, &key, &root, &contents).unwrap();
        assert_eq!(
            roster.verify_history_ack(&signed).unwrap().frontier[&peer],
            1
        );
        assert!(
            matches!(sign_reconciled_history_ack(&roster, &mut store, &key, &root, &empty),
            Err(ReadinessError::MissingContent(hash, _)) if hash == blob.hash)
        );
        std::fs::write(root.join("song.tja"), b"locally edited").unwrap();
        assert!(
            matches!(sign_reconciled_history_ack(&roster, &mut store, &key, &root, &contents),
            Err(ReadinessError::RootDifferences(paths)) if paths == [vec!["song.tja".to_string()]])
        );
        std::fs::remove_file(root.join("song.tja")).unwrap();
        assert!(matches!(
            sign_reconciled_history_ack(&roster, &mut store, &key, &root, &contents),
            Err(ReadinessError::RootDifferences(_))
        ));
        let collision = Event {
            id: EventId { peer: other_peer, sequence: 1 },
            context: VersionVector::new(),
            object: [125; 16],
            change: Change::Create(Entry {
                parent: None,
                name: "song.tja".into(),
                kind: EntryKind::File(blob.hash),
            }),
        };
        roster
            .receive(&mut store, &roster.sign_event(&other, &collision).unwrap())
            .unwrap();
        assert!(matches!(
            sign_reconciled_history_ack(&roster, &mut store, &key, &root, &contents),
            Err(ReadinessError::UnresolvedSharedState)
        ));
    }

    #[test]
    fn saved_snapshot_survives_restart_and_rejects_stale_or_corrupt_draft() {
        let key = PeerSigningKey::from_bytes(&[101; 32]);
        let reader = PeerSigningKey::from_bytes(&[107; 32]);
        let peer = key.verifying_key().to_bytes();
        let roster = Roster::new(
            [102; 16], 1,
            [(peer, Role::Writer), (reader.verifying_key().to_bytes(), Role::Reader)].into(),
        );
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("sync.db");
        let mut store = Store::open(&path, roster.membership().clone()).unwrap();
        assert!(store
            .load_local_history_snapshot(&roster)
            .unwrap()
            .is_none());
        let created = Event {
            id: EventId { peer, sequence: 1 },
            context: VersionVector::new(),
            object: [103; 16],
            change: Change::Create(Entry {
                parent: None,
                name: "song.tja".into(),
                kind: EntryKind::File([104; 32]),
            }),
        };
        roster
            .receive(&mut store, &roster.sign_event(&key, &created).unwrap())
            .unwrap();
        let expected = store.local_history_snapshot(&roster).unwrap();
        let digest = store.save_local_history_snapshot(&roster).unwrap();
        assert_eq!(
            store.load_local_history_snapshot(&roster).unwrap(),
            Some(expected.clone())
        );
        drop(store);

        let mut reopened = Store::open(&path, roster.membership().clone()).unwrap();
        assert_eq!(
            reopened.load_local_history_snapshot(&roster).unwrap(),
            Some(expected)
        );
        let saved_digest: Vec<u8> = reopened
            .connection
            .query_row(
                "SELECT digest FROM history_snapshot WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(saved_digest, digest);
        let later = Event {
            id: EventId { peer, sequence: 2 },
            context: [(peer, 1)].into(),
            object: created.object,
            change: Change::Revise {
                base: created.id,
                entry: Some(Entry {
                    parent: None,
                    name: "song.tja".into(),
                    kind: EntryKind::File([106; 32]),
                }),
            },
        };
        roster
            .receive(&mut reopened, &roster.sign_event(&key, &later).unwrap())
            .unwrap();
        reopened.confirm_verified(Confirmation {
            generation: 1,
            peer,
            object: created.object,
            successor: later.id,
            sent_through: 2,
        }).unwrap();
        assert_eq!(
            reopened.preview_compact_replay(&roster).unwrap(),
            crate::store::CompactReplayPreview { prefix_events: 1, tail_events: 1 }
        );
        assert!(matches!(
            reopened.load_local_history_snapshot(&roster),
            Err(StoreError::StaleHistorySnapshot)
        ));
        reopened
            .connection
            .execute_batch(
                "CREATE TRIGGER reject_snapshot_update BEFORE UPDATE ON history_snapshot
             BEGIN SELECT RAISE(ABORT, 'simulated interruption'); END;",
            )
            .unwrap();
        assert!(matches!(
            reopened.save_local_history_snapshot(&roster),
            Err(StoreError::Sql(_))
        ));
        let after_failed_save: Vec<u8> = reopened
            .connection
            .query_row(
                "SELECT digest FROM history_snapshot WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(after_failed_save, digest);
        reopened
            .connection
            .execute_batch("DROP TRIGGER reject_snapshot_update")
            .unwrap();
        reopened.save_local_history_snapshot(&roster).unwrap();
        assert!(reopened
            .load_local_history_snapshot(&roster)
            .unwrap()
            .is_some());
        reopened.confirm_verified(Confirmation {
            generation: 1,
            peer: reader.verifying_key().to_bytes(),
            object: created.object,
            successor: later.id,
            sent_through: 0,
        }).unwrap();
        assert!(reopened.protections().all(|protection| !protection.is_active(reopened.replica())));
        reopened.save_local_history_snapshot(&roster).unwrap();
        let tip_before: i64 = reopened.connection.query_row(
            "SELECT max(position) FROM journal", [], |row| row.get(0),
        ).unwrap();
        reopened.confirm_verified(Confirmation {
            generation: 1,
            peer,
            object: created.object,
            successor: later.id,
            sent_through: 3,
        }).unwrap();
        let tip_after: i64 = reopened.connection.query_row(
            "SELECT max(position) FROM journal", [], |row| row.get(0),
        ).unwrap();
        assert_eq!(tip_after, tip_before);
        assert!(reopened.protections().all(|protection| !protection.is_active(reopened.replica())));
        assert!(reopened.load_local_history_snapshot(&roster).unwrap().is_some());
        reopened.preview_compact_replay(&roster).unwrap();
        let mut forged = reopened.local_history_snapshot(&roster).unwrap();
        for event in forged.replica.heads.iter_mut().chain(forged.replica.anchors.iter_mut()) {
            if event.id == later.id {
                if let Change::Revise { entry: Some(entry), .. } = &mut event.change {
                    entry.name = "forged.tja".into();
                }
            }
        }
        forged.restore_replica(&roster).unwrap();
        let forged_payload = encode(&forged).unwrap();
        let forged_digest = crate::sha256(&forged_payload);
        reopened.connection.execute(
            "UPDATE history_snapshot SET digest = ?1, payload = ?2 WHERE id = 1",
            rusqlite::params![forged_digest.as_slice(), forged_payload],
        ).unwrap();
        assert!(matches!(
            reopened.preview_compact_replay(&roster),
            Err(StoreError::InvalidHistorySnapshot)
        ));
        reopened.save_local_history_snapshot(&roster).unwrap();
        reopened
            .connection
            .execute(
                "UPDATE history_snapshot SET payload = X'FF' WHERE id = 1",
                [],
            )
            .unwrap();
        assert!(matches!(
            reopened.load_local_history_snapshot(&roster),
            Err(StoreError::InvalidHistorySnapshot)
        ));
        assert!(matches!(
            reopened.preview_compact_replay(&roster),
            Err(StoreError::InvalidHistorySnapshot)
        ));
        assert_eq!(reopened.replica().get(later.id), Some(&later));
    }

    #[test]
    fn local_snapshot_retains_protection_and_sql_references() {
        let writer = PeerSigningKey::from_bytes(&[91; 32]);
        let reader = PeerSigningKey::from_bytes(&[92; 32]);
        let writer_id = writer.verifying_key().to_bytes();
        let reader_id = reader.verifying_key().to_bytes();
        let roster = Roster::new(
            [93; 16],
            1,
            [(writer_id, Role::Writer), (reader_id, Role::Reader)].into(),
        );
        let folder = tempfile::tempdir().unwrap();
        let mut store =
            Store::open(folder.path().join("sync.db"), roster.membership().clone()).unwrap();
        let original = Event {
            id: EventId {
                peer: writer_id,
                sequence: 1,
            },
            context: VersionVector::new(),
            object: [94; 16],
            change: Change::Create(Entry {
                parent: None,
                name: "song.tja".into(),
                kind: EntryKind::File([95; 32]),
            }),
        };
        let successor = Event {
            id: EventId {
                peer: writer_id,
                sequence: 2,
            },
            context: [(writer_id, 1)].into(),
            object: original.object,
            change: Change::Revise {
                base: original.id,
                entry: Some(Entry {
                    parent: None,
                    name: "song.tja".into(),
                    kind: EntryKind::File([96; 32]),
                }),
            },
        };
        for event in [&original, &successor] {
            roster
                .receive(&mut store, &roster.sign_event(&writer, event).unwrap())
                .unwrap();
        }
        let snapshot = store.local_history_snapshot(&roster).unwrap();
        assert_eq!(snapshot.protections.len(), 1);
        assert_eq!(snapshot.replica.references, vec![original.clone()]);
        let replica = snapshot.restore_replica(&roster).unwrap();
        assert_eq!(replica.get(original.id), Some(&original));
        assert_eq!(
            replica.heads(original.object).next().unwrap().id,
            successor.id
        );

        for (peer, through) in [(writer_id, 2), (reader_id, 0)] {
            store
                .confirm_verified(Confirmation {
                    generation: 1,
                    peer,
                    object: original.object,
                    successor: successor.id,
                    sent_through: through,
                })
                .unwrap();
        }
        let archive = ArchivedFile {
            object: original.object,
            event: original.id,
            replaced_by: successor.id,
            content: Blob {
                hash: [95; 32],
                length: 3,
            },
            path: Some(vec!["song.tja".into()]),
            archived_at: 1,
        };
        store
            .connection
            .execute(
                "INSERT INTO file_archive (object, recorded_at, payload) VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    original.object.as_slice(),
                    archive.archived_at,
                    encode(&archive).unwrap()
                ],
            )
            .unwrap();
        let applied = AppliedFile {
            event: original.id,
            contents: Some(archive.content),
            path: archive.path.clone(),
        };
        store
            .connection
            .execute(
                "INSERT INTO applied_file (object, payload) VALUES (?1, ?2)",
                rusqlite::params![original.object.as_slice(), encode(&applied).unwrap()],
            )
            .unwrap();
        let snapshot = store.local_history_snapshot(&roster).unwrap();
        assert!(snapshot.protections.is_empty());
        assert_eq!(snapshot.replica.references, vec![original.clone()]);
        snapshot.restore_replica(&roster).unwrap();
        store
            .connection
            .execute("DELETE FROM file_archive", [])
            .unwrap();
        store
            .connection
            .execute("DELETE FROM applied_file", [])
            .unwrap();
        let snapshot = store.local_history_snapshot(&roster).unwrap();
        assert!(snapshot.replica.references.is_empty());

        store
            .connection
            .execute(
                "INSERT INTO file_intent (object, payload) VALUES (?1, ?2)",
                rusqlite::params![[97_u8; 16].as_slice(), [0_u8].as_slice()],
            )
            .unwrap();
        assert!(matches!(
            store.local_history_snapshot(&roster),
            Err(StoreError::PendingFileOperations)
        ));
    }

    #[test]
    fn candidate_checks_signed_history_and_pending_operations() {
        let key = PeerSigningKey::from_bytes(&[81; 32]);
        let peer = key.verifying_key().to_bytes();
        let roster = Roster::new([82; 16], 1, [(peer, Role::Writer)].into());
        let directory = tempfile::tempdir().unwrap();
        let mut first = Store::open(
            directory.path().join("first.db"),
            roster.membership().clone(),
        )
        .unwrap();
        let mut second = Store::open(
            directory.path().join("second.db"),
            roster.membership().clone(),
        )
        .unwrap();
        let make_event = |name: &str| Event {
            id: EventId { peer, sequence: 1 },
            context: VersionVector::new(),
            object: [83; 16],
            change: Change::Create(Entry {
                parent: None,
                name: name.into(),
                kind: EntryKind::Directory,
            }),
        };
        let first_event = make_event("first");
        let second_event = make_event("second");
        assert_eq!(
            roster
                .receive(&mut first, &roster.sign_event(&key, &first_event).unwrap())
                .unwrap(),
            Apply::Added
        );
        assert_eq!(
            roster
                .receive(
                    &mut second,
                    &roster.sign_event(&key, &second_event).unwrap()
                )
                .unwrap(),
            Apply::Added
        );
        let (frontier, first_hash) = local_history_candidate(&roster, &mut first).unwrap();
        let (second_frontier, second_hash) = local_history_candidate(&roster, &mut second).unwrap();
        assert_eq!(frontier, second_frontier);
        assert_ne!(first_hash, second_hash);
        let signed = sign_local_history_ack(&roster, &mut first, &key).unwrap();
        let signed_ack = roster.verify_history_ack(&signed).unwrap();
        assert!(signed_ack.matches_candidate(&frontier, first_hash));
        assert!(!signed_ack.matches_candidate(&second_frontier, second_hash));
        assert!(matches!(
            receive_history_ack(&roster, &mut second, &signed),
            Err(AgreementError::WrongCandidate)
        ));
        assert!(matches!(
            verify_stored_history_agreement(&roster, &mut first),
            Err(AgreementError::MissingPeer)
        ));
        receive_history_ack(&roster, &mut first, &signed).unwrap();
        verify_stored_history_agreement(&roster, &mut first).unwrap();
        let mut reopened = Store::open(
            directory.path().join("first.db"),
            roster.membership().clone(),
        )
        .unwrap();
        verify_stored_history_agreement(&roster, &mut reopened).unwrap();
        let ack = HistoryAcknowledgement {
            version: ACK_VERSION,
            share: [82; 16],
            generation: 1,
            peer,
            frontier,
            checkpoint: first_hash,
            shared_snapshot_digest: shared_snapshot_digest(first.replica()).unwrap(),
        };
        assert!(ack.matches_candidate(
            &local_history_candidate(&roster, &mut first).unwrap().0,
            first_hash
        ));
        assert!(!ack.matches_candidate(&second_frontier, second_hash));

        first
            .connection
            .execute(
                "INSERT INTO file_intent (object, payload) VALUES (?1, ?2)",
                rusqlite::params![[84_u8; 16].as_slice(), [0_u8].as_slice()],
            )
            .unwrap();
        assert!(matches!(
            local_history_candidate(&roster, &mut first),
            Err(CandidateError::PendingFileOperations)
        ));
        assert!(matches!(
            sign_local_history_ack(&roster, &mut first, &key),
            Err(CandidateError::PendingFileOperations)
        ));
        first
            .connection
            .execute("DELETE FROM file_intent", [])
            .unwrap();

        let later = Event {
            id: EventId { peer, sequence: 2 },
            context: [(peer, 1)].into(),
            object: [85; 16],
            change: Change::Create(Entry {
                parent: None,
                name: "later".into(),
                kind: EntryKind::Directory,
            }),
        };
        roster
            .receive(&mut first, &roster.sign_event(&key, &later).unwrap())
            .unwrap();
        assert!(matches!(
            verify_stored_history_agreement(&roster, &mut first),
            Err(AgreementError::WrongCandidate)
        ));

        let mut unsigned = Store::open(
            directory.path().join("unsigned.db"),
            roster.membership().clone(),
        )
        .unwrap();
        assert_eq!(unsigned.apply_verified(first_event).unwrap(), Apply::Added);
        assert!(matches!(
            local_history_candidate(&roster, &mut unsigned),
            Err(CandidateError::UnsignedEvent)
        ));
    }

    #[test]
    fn checkpoint_ack_binds_member_scope_frontier_and_digest() {
        let writer = PeerSigningKey::from_bytes(&[71; 32]);
        let reader = PeerSigningKey::from_bytes(&[72; 32]);
        let outsider = PeerSigningKey::from_bytes(&[73; 32]);
        let writer_id = writer.verifying_key().to_bytes();
        let reader_id = reader.verifying_key().to_bytes();
        let roster = Roster::new(
            [74; 16],
            3,
            [(writer_id, Role::Writer), (reader_id, Role::Reader)].into(),
        );
        let acknowledgement = HistoryAcknowledgement {
            version: ACK_VERSION,
            share: [74; 16],
            generation: 3,
            peer: reader_id,
            frontier: [(writer_id, 2)].into(),
            checkpoint: [75; 32],
            shared_snapshot_digest: [77; 32],
        };
        let wire = roster.sign_history_ack(&reader, &acknowledgement).unwrap();
        let mut writer_ack = acknowledgement.clone();
        writer_ack.peer = writer_id;
        let writer_wire = roster.sign_history_ack(&writer, &writer_ack).unwrap();
        assert_eq!(roster.verify_history_ack(&wire).unwrap(), acknowledgement);
        assert!(verify_checkpoint_agreement(
            &roster,
            [wire.as_slice(), writer_wire.as_slice()],
            &acknowledgement.frontier,
            acknowledgement.checkpoint,
        )
        .is_ok());
        assert!(matches!(
            verify_checkpoint_agreement(
                &roster,
                [wire.as_slice()],
                &acknowledgement.frontier,
                acknowledgement.checkpoint,
            ),
            Err(AgreementError::MissingPeer)
        ));
        assert!(matches!(
            verify_checkpoint_agreement(
                &roster,
                [wire.as_slice(), wire.as_slice()],
                &acknowledgement.frontier,
                acknowledgement.checkpoint,
            ),
            Err(AgreementError::DuplicatePeer)
        ));
        assert!(matches!(
            verify_checkpoint_agreement(
                &roster,
                [wire.as_slice(), writer_wire.as_slice()],
                &acknowledgement.frontier,
                [76; 32],
            ),
            Err(AgreementError::WrongCandidate)
        ));
        assert!(acknowledgement.matches_candidate(&[(writer_id, 2)].into(), [75; 32]));
        assert!(!acknowledgement.matches_candidate(&[(writer_id, 1)].into(), [75; 32]));
        assert!(!acknowledgement.matches_candidate(&[(writer_id, 2)].into(), [76; 32]));
        assert!(matches!(
            roster.sign_history_ack(&outsider, &acknowledgement),
            Err(AuthError::UnknownPeer)
        ));
        let mut wrong_peer = acknowledgement.clone();
        wrong_peer.peer = writer_id;
        assert!(matches!(
            roster.sign_history_ack(&reader, &wrong_peer),
            Err(AuthError::InvalidHistoryAck)
        ));
        let mut zero_sequence = acknowledgement.clone();
        zero_sequence.frontier.insert(writer_id, 0);
        assert!(matches!(
            roster.sign_history_ack(&reader, &zero_sequence),
            Err(AuthError::InvalidHistoryAck)
        ));
        let mut tampered = wire.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(matches!(
            roster.verify_history_ack(&tampered),
            Err(AuthError::BadSignature)
        ));
        let old = Roster::new(
            [74; 16],
            2,
            [(writer_id, Role::Writer), (reader_id, Role::Reader)].into(),
        );
        assert!(matches!(
            old.verify_history_ack(&wire),
            Err(AuthError::WrongScope)
        ));
    }
}
