//! A peer-held, signed high-water mark for detecting rollback of both the
//! database and its local witness directory. This is a verification primitive;
//! the host must obtain the anchor from an independent trusted peer before
//! allowing a recovered database to publish local edits.

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{compress256, digest::generic_array::GenericArray};

use crate::{
    auth::{AuthError, Roster},
    replica::{EventId, PeerId, VersionVector},
    store::{decode, encode, Store, StoreError},
};

const HASH_DOMAIN: &[u8] = b"p2p-file-sync/recovery-prefix/v1\0";
const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Signed in the compaction plan so a prefix digest can continue after its
/// event wires have been removed from the local journal.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct PrefixHashState {
    pub peer: PeerId,
    pub sequence: u64,
    words: [u32; 8],
    pending: Vec<u8>,
    length: u64,
}

impl PrefixHashState {
    fn new(roster: &Roster, peer: PeerId) -> Result<Self, RecoveryError> {
        let mut result = Self {
            peer,
            sequence: 0,
            words: SHA256_IV,
            pending: Vec::new(),
            length: 0,
        };
        result.update(HASH_DOMAIN)?;
        result.update(&roster.membership().share)?;
        result.update(&roster.membership().generation.to_be_bytes())?;
        result.update(&peer)?;
        Ok(result)
    }

    fn valid(&self) -> bool {
        self.pending.len() < 64
            && self.length % 64 == self.pending.len() as u64
            && self.length <= u64::MAX / 8
    }

    fn update(&mut self, input: &[u8]) -> Result<(), RecoveryError> {
        if !self.valid() {
            return Err(RecoveryError::InvalidAnchor);
        }
        self.length = self
            .length
            .checked_add(input.len() as u64)
            .filter(|length| *length <= u64::MAX / 8)
            .ok_or(RecoveryError::InvalidAnchor)?;
        let mut remaining = input;
        if !self.pending.is_empty() {
            let take = remaining.len().min(64 - self.pending.len());
            self.pending.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];
            if self.pending.len() == 64 {
                compress256(
                    &mut self.words,
                    &[GenericArray::clone_from_slice(&self.pending)],
                );
                self.pending.clear();
            }
        }
        for block in remaining.chunks_exact(64) {
            compress256(&mut self.words, &[GenericArray::clone_from_slice(block)]);
        }
        self.pending
            .extend_from_slice(remaining.chunks_exact(64).remainder());
        Ok(())
    }

    fn append_event(&mut self, wire: &[u8]) -> Result<(), RecoveryError> {
        self.update(&(wire.len() as u64).to_be_bytes())?;
        self.update(wire)?;
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(RecoveryError::InvalidAnchor)?;
        Ok(())
    }

    fn digest(&self) -> Result<[u8; 32], RecoveryError> {
        if !self.valid() {
            return Err(RecoveryError::InvalidAnchor);
        }
        let mut copy = self.clone();
        let bit_length = self.length * 8;
        copy.update(&[0x80])?;
        let zeros = (56 + 64 - copy.pending.len()) % 64;
        copy.update(&vec![0; zeros])?;
        copy.update(&bit_length.to_be_bytes())?;
        debug_assert!(copy.pending.is_empty());
        let mut result = [0; 32];
        for (chunk, word) in result.chunks_exact_mut(4).zip(copy.words) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        Ok(result)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
struct Prefix {
    peer: PeerId,
    sequence: u64,
    digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
struct Anchor {
    prefixes: Vec<Prefix>,
}

#[derive(Debug)]
pub enum RecoveryError {
    Auth(AuthError),
    Store(StoreError),
    WrongScope,
    UntrustedSigner,
    InvalidAnchor,
    MissingSignedEvent(EventId),
    Behind(EventId),
    RemoteBehind(EventId),
    StaleAnchor(EventId),
    Diverged(EventId),
    AnchorNotAtFrontier,
}

impl From<AuthError> for RecoveryError {
    fn from(value: AuthError) -> Self {
        Self::Auth(value)
    }
}

impl From<StoreError> for RecoveryError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

/// Sign the current durable event prefixes. The resulting bytes must be held
/// by a different trusted peer or outside the restorable local state.
pub fn sign_anchor(
    roster: &Roster,
    store: &mut Store,
    key: &SigningKey,
) -> Result<Vec<u8>, RecoveryError> {
    if store.membership() != roster.membership() {
        return Err(RecoveryError::WrongScope);
    }
    store.refresh()?;
    let prefixes = store
        .replica()
        .clock()
        .iter()
        .map(|(&peer, &sequence)| {
            Ok(Prefix {
                peer,
                sequence,
                digest: prefix_digest(store, roster, peer, sequence)?,
            })
        })
        .collect::<Result<Vec<_>, RecoveryError>>()?;
    Ok(roster.sign_recovery_payload(key, &encode(&Anchor { prefixes })?)?)
}

/// Compare local history with a signed anchor supplied by the named trusted
/// peer. A matching prefix may have additional later events locally.
pub fn verify_anchor(
    roster: &Roster,
    store: &mut Store,
    wire: &[u8],
    trusted_peer: PeerId,
) -> Result<(), RecoveryError> {
    if store.membership() != roster.membership() {
        return Err(RecoveryError::WrongScope);
    }
    store.refresh()?;
    let anchor = parse_signed_anchor(roster, wire, trusted_peer)?;
    if let Some(plan) = store.authenticated_compaction_plan() {
        if plan.anchor_peer != trusted_peer {
            return Err(RecoveryError::InvalidAnchor);
        }
        if plan.anchor_wire == wire {
            return Ok(());
        }
        for (&peer, &sequence) in &plan.frontier {
            if anchor
                .prefixes
                .iter()
                .find(|prefix| prefix.peer == peer)
                .is_none_or(|prefix| prefix.sequence < sequence)
            {
                return Err(RecoveryError::InvalidAnchor);
            }
        }
    }
    for prefix in anchor.prefixes {
        let id = EventId {
            peer: prefix.peer,
            sequence: prefix.sequence,
        };
        if store
            .replica()
            .clock()
            .get(&prefix.peer)
            .copied()
            .unwrap_or(0)
            < prefix.sequence
        {
            return Err(RecoveryError::Behind(id));
        }
        if prefix_digest(store, roster, prefix.peer, prefix.sequence)? != prefix.digest {
            return Err(RecoveryError::Diverged(id));
        }
    }
    Ok(())
}

/// A compaction witness must cover the complete current frontier, not merely
/// an older valid prefix. It must be signed by another trusted member.
pub fn verify_anchor_at_frontier(
    roster: &Roster,
    store: &mut Store,
    wire: &[u8],
    trusted_peer: PeerId,
) -> Result<(), RecoveryError> {
    verify_anchor(roster, store, wire, trusted_peer)?;
    let anchor = parse_signed_anchor(roster, wire, trusted_peer)?;
    let frontier = store.replica().clock();
    if anchor.prefixes.len() != frontier.len()
        || anchor
            .prefixes
            .iter()
            .any(|prefix| frontier.get(&prefix.peer) != Some(&prefix.sequence))
    {
        return Err(RecoveryError::AnchorNotAtFrontier);
    }
    Ok(())
}

/// Authenticate an anchor received over a peer connection before storing or
/// forwarding it. This does not claim the local history has caught up.
pub fn authenticate_anchor(
    roster: &Roster,
    wire: &[u8],
    trusted_peer: PeerId,
) -> Result<(), RecoveryError> {
    parse_signed_anchor(roster, wire, trusted_peer).map(|_| ())
}

/// Verify a signed anchor's exact frontier after old events are unavailable.
/// Its prefix digests must have been checked against full history before pruning.
pub fn verify_anchor_frontier_signature(
    roster: &Roster,
    wire: &[u8],
    trusted_peer: PeerId,
    frontier: &VersionVector,
) -> Result<(), RecoveryError> {
    let anchor = parse_signed_anchor(roster, wire, trusted_peer)?;
    if anchor.prefixes.len() != frontier.len()
        || anchor
            .prefixes
            .iter()
            .any(|prefix| frontier.get(&prefix.peer) != Some(&prefix.sequence))
    {
        return Err(RecoveryError::AnchorNotAtFrontier);
    }
    Ok(())
}

/// A separately held anchor signed by the sending peer must be at least as
/// recent as the compact baseline it offers. Equal-sequence digests are
/// checked against the plan's already authenticated prefix states.
pub fn verify_anchor_covers_compaction(
    roster: &Roster,
    wire: &[u8],
    trusted_peer: PeerId,
    states: &[PrefixHashState],
    frontier: &VersionVector,
) -> Result<(), RecoveryError> {
    let anchor = parse_signed_anchor(roster, wire, trusted_peer)?;
    if states.len() != frontier.len() {
        return Err(RecoveryError::InvalidAnchor);
    }
    for state in states {
        let expected = frontier.get(&state.peer).ok_or(RecoveryError::InvalidAnchor)?;
        if *expected != state.sequence {
            return Err(RecoveryError::InvalidAnchor);
        }
        let prefix = anchor.prefixes.iter().find(|prefix| prefix.peer == state.peer)
            .ok_or(RecoveryError::StaleAnchor(EventId {
                peer: state.peer, sequence: state.sequence,
            }))?;
        if prefix.sequence < state.sequence {
            return Err(RecoveryError::StaleAnchor(EventId {
                peer: state.peer, sequence: state.sequence,
            }));
        }
        if prefix.sequence == state.sequence && prefix.digest != state.digest()? {
            return Err(RecoveryError::Diverged(EventId {
                peer: state.peer, sequence: state.sequence,
            }));
        }
    }
    Ok(())
}

/// A peer must retain every event it authored. Compare its signed current
/// frontier with the history already held locally before accepting a pull.
/// Other authors may legitimately be ahead or behind on either device.
pub fn verify_remote_author(
    roster: &Roster,
    store: &mut Store,
    wire: &[u8],
    trusted_peer: PeerId,
) -> Result<(), RecoveryError> {
    if store.membership() != roster.membership() {
        return Err(RecoveryError::WrongScope);
    }
    let anchor = parse_signed_anchor(roster, wire, trusted_peer)?;
    store.refresh()?;
    let local = store
        .replica()
        .clock()
        .get(&trusted_peer)
        .copied()
        .unwrap_or(0);
    let remote = anchor
        .prefixes
        .iter()
        .find(|prefix| prefix.peer == trusted_peer);
    let remote_sequence = remote.map_or(0, |prefix| prefix.sequence);
    let id = EventId {
        peer: trusted_peer,
        sequence: local,
    };
    if remote_sequence < local {
        return Err(RecoveryError::RemoteBehind(id));
    }
    if local != 0
        && remote_sequence == local
        && prefix_digest(store, roster, trusted_peer, local)? != remote.unwrap().digest
    {
        return Err(RecoveryError::Diverged(id));
    }
    Ok(())
}

/// Both anchors must match the same durable local history before a peer-held
/// high-water mark can advance. This proves continuity even though each anchor
/// contains only one digest per author's final sequence.
pub fn verify_anchor_advance(
    roster: &Roster,
    store: &mut Store,
    previous: &[u8],
    candidate: &[u8],
    trusted_peer: PeerId,
) -> Result<(), RecoveryError> {
    verify_anchor(roster, store, previous, trusted_peer)?;
    verify_anchor(roster, store, candidate, trusted_peer)?;
    let old = parse_signed_anchor(roster, previous, trusted_peer)?;
    let new = parse_signed_anchor(roster, candidate, trusted_peer)?;
    for prefix in old.prefixes {
        let next = new.prefixes.iter().find(|next| next.peer == prefix.peer);
        if next.is_none_or(|next| next.sequence < prefix.sequence) {
            return Err(RecoveryError::StaleAnchor(EventId {
                peer: prefix.peer,
                sequence: prefix.sequence,
            }));
        }
    }
    Ok(())
}

fn parse_signed_anchor(
    roster: &Roster,
    wire: &[u8],
    trusted_peer: PeerId,
) -> Result<Anchor, RecoveryError> {
    let (author, payload) = roster.verify_recovery_payload(wire)?;
    if *author != trusted_peer {
        return Err(RecoveryError::UntrustedSigner);
    }
    let anchor: Anchor = decode(payload).map_err(|_| RecoveryError::InvalidAnchor)?;
    if encode(&anchor).map_err(|_| RecoveryError::InvalidAnchor)? != payload {
        return Err(RecoveryError::InvalidAnchor);
    }
    let mut previous = None;
    for prefix in &anchor.prefixes {
        if prefix.sequence == 0
            || !roster.membership().members.contains(&prefix.peer)
            || previous.is_some_and(|peer| peer >= prefix.peer)
        {
            return Err(RecoveryError::InvalidAnchor);
        }
        previous = Some(prefix.peer);
    }
    Ok(anchor)
}

fn prefix_digest(
    store: &Store,
    roster: &Roster,
    peer: PeerId,
    sequence: u64,
) -> Result<[u8; 32], RecoveryError> {
    prefix_hash_state(store, roster, peer, sequence)?.digest()
}

pub(crate) fn prefix_hash_state(
    store: &Store,
    roster: &Roster,
    peer: PeerId,
    sequence: u64,
) -> Result<PrefixHashState, RecoveryError> {
    let (mut hash, start) = if let Some(plan) = store.authenticated_compaction_plan() {
        if let Some(saved) = plan
            .prefix_hash_states
            .iter()
            .find(|state| state.peer == peer)
        {
            if sequence < saved.sequence {
                return Err(RecoveryError::InvalidAnchor);
            }
            if sequence == saved.sequence {
                return Ok(saved.clone());
            }
            (
                saved.clone(),
                saved
                    .sequence
                    .checked_add(1)
                    .ok_or(RecoveryError::InvalidAnchor)?,
            )
        } else {
            (PrefixHashState::new(roster, peer)?, 1)
        }
    } else {
        (PrefixHashState::new(roster, peer)?, 1)
    };
    for number in start..=sequence {
        let id = EventId {
            peer,
            sequence: number,
        };
        let wire = store
            .signed_event(id)
            .ok_or(RecoveryError::MissingSignedEvent(id))?;
        hash.append_event(wire)?;
    }
    Ok(hash)
}

pub(crate) fn prefix_hash_states(
    store: &Store,
    roster: &Roster,
) -> Result<Vec<PrefixHashState>, RecoveryError> {
    store
        .replica()
        .clock()
        .iter()
        .map(|(&peer, &sequence)| prefix_hash_state(store, roster, peer, sequence))
        .collect()
}

pub(crate) fn verify_compaction_hash_states(
    roster: &Roster,
    states: &[PrefixHashState],
    wire: &[u8],
    trusted_peer: PeerId,
    frontier: &VersionVector,
) -> Result<(), RecoveryError> {
    let anchor = parse_signed_anchor(roster, wire, trusted_peer)?;
    if states.len() != frontier.len() || anchor.prefixes.len() != states.len() {
        return Err(RecoveryError::InvalidAnchor);
    }
    for (state, prefix) in states.iter().zip(anchor.prefixes.iter()) {
        if state.peer != prefix.peer
            || state.sequence != prefix.sequence
            || frontier.get(&state.peer) != Some(&state.sequence)
            || state.digest()? != prefix.digest
        {
            return Err(RecoveryError::InvalidAnchor);
        }
    }
    Ok(())
}

#[cfg(test)]
mod hash_tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn resumable_sha256_matches_library_across_block_boundaries() {
        for size in [0, 1, 55, 56, 63, 64, 65, 127, 128, 129, 4097] {
            let bytes: Vec<_> = (0..size).map(|index| (index * 37 % 251) as u8).collect();
            let mut hash = PrefixHashState {
                peer: [0; 32],
                sequence: 0,
                words: SHA256_IV,
                pending: Vec::new(),
                length: 0,
            };
            for chunk in bytes.chunks(17) {
                hash.update(chunk).unwrap();
            }
            assert_eq!(
                hash.digest().unwrap().as_slice(),
                Sha256::digest(&bytes).as_slice()
            );
        }
    }
}
