//! An administrative authorization for an explicit share-generation transition.

use std::collections::BTreeMap;
use std::io;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::{
    archive::ArchivedFile,
    auth::{AuthError, Role, Roster},
    blob::{Blob, BlobStore},
    replica::{
        Apply, ContentHash, EntryKind, Event, EventId, PeerId, Reject, Replica, VersionVector,
    },
};

const DOMAIN: &[u8] = b"p2p-file-sync/generation-transition/v1\0";
const MAX_MEMBERS: usize = 1024;
pub(crate) const MAX_TRANSITION_BYTES: usize = 48 * 1024;
const CHECKPOINT_VERSION: u8 = 3;

/// Metadata captured from one consistent view of the old generation.
/// Earlier events provide the names and bases of deleted or moved objects.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GenerationCheckpoint {
    pub(crate) version: u8,
    pub share: [u8; 16],
    pub generation: u64,
    pub frontier: VersionVector,
    pub events: Vec<Event>,
    pub(crate) signed_events: Vec<Vec<u8>>,
    pub heads: Vec<EventId>,
    pub protected: Vec<CheckpointProtection>,
    pub archives: Vec<ArchivedFile>,
    pub(crate) prior: Option<Box<GenerationAncestor>>,
}

/// The exact signed transition that established the current generation,
/// including its old checkpoint. Nested checkpoints retain earlier proofs.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct GenerationAncestor {
    previous_roles: BTreeMap<PeerId, Role>,
    transition_wire: Vec<u8>,
    checkpoint_bytes: Vec<u8>,
}

#[derive(Deserialize, Serialize)]
struct LegacyCheckpoint {
    version: u8,
    share: [u8; 16],
    generation: u64,
    frontier: VersionVector,
    events: Vec<Event>,
    signed_events: Vec<Vec<u8>>,
    heads: Vec<EventId>,
    protected: Vec<CheckpointProtection>,
    archives: Vec<ArchivedFile>,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct CheckpointProtection {
    pub original: EventId,
    pub successor: EventId,
    pub hash: ContentHash,
}

impl GenerationCheckpoint {
    pub(crate) const VERSION: u8 = CHECKPOINT_VERSION;

    pub fn encode(&self) -> Result<Vec<u8>, postcard::Error> {
        if self.version == 2 && self.prior.is_none() {
            return postcard::to_allocvec(&LegacyCheckpoint {
                version: self.version,
                share: self.share,
                generation: self.generation,
                frontier: self.frontier.clone(),
                events: self.events.clone(),
                signed_events: self.signed_events.clone(),
                heads: self.heads.clone(),
                protected: self.protected.clone(),
                archives: self.archives.clone(),
            });
        }
        postcard::to_allocvec(self)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, TransitionError> {
        if let Ok((checkpoint, rest)) = postcard::take_from_bytes::<Self>(bytes) {
            if rest.is_empty()
                && checkpoint.version == CHECKPOINT_VERSION
                && postcard::to_allocvec(&checkpoint).ok().as_deref() == Some(bytes)
            {
                return Ok(checkpoint);
            }
        }
        let (legacy, rest) = postcard::take_from_bytes::<LegacyCheckpoint>(bytes)
            .map_err(|_| TransitionError::Invalid)?;
        if !rest.is_empty()
            || legacy.version != 2
            || postcard::to_allocvec(&legacy).ok().as_deref() != Some(bytes)
        {
            return Err(TransitionError::Invalid);
        }
        Ok(Self {
            version: legacy.version,
            share: legacy.share,
            generation: legacy.generation,
            frontier: legacy.frontier,
            events: legacy.events,
            signed_events: legacy.signed_events,
            heads: legacy.heads,
            protected: legacy.protected,
            archives: legacy.archives,
            prior: None,
        })
    }

    /// Validate all required blobs without modifying the bundle.
    pub fn verify_contents(&self, store: &BlobStore) -> Result<usize, CheckpointDataError> {
        let contents = self.required_contents()?;
        for (&hash, &length) in &contents {
            let error = |source| CheckpointDataError::Content { hash, source };
            let file = store.open_candidate(hash).map_err(error)?;
            let blob = content_metadata(&file, hash, length).map_err(error)?;
            drop(file);
            store.open_verified(blob).map_err(error)?;
        }
        Ok(contents.len())
    }

    fn verify_history(
        &self,
        roster: &Roster,
        administrator: Option<&VerifyingKey>,
    ) -> Result<Replica, TransitionError> {
        self.verify_history_inner(roster, administrator, 0)
    }

    fn verify_history_inner(
        &self,
        roster: &Roster,
        administrator: Option<&VerifyingKey>,
        depth: usize,
    ) -> Result<Replica, TransitionError> {
        if depth > 64
            || self.share != roster.membership().share
            || self.generation != roster.membership().generation
            || !matches!(self.version, 2 | CHECKPOINT_VERSION)
            || self.version == 2 && (self.prior.is_some() || self.generation != 1)
        {
            return Err(TransitionError::InvalidHistory);
        }
        if self.events.len() != self.signed_events.len() {
            return Err(TransitionError::InvalidHistory);
        }
        let (mut replica, inherited_frontier, inherited_events) = if let Some(proof) = &self.prior {
            let administrator = administrator.ok_or(TransitionError::InvalidHistory)?;
            if proof.previous_roles.len() > MAX_MEMBERS
                || !proof
                    .previous_roles
                    .values()
                    .any(|role| *role == Role::Writer)
                || proof.previous_roles.contains_key(administrator.as_bytes())
            {
                return Err(TransitionError::InvalidHistory);
            }
            let previous = self
                .generation
                .checked_sub(1)
                .ok_or(TransitionError::InvalidHistory)?;
            let previous_roster = Roster::new(self.share, previous, proof.previous_roles.clone());
            let transition = GenerationTransition::verify(
                &proof.transition_wire,
                administrator,
                self.share,
                previous,
            )?;
            if transition.next != self.generation
                || transition.members != *roster.roles()
                || transition.checkpoint != crate::sha256(&proof.checkpoint_bytes)
            {
                return Err(TransitionError::InvalidHistory);
            }
            let checkpoint = Self::decode(&proof.checkpoint_bytes)?;
            let replica = checkpoint.verify_history_inner(
                &previous_roster,
                Some(administrator),
                depth + 1,
            )?;
            let known: BTreeMap<_, _> = checkpoint
                .events
                .iter()
                .cloned()
                .zip(checkpoint.signed_events.iter().cloned())
                .map(|(event, wire)| (event.id, (event, wire)))
                .collect();
            if known.len() != checkpoint.events.len() {
                return Err(TransitionError::InvalidHistory);
            }
            (replica, Some(checkpoint.frontier), known)
        } else {
            if self.generation > 1 && self.version == CHECKPOINT_VERSION {
                return Err(TransitionError::InvalidHistory);
            }
            (Replica::default(), None, BTreeMap::new())
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut ordered = Vec::with_capacity(self.events.len());
        for (event, wire) in self.events.iter().zip(&self.signed_events) {
            if !seen.insert(event.id) {
                return Err(TransitionError::InvalidHistory);
            }
            if let Some((old_event, old_wire)) = inherited_events.get(&event.id) {
                if old_event != event || old_wire != wire {
                    return Err(TransitionError::InvalidHistory);
                }
                continue;
            }
            if roster.verify_event(wire).ok().as_ref() != Some(event) {
                return Err(TransitionError::InvalidHistory);
            }
            if let Some(frontier) = &inherited_frontier {
                if frontier.iter().any(|(peer, sequence)| {
                    event.context.get(peer).copied().unwrap_or(0) < *sequence
                }) || event.context.iter().any(|(peer, sequence)| {
                    !roster.membership().members.contains(peer)
                        && frontier.get(peer) != Some(sequence)
                }) {
                    return Err(TransitionError::InvalidHistory);
                }
            } else if event
                .context
                .keys()
                .any(|peer| !roster.membership().members.contains(peer))
            {
                return Err(TransitionError::InvalidHistory);
            }
            // Each valid event's context covers the event IDs it depends on.
            // Its sum is therefore strictly greater than their context sums.
            let rank: u128 = event
                .context
                .values()
                .map(|&counter| u128::from(counter))
                .sum();
            ordered.push((rank, event));
        }
        ordered.sort_unstable_by_key(|(rank, event)| (*rank, event.id));
        if inherited_events.keys().any(|id| !seen.contains(id)) {
            return Err(TransitionError::InvalidHistory);
        }
        for (_, event) in ordered {
            if replica.apply(event.clone()) != Ok(Apply::Added) {
                return Err(TransitionError::InvalidHistory);
            }
        }
        let mut heads: Vec<_> = replica
            .objects()
            .flat_map(|object| replica.heads(object).map(|event| event.id))
            .collect();
        heads.sort_unstable();
        if self.frontier != *replica.clock()
            || self.heads != heads
            || self.required_contents().is_err()
        {
            return Err(TransitionError::InvalidHistory);
        }
        Ok(replica)
    }

    /// Copy the unique live, protected and archived contents of a verified
    /// checkpoint. Partial results can be reused, but do not activate it.
    pub fn stage_contents(
        &self,
        source: &BlobStore,
        destination: &BlobStore,
    ) -> Result<usize, CheckpointDataError> {
        let contents = self.required_contents()?;
        for (&hash, &length) in &contents {
            let error = |source| CheckpointDataError::Content { hash, source };
            match destination.open_candidate(hash) {
                Ok(file) => {
                    let blob = content_metadata(&file, hash, length).map_err(error)?;
                    drop(file);
                    destination.open_verified(blob).map_err(error)?;
                    continue;
                }
                Err(missing) if missing.kind() == io::ErrorKind::NotFound => {}
                Err(other) => return Err(error(other)),
            }
            let file = source.open_candidate(hash).map_err(error)?;
            let blob = content_metadata(&file, hash, length).map_err(error)?;
            destination.put(blob, file).map_err(error)?;
        }
        Ok(contents.len())
    }

    fn required_contents(&self) -> Result<BTreeMap<ContentHash, Option<u64>>, CheckpointDataError> {
        let events: BTreeMap<_, _> = self.events.iter().map(|event| (event.id, event)).collect();
        if events.len() != self.events.len() {
            return Err(CheckpointDataError::InvalidReference);
        }
        let event = |id| {
            events
                .get(&id)
                .copied()
                .ok_or(CheckpointDataError::InvalidReference)
        };
        let file_hash = |event: &Event| match event.change.entry()?.kind {
            EntryKind::File(hash) => Some(hash),
            EntryKind::Directory => None,
        };
        let mut contents = BTreeMap::new();
        for &head in &self.heads {
            if let Some(hash) = file_hash(event(head)?) {
                contents.insert(hash, None);
            }
        }
        for reference in &self.protected {
            let original = event(reference.original)?;
            if original.object != event(reference.successor)?.object
                || file_hash(original) != Some(reference.hash)
            {
                return Err(CheckpointDataError::InvalidReference);
            }
            contents.insert(reference.hash, None);
        }
        for archive in &self.archives {
            let original = event(archive.event)?;
            let blob = archive.content;
            if original.object != archive.object
                || event(archive.replaced_by)?.object != archive.object
                || file_hash(original) != Some(blob.hash)
                || contents
                    .insert(blob.hash, Some(blob.length))
                    .flatten()
                    .is_some_and(|previous| previous != blob.length)
            {
                return Err(CheckpointDataError::InvalidReference);
            }
        }
        Ok(contents)
    }
}

#[derive(Debug)]
pub enum CheckpointDataError {
    InvalidReference,
    Content {
        hash: ContentHash,
        source: io::Error,
    },
}

fn content_metadata(
    file: &std::fs::File,
    hash: ContentHash,
    length: Option<u64>,
) -> io::Result<Blob> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || length.is_some_and(|length| metadata.len() != length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid checkpoint blob",
        ));
    }
    Ok(Blob {
        hash,
        length: metadata.len(),
    })
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GenerationTransition {
    pub share: [u8; 16],
    pub previous: u64,
    pub next: u64,
    /// A digest of the migration checkpoint to be verified before activation.
    pub checkpoint: ContentHash,
    pub members: BTreeMap<PeerId, Role>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum TransitionError {
    Invalid,
    WrongScope,
    BadSignature,
    WrongCheckpoint,
    InvalidHistory,
}

/// A verified migration baseline and its next-generation event admission
/// rules. The host is responsible for persisting and activating it.
pub struct GenerationBaseline {
    roster: Roster,
    checkpoint: GenerationCheckpoint,
    replica: Replica,
    transition_digest: ContentHash,
    prior: GenerationAncestor,
}

#[derive(Debug)]
pub enum BaselineError {
    Transition(TransitionError),
    Contents(CheckpointDataError),
    Authentication(AuthError),
    BeforeBaseline,
    InvalidContext,
    Rejected(Reject),
}

impl GenerationBaseline {
    pub(crate) fn transition_digest(&self) -> ContentHash {
        self.transition_digest
    }

    pub(crate) fn matches_roster(&self, roster: &Roster) -> bool {
        self.roster.membership() == roster.membership() && self.roster.roles() == roster.roles()
    }
    pub(crate) fn into_store_parts(
        self,
    ) -> (
        Roster,
        GenerationCheckpoint,
        Replica,
        ContentHash,
        GenerationAncestor,
    ) {
        (
            self.roster,
            self.checkpoint,
            self.replica,
            self.transition_digest,
            self.prior,
        )
    }
    pub fn load(
        transition_wire: &[u8],
        bytes: &[u8],
        administrator: &VerifyingKey,
        previous: &Roster,
        contents: &BlobStore,
    ) -> Result<Self, BaselineError> {
        let old = previous.membership();
        let transition_digest = crate::sha256(transition_wire);
        let transition =
            GenerationTransition::verify(transition_wire, administrator, old.share, old.generation)
                .map_err(BaselineError::Transition)?;
        if old.members.contains(administrator.as_bytes())
            || transition.members.contains_key(administrator.as_bytes())
        {
            return Err(BaselineError::Transition(TransitionError::Invalid));
        }
        let (checkpoint, replica) = transition
            .reconstruct(bytes, previous, Some(administrator))
            .map_err(BaselineError::Transition)?;
        checkpoint
            .verify_contents(contents)
            .map_err(BaselineError::Contents)?;
        Ok(Self {
            roster: Roster::new(transition.share, transition.next, transition.members),
            checkpoint,
            replica,
            transition_digest,
            prior: GenerationAncestor {
                previous_roles: previous.roles().clone(),
                transition_wire: transition_wire.to_vec(),
                checkpoint_bytes: bytes.to_vec(),
            },
        })
    }

    pub fn checkpoint(&self) -> &GenerationCheckpoint {
        &self.checkpoint
    }

    pub fn replica(&self) -> &Replica {
        &self.replica
    }

    pub fn receive(&mut self, signed: &[u8]) -> Result<Apply, BaselineError> {
        let event = self
            .roster
            .verify_event(signed)
            .map_err(BaselineError::Authentication)?;
        let frontier = &self.checkpoint.frontier;
        if frontier
            .iter()
            .any(|(peer, sequence)| event.context.get(peer).unwrap_or(&0) < sequence)
        {
            return Err(BaselineError::BeforeBaseline);
        }
        let current = &self.roster.membership().members;
        if event.context.iter().any(|(peer, &sequence)| {
            !current.contains(peer) && frontier.get(peer) != Some(&sequence)
        }) {
            return Err(BaselineError::InvalidContext);
        }
        self.replica.apply(event).map_err(BaselineError::Rejected)
    }
}

impl GenerationTransition {
    /// Match the exact bytes to the digest before decoding, then verify scope.
    pub fn verify_checkpoint(
        &self,
        bytes: &[u8],
        old_roster: &Roster,
    ) -> Result<GenerationCheckpoint, TransitionError> {
        self.reconstruct(bytes, old_roster, None)
            .map(|(checkpoint, _)| checkpoint)
    }

    pub fn verify_checkpoint_with_authority(
        &self,
        bytes: &[u8],
        old_roster: &Roster,
        administrator: &VerifyingKey,
    ) -> Result<GenerationCheckpoint, TransitionError> {
        self.reconstruct(bytes, old_roster, Some(administrator))
            .map(|(checkpoint, _)| checkpoint)
    }

    fn reconstruct(
        &self,
        bytes: &[u8],
        old_roster: &Roster,
        administrator: Option<&VerifyingKey>,
    ) -> Result<(GenerationCheckpoint, Replica), TransitionError> {
        if crate::sha256(bytes) != self.checkpoint {
            return Err(TransitionError::WrongCheckpoint);
        }
        let checkpoint = GenerationCheckpoint::decode(bytes)?;
        if checkpoint.share != self.share
            || checkpoint.generation != self.previous
            || old_roster.membership().share != self.share
            || old_roster.membership().generation != self.previous
        {
            return Err(TransitionError::WrongScope);
        }
        let replica = checkpoint.verify_history(old_roster, administrator)?;
        Ok((checkpoint, replica))
    }

    /// Use a separately trusted administrative key, rather than a sync writer key.
    pub fn sign(&self, administrator: &SigningKey) -> Result<Vec<u8>, TransitionError> {
        self.validate()?;
        let payload = postcard::to_allocvec(self).map_err(|_| TransitionError::Invalid)?;
        let mut wire = administrator
            .sign(&signed_payload(&payload))
            .to_bytes()
            .to_vec();
        wire.extend(payload);
        Ok(wire)
    }

    /// Validate the transition against the locally trusted current generation.
    /// This verifies authorization. Activation must verify the referenced checkpoint.
    pub fn verify(
        wire: &[u8],
        administrator: &VerifyingKey,
        share: [u8; 16],
        current: u64,
    ) -> Result<Self, TransitionError> {
        if wire.len() > MAX_TRANSITION_BYTES {
            return Err(TransitionError::Invalid);
        }
        let (signature, payload) = wire
            .split_first_chunk::<64>()
            .ok_or(TransitionError::Invalid)?;
        administrator
            .verify_strict(&signed_payload(payload), &Signature::from_bytes(signature))
            .map_err(|_| TransitionError::BadSignature)?;
        let (transition, rest) =
            postcard::take_from_bytes::<Self>(payload).map_err(|_| TransitionError::Invalid)?;
        let canonical = postcard::to_allocvec(&transition).map_err(|_| TransitionError::Invalid)?;
        if !rest.is_empty() || canonical != payload {
            return Err(TransitionError::Invalid);
        }
        transition.validate()?;
        if transition.share != share || transition.previous != current {
            return Err(TransitionError::WrongScope);
        }
        Ok(transition)
    }

    fn validate(&self) -> Result<(), TransitionError> {
        if self.previous == 0
            || self.previous.checked_add(1) != Some(self.next)
            || self.members.len() > MAX_MEMBERS
            || !self.members.values().any(|role| *role == Role::Writer)
            || self
                .members
                .keys()
                .any(|peer| VerifyingKey::from_bytes(peer).map_or(true, |key| key.is_weak()))
        {
            return Err(TransitionError::Invalid);
        }
        Ok(())
    }
}

fn signed_payload(payload: &[u8]) -> Vec<u8> {
    [DOMAIN, payload].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::replica::{Change, Entry};

    #[test]
    fn transition_authenticates_scope_checkpoint_and_membership() {
        let admin = SigningKey::from_bytes(&[1; 32]);
        let writer = SigningKey::from_bytes(&[2; 32]);
        let reader = SigningKey::from_bytes(&[3; 32]);
        let transition = GenerationTransition {
            share: [12; 16],
            previous: 9,
            next: 10,
            checkpoint: crate::sha256(b"checkpoint"),
            members: [
                (writer.verifying_key().to_bytes(), Role::Writer),
                (reader.verifying_key().to_bytes(), Role::Reader),
            ]
            .into(),
        };
        let mut wire = transition.sign(&admin).unwrap();
        let verify = |wire: &[u8], share, generation| {
            GenerationTransition::verify(wire, &admin.verifying_key(), share, generation)
        };
        assert_eq!(verify(&wire, transition.share, 9), Ok(transition.clone()));
        assert_eq!(
            verify(&wire, transition.share, 10),
            Err(TransitionError::WrongScope)
        );
        assert_eq!(verify(&wire, [13; 16], 9), Err(TransitionError::WrongScope));
        assert_eq!(
            GenerationTransition::verify(&wire, &writer.verifying_key(), transition.share, 9),
            Err(TransitionError::BadSignature)
        );
        *wire.last_mut().unwrap() ^= 1;
        assert_eq!(
            verify(&wire, transition.share, 9),
            Err(TransitionError::BadSignature)
        );
        let mut invalid = transition;
        invalid.next = 11;
        assert_eq!(invalid.sign(&admin), Err(TransitionError::Invalid));
        invalid.next = 10;
        invalid.members.retain(|_, role| *role == Role::Reader);
        assert_eq!(invalid.sign(&admin), Err(TransitionError::Invalid));
    }

    #[test]
    fn removed_writer_cannot_inject_an_event_into_the_next_generation() {
        let admin = SigningKey::from_bytes(&[51; 32]);
        let retained = SigningKey::from_bytes(&[52; 32]);
        let removed = SigningKey::from_bytes(&[53; 32]);
        let share = [54; 16];
        let old = Roster::new(
            share,
            1,
            [
                (retained.verifying_key().to_bytes(), Role::Writer),
                (removed.verifying_key().to_bytes(), Role::Writer),
            ]
            .into(),
        );
        let checkpoint = GenerationCheckpoint {
            version: GenerationCheckpoint::VERSION,
            share,
            generation: 1,
            frontier: VersionVector::new(),
            events: Vec::new(),
            signed_events: Vec::new(),
            heads: Vec::new(),
            protected: Vec::new(),
            archives: Vec::new(),
            prior: None,
        };
        let bytes = checkpoint.encode().unwrap();
        let transition = GenerationTransition {
            share,
            previous: 1,
            next: 2,
            checkpoint: crate::sha256(&bytes),
            members: [(retained.verifying_key().to_bytes(), Role::Writer)].into(),
        };
        let wire = transition.sign(&admin).unwrap();
        let temporary = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(temporary.path().join("files")).unwrap();
        let mut next =
            GenerationBaseline::load(&wire, &bytes, &admin.verifying_key(), &old, &blobs).unwrap();
        let event = |key: &SigningKey| Event {
            id: EventId {
                peer: key.verifying_key().to_bytes(),
                sequence: 1,
            },
            context: VersionVector::new(),
            object: [55; 16],
            change: Change::Create(Entry {
                parent: None,
                name: "chart".into(),
                kind: EntryKind::Directory,
            }),
        };
        let stale_new = Roster::new(
            share,
            2,
            [
                (retained.verifying_key().to_bytes(), Role::Writer),
                (removed.verifying_key().to_bytes(), Role::Writer),
            ]
            .into(),
        );
        let forged = stale_new.sign_event(&removed, &event(&removed)).unwrap();
        assert!(matches!(
            next.receive(&forged),
            Err(BaselineError::Authentication(AuthError::UnknownPeer))
        ));
        let old_scope = old.sign_event(&removed, &event(&removed)).unwrap();
        assert!(matches!(
            next.receive(&old_scope),
            Err(BaselineError::Authentication(AuthError::WrongScope))
        ));
        let valid = stale_new.sign_event(&retained, &event(&retained)).unwrap();
        assert_eq!(next.receive(&valid).unwrap(), Apply::Added);
    }

    #[test]
    fn legacy_checkpoint_decodes_and_later_generation_requires_ancestry() {
        let admin = SigningKey::from_bytes(&[81; 32]);
        let writer = SigningKey::from_bytes(&[82; 32]);
        let share = [83; 16];
        let roster = Roster::new(
            share,
            1,
            [(writer.verifying_key().to_bytes(), Role::Writer)].into(),
        );
        let legacy = LegacyCheckpoint {
            version: 2,
            share,
            generation: 1,
            frontier: VersionVector::new(),
            events: Vec::new(),
            signed_events: Vec::new(),
            heads: Vec::new(),
            protected: Vec::new(),
            archives: Vec::new(),
        };
        let bytes = postcard::to_allocvec(&legacy).unwrap();
        let decoded = GenerationCheckpoint::decode(&bytes).unwrap();
        assert_eq!(decoded.version, 2);
        assert!(decoded.prior.is_none());
        assert_eq!(decoded.encode().unwrap(), bytes);
        let transition = GenerationTransition {
            share,
            previous: 1,
            next: 2,
            checkpoint: crate::sha256(&bytes),
            members: roster.roles().clone(),
        };
        assert_eq!(
            transition.verify_checkpoint(&bytes, &roster).unwrap(),
            decoded
        );
        // Keep the directory alive while loading the old on-disk format.
        let root = tempfile::tempdir().unwrap();
        let blobs = BlobStore::open(root.path().join("blobs")).unwrap();
        assert!(GenerationBaseline::load(
            &transition.sign(&admin).unwrap(),
            &bytes,
            &admin.verifying_key(),
            &roster,
            &blobs
        )
        .is_ok());

        let mut second = decoded;
        second.version = GenerationCheckpoint::VERSION;
        second.generation = 2;
        let second_roster = Roster::new(share, 2, roster.roles().clone());
        let second_bytes = second.encode().unwrap();
        let second_transition = GenerationTransition {
            share,
            previous: 2,
            next: 3,
            checkpoint: crate::sha256(&second_bytes),
            members: second_roster.roles().clone(),
        };
        assert_eq!(
            second_transition.verify_checkpoint_with_authority(
                &second_bytes,
                &second_roster,
                &admin.verifying_key()
            ),
            Err(TransitionError::InvalidHistory)
        );
        second.prior = Some(Box::new(GenerationAncestor {
            previous_roles: roster.roles().clone(),
            transition_wire: transition.sign(&admin).unwrap(),
            checkpoint_bytes: bytes,
        }));
        let second_bytes = second.encode().unwrap();
        let second_transition = GenerationTransition {
            checkpoint: crate::sha256(&second_bytes),
            ..second_transition
        };
        assert!(second_transition
            .verify_checkpoint_with_authority(&second_bytes, &second_roster, &admin.verifying_key())
            .is_ok());
        second.prior.as_mut().unwrap().checkpoint_bytes[0] ^= 1;
        let damaged = second.encode().unwrap();
        let damaged_transition = GenerationTransition {
            checkpoint: crate::sha256(&damaged),
            ..second_transition
        };
        assert!(damaged_transition
            .verify_checkpoint_with_authority(&damaged, &second_roster, &admin.verifying_key())
            .is_err());
    }
}
