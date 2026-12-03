use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

pub type PeerId = [u8; 32];
pub type ObjectId = [u8; 16];
pub type ContentHash = [u8; 32];
pub type VersionVector = BTreeMap<PeerId, u64>;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct EventId {
    pub peer: PeerId,
    pub sequence: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum EntryKind {
    File(ContentHash),
    Directory,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Entry {
    pub parent: Option<ObjectId>,
    pub name: String,
    pub kind: EntryKind,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Change {
    Create(Entry),
    Revise {
        base: EventId,
        entry: Option<Entry>,
    },
    Resolve {
        bases: BTreeSet<EventId>,
        entry: Option<Entry>,
    },
}

impl Change {
    pub fn entry(&self) -> Option<&Entry> {
        match self {
            Self::Create(entry) => Some(entry),
            Self::Revise { entry, .. } | Self::Resolve { entry, .. } => entry.as_ref(),
        }
    }
}

/// One event in a single share and membership generation. The caller must
/// authenticate author, share, generation, and payload before handing it over.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Event {
    pub id: EventId,
    pub context: VersionVector,
    pub object: ObjectId,
    pub change: Change,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Apply {
    Added,
    Duplicate,
    MissingDependencies(Vec<EventId>),
}

#[derive(Debug, Eq, PartialEq)]
pub enum Reject {
    InvalidSequence,
    InvalidContext,
    InvalidBasis,
    InvalidEntry,
    EventIdReuse,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ReplicaSnapshot {
    pub version: u8,
    pub frontier: VersionVector,
    /// Current branches, including deletion heads. These seed future path and
    /// conflict resolution without replaying superseded events.
    pub heads: Vec<Event>,
    /// Each author's last event supplies the context needed to validate the
    /// first event following this frontier.
    pub anchors: Vec<Event>,
    /// Local recovery metadata may still refer to an older event. Such
    /// events remain addressable but do not participate in visible heads.
    pub references: Vec<Event>,
    /// The last named entries behind a deletion head preserve old paths even
    /// if the events carrying those names are removed from the journal.
    pub deleted_names: Vec<DeletedName>,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct DeletedName {
    pub tombstone: EventId,
    pub entry: Entry,
}

#[derive(Debug, Eq, PartialEq)]
pub enum SnapshotError {
    Invalid,
}

impl ReplicaSnapshot {
    pub const VERSION: u8 = 2;

    pub fn capture(replica: &Replica) -> Self {
        let mut heads: Vec<_> = replica
            .objects()
            .flat_map(|object| replica.heads(object).cloned())
            .collect();
        heads.sort_unstable_by_key(|event| event.id);
        let anchors = replica
            .clock
            .iter()
            .map(|(&peer, &sequence)| replica.events[&EventId { peer, sequence }].clone())
            .collect();
        let head_ids: BTreeSet<_> = heads.iter().map(|event| event.id).collect();
        let mut deleted_names: BTreeSet<_> = replica
            .deleted_names
            .iter()
            .filter(|name| head_ids.contains(&name.tombstone))
            .cloned()
            .collect();
        for head in &heads {
            if head.change.entry().is_none() {
                collect_deleted_names(replica, head.id, &head.change, &mut deleted_names);
            }
        }
        Self {
            version: Self::VERSION,
            frontier: replica.clock.clone(),
            heads,
            anchors,
            references: Vec::new(),
            deleted_names: deleted_names.into_iter().collect(),
        }
    }

    pub fn capture_with_references(
        replica: &Replica,
        references: impl IntoIterator<Item = EventId>,
    ) -> Result<Self, SnapshotError> {
        let mut snapshot = Self::capture(replica);
        let retained: BTreeSet<_> = snapshot
            .heads
            .iter()
            .chain(&snapshot.anchors)
            .map(|event| event.id)
            .collect();
        let mut extra = Vec::new();
        for id in references.into_iter().collect::<BTreeSet<_>>() {
            if retained.contains(&id) {
                continue;
            }
            extra.push(replica.get(id).ok_or(SnapshotError::Invalid)?.clone());
        }
        snapshot.references = extra;
        Ok(snapshot)
    }

    /// Restore the causal state at this floor. Authentication of the snapshot
    /// and proof that it matches the old signed history are caller duties.
    pub fn restore(&self) -> Result<Replica, SnapshotError> {
        if self.version != Self::VERSION
            || self.frontier.values().any(|&sequence| sequence == 0)
            || self.anchors.len() != self.frontier.len()
        {
            return Err(SnapshotError::Invalid);
        }
        let mut events = BTreeMap::<EventId, Event>::new();
        let mut previous = None;
        for anchor in &self.anchors {
            if previous.is_some_and(|peer| peer >= anchor.id.peer)
                || self.frontier.get(&anchor.id.peer) != Some(&anchor.id.sequence)
                || !event_within_frontier(anchor, &self.frontier)
            {
                return Err(SnapshotError::Invalid);
            }
            previous = Some(anchor.id.peer);
            events.insert(anchor.id, anchor.clone());
        }
        let mut heads = BTreeMap::<ObjectId, BTreeSet<EventId>>::new();
        let mut history = BTreeMap::<ObjectId, Vec<EventId>>::new();
        let mut previous = None;
        for head in &self.heads {
            if previous.is_some_and(|id| id >= head.id)
                || !event_within_frontier(head, &self.frontier)
                || events
                    .get(&head.id)
                    .is_some_and(|existing| existing != head)
            {
                return Err(SnapshotError::Invalid);
            }
            previous = Some(head.id);
            events.insert(head.id, head.clone());
            heads.entry(head.object).or_default().insert(head.id);
            history.entry(head.object).or_default().push(head.id);
        }
        let mut previous = None;
        for reference in &self.references {
            if previous.is_some_and(|id| id >= reference.id)
                || !event_within_frontier(reference, &self.frontier)
                || events.contains_key(&reference.id)
            {
                return Err(SnapshotError::Invalid);
            }
            previous = Some(reference.id);
            events.insert(reference.id, reference.clone());
        }
        for ids in heads.values() {
            for id in ids {
                if ids
                    .iter()
                    .any(|other| other != id && covers(&events[id].context, *other))
                {
                    return Err(SnapshotError::Invalid);
                }
            }
        }
        let mut previous = None;
        for name in &self.deleted_names {
            if previous.is_some_and(|last| last >= name)
                || events.get(&name.tombstone).is_none_or(|event| {
                    event.change.entry().is_some()
                        || !heads
                            .get(&event.object)
                            .is_some_and(|ids| ids.contains(&name.tombstone))
                })
                || crate::names::validate_component(&name.entry.name).is_err()
            {
                return Err(SnapshotError::Invalid);
            }
            previous = Some(name);
        }
        Ok(Replica {
            clock: self.frontier.clone(),
            events,
            history,
            heads,
            deleted_names: self.deleted_names.iter().cloned().collect(),
            snapshot_floor: Some(self.frontier.clone()),
        })
    }
}

fn event_within_frontier(event: &Event, frontier: &VersionVector) -> bool {
    event.id.sequence != 0
        && frontier
            .get(&event.id.peer)
            .is_some_and(|&sequence| sequence >= event.id.sequence)
        && event
            .context
            .get(&event.id.peer)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            == Some(event.id.sequence)
        && event.context.iter().all(|(&peer, &sequence)| {
            sequence != 0 && frontier.get(&peer).is_some_and(|&end| sequence <= end)
        })
}

fn collect_deleted_names(
    replica: &Replica,
    tombstone: EventId,
    change: &Change,
    names: &mut BTreeSet<DeletedName>,
) {
    let mut pending: Vec<_> = match change {
        Change::Create(_) => Vec::new(),
        Change::Revise { base, .. } => vec![*base],
        Change::Resolve { bases, .. } => bases.iter().copied().collect(),
    };
    let mut seen = BTreeSet::new();
    while let Some(base) = pending.pop() {
        if !seen.insert(base) {
            continue;
        }
        if let Some(event) = replica.get(base) {
            if let Some(entry) = event.change.entry() {
                names.insert(DeletedName {
                    tombstone,
                    entry: entry.clone(),
                });
            } else {
                match &event.change {
                    Change::Create(_) => {}
                    Change::Revise { base, .. } => pending.push(*base),
                    Change::Resolve { bases, .. } => pending.extend(bases.iter().copied()),
                }
            }
        }
    }
}

/// In-memory causal index. The event log retains superseded versions for
/// reconstruction and conflict recovery.
#[derive(Default)]
pub struct Replica {
    clock: VersionVector,
    events: BTreeMap<EventId, Event>,
    history: BTreeMap<ObjectId, Vec<EventId>>,
    heads: BTreeMap<ObjectId, BTreeSet<EventId>>,
    deleted_names: BTreeSet<DeletedName>,
    snapshot_floor: Option<VersionVector>,
}

impl Replica {
    pub fn clock(&self) -> &VersionVector {
        &self.clock
    }

    pub fn get(&self, id: EventId) -> Option<&Event> {
        self.events.get(&id)
    }

    pub fn objects(&self) -> impl Iterator<Item = ObjectId> + '_ {
        self.heads.keys().copied()
    }

    pub fn heads(&self, object: ObjectId) -> impl Iterator<Item = &Event> {
        self.heads
            .get(&object)
            .into_iter()
            .flatten()
            .map(|id| &self.events[id])
    }

    /// Multiple identical heads retain their causal identities but do not
    /// require user intervention.
    pub fn has_conflict(&self, object: ObjectId) -> bool {
        let mut heads = self.heads(object);
        let Some(first) = heads.next() else {
            return false;
        };
        heads.any(|head| head.change.entry() != first.change.entry())
    }

    /// Missing events can be retried without any change to local state.
    /// Each reported ID is the highest required sequence for that peer.
    pub fn apply(&mut self, event: Event) -> Result<Apply, Reject> {
        let result = self.validate(&event)?;
        if result == Apply::Added {
            self.record(event);
        }
        Ok(result)
    }

    pub(crate) fn validate(&self, event: &Event) -> Result<Apply, Reject> {
        if let Some(existing) = self.events.get(&event.id) {
            return if existing == event {
                Ok(Apply::Duplicate)
            } else {
                Err(Reject::EventIdReuse)
            };
        }

        if let Some(floor) = &self.snapshot_floor {
            if event.id.sequence <= clock_at(floor, event.id.peer) {
                return Err(Reject::InvalidSequence);
            }
            if floor
                .iter()
                .any(|(&peer, &sequence)| clock_at(&event.context, peer) < sequence)
            {
                return Err(Reject::InvalidContext);
            }
        }

        if let Some(entry) = event.change.entry() {
            if entry.parent == Some(event.object)
                || crate::names::validate_component(&entry.name).is_err()
            {
                return Err(Reject::InvalidEntry);
            }
        }

        let predecessor = clock_at(&event.context, event.id.peer);
        if predecessor.checked_add(1) != Some(event.id.sequence) {
            return Err(Reject::InvalidSequence);
        }
        if event.context.values().any(|&sequence| sequence == 0) {
            return Err(Reject::InvalidContext);
        }

        let frontiers = event
            .context
            .iter()
            .map(|(&peer, &sequence)| EventId { peer, sequence });
        let missing: Vec<_> = frontiers
            .clone()
            .filter(|id| !covers(&self.clock, *id))
            .collect();
        if !missing.is_empty() {
            return Ok(Apply::MissingDependencies(missing));
        }

        for id in frontiers {
            if self.events[&id]
                .context
                .iter()
                .any(|(&peer, &sequence)| clock_at(&event.context, peer) < sequence)
            {
                return Err(Reject::InvalidContext);
            }
        }

        let visible_heads = self.heads_at(event.object, &event.context);
        let valid = match &event.change {
            Change::Create(_) => visible_heads.is_empty(),
            Change::Revise { base, .. } => visible_heads.len() == 1 && visible_heads.contains(base),
            Change::Resolve { bases, .. } => visible_heads.len() >= 2 && &visible_heads == bases,
        };
        if !valid {
            return Err(Reject::InvalidBasis);
        }

        Ok(Apply::Added)
    }

    pub(crate) fn record(&mut self, event: Event) {
        let heads = self.heads.entry(event.object).or_default();
        heads.retain(|id| !covers(&event.context, *id));
        heads.insert(event.id);
        self.history.entry(event.object).or_default().push(event.id);
        self.clock.insert(event.id.peer, event.id.sequence);
        self.events.insert(event.id, event);
    }

    pub(crate) fn heads_at(&self, object: ObjectId, context: &VersionVector) -> BTreeSet<EventId> {
        if self.snapshot_floor.as_ref().is_some_and(|floor| {
            floor
                .iter()
                .any(|(&peer, &sequence)| clock_at(context, peer) < sequence)
        }) {
            return BTreeSet::new();
        }
        let mut heads = BTreeSet::new();
        if let Some(history) = self.history.get(&object) {
            // History is applied in causal order, including when different
            // replicas choose a different order for concurrent operations.
            for &id in history.iter().filter(|id| covers(context, **id)) {
                heads.retain(|head| !covers(&self.events[&id].context, *head));
                heads.insert(id);
            }
        }
        heads
    }
}

fn clock_at(clock: &VersionVector, peer: PeerId) -> u64 {
    clock.get(&peer).copied().unwrap_or_default()
}

fn covers(clock: &VersionVector, id: EventId) -> bool {
    clock_at(clock, id.peer) >= id.sequence
}
