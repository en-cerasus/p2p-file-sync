use p2p_sync_core::{
    projection::{PathIssue, Projection},
    replica::{
        Apply, Change, Entry, EntryKind, Event, EventId, ObjectId, PeerId, Reject, Replica,
        ReplicaSnapshot, VersionVector,
    },
};

const ROOT: ObjectId = [10; 16];
const REMOVED: ObjectId = [11; 16];
const RECREATED: ObjectId = [12; 16];
const CONFLICT: ObjectId = [13; 16];

fn id(peer: u8, sequence: u64) -> EventId {
    EventId {
        peer: [peer; 32],
        sequence,
    }
}

fn entry(name: &str, parent: Option<ObjectId>, kind: EntryKind) -> Entry {
    Entry {
        parent,
        name: name.into(),
        kind,
    }
}

fn event(id: EventId, context: &[(PeerId, u64)], object: ObjectId, change: Change) -> Event {
    Event {
        id,
        context: context.iter().copied().collect(),
        object,
        change,
    }
}

fn add(replica: &mut Replica, event: Event) {
    assert_eq!(replica.apply(event), Ok(Apply::Added));
}

#[test]
fn snapshot_preserves_deletion_collision_conflict_and_future_causality() {
    let a = [1; 32];
    let b = [2; 32];
    let c = [3; 32];
    let mut original = Replica::default();
    let root = event(
        id(1, 1),
        &[],
        ROOT,
        Change::Create(entry("songs", None, EntryKind::Directory)),
    );
    let first = event(
        id(1, 2),
        &[(a, 1)],
        REMOVED,
        Change::Create(entry("song.tja", Some(ROOT), EntryKind::File([20; 32]))),
    );
    let renamed = event(
        id(1, 3),
        &[(a, 2)],
        REMOVED,
        Change::Revise {
            base: first.id,
            entry: Some(entry("old-song.tja", Some(ROOT), EntryKind::File([21; 32]))),
        },
    );
    let removed = event(
        id(1, 4),
        &[(a, 3)],
        REMOVED,
        Change::Revise {
            base: renamed.id,
            entry: None,
        },
    );
    let recreated = event(
        id(1, 5),
        &[(a, 4)],
        RECREATED,
        Change::Create(entry("old-song.tja", Some(ROOT), EntryKind::File([22; 32]))),
    );
    let conflict_base = event(
        id(2, 1),
        &[(a, 5)],
        CONFLICT,
        Change::Create(entry("branch.tja", Some(ROOT), EntryKind::File([23; 32]))),
    );
    let left = event(
        id(1, 6),
        &[(a, 5), (b, 1)],
        CONFLICT,
        Change::Revise {
            base: conflict_base.id,
            entry: Some(entry("left.tja", Some(ROOT), EntryKind::File([24; 32]))),
        },
    );
    let right = event(
        id(3, 1),
        &[(a, 5), (b, 1)],
        CONFLICT,
        Change::Revise {
            base: conflict_base.id,
            entry: Some(entry("right.tja", Some(ROOT), EntryKind::File([25; 32]))),
        },
    );
    for item in [
        &root,
        &first,
        &renamed,
        &removed,
        &recreated,
        &conflict_base,
        &left,
        &right,
    ] {
        add(&mut original, item.clone());
    }

    let snapshot = ReplicaSnapshot::capture(&original);
    let with_reference = ReplicaSnapshot::capture_with_references(&original, [renamed.id]).unwrap();
    assert_eq!(with_reference.references, vec![renamed.clone()]);
    let referenced_restore = with_reference.restore().unwrap();
    assert_eq!(referenced_restore.get(renamed.id), Some(&renamed));
    assert_eq!(
        referenced_restore
            .heads(REMOVED)
            .map(|head| head.id)
            .collect::<Vec<_>>(),
        vec![removed.id]
    );
    assert!(ReplicaSnapshot::capture_with_references(&original, [id(1, 99)]).is_err());
    let retained: std::collections::BTreeSet<_> = snapshot
        .heads
        .iter()
        .chain(&snapshot.anchors)
        .map(|event| event.id)
        .collect();
    assert!(retained.len() < 8);
    assert!(snapshot
        .deleted_names
        .iter()
        .any(|name| name.tombstone == removed.id && name.entry.name == "old-song.tja"));
    let mut restored = snapshot.restore().unwrap();
    assert_eq!(restored.clock(), original.clock());
    for object in [ROOT, REMOVED, RECREATED, CONFLICT] {
        assert_eq!(
            original
                .heads(object)
                .map(|event| event.id)
                .collect::<Vec<_>>(),
            restored
                .heads(object)
                .map(|event| event.id)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            Projection::new(&original).path(object),
            Projection::new(&restored).path(object)
        );
        assert_eq!(original.has_conflict(object), restored.has_conflict(object));
    }
    assert_eq!(
        Projection::new(&restored).path(REMOVED),
        Err(PathIssue::Deleted(REMOVED))
    );
    assert_eq!(
        Projection::new(&restored).path(RECREATED),
        Ok(vec!["songs", "old-song.tja"])
    );
    assert_eq!(
        Projection::new(&restored).path(CONFLICT),
        Err(PathIssue::Divergent(CONFLICT))
    );
    assert_eq!(
        ReplicaSnapshot::capture(&restored).deleted_names,
        snapshot.deleted_names
    );
    assert_eq!(
        Projection::at(&restored, &snapshot.frontier).path(RECREATED),
        Projection::new(&original).path(RECREATED)
    );

    let bases = [left.id, right.id].into_iter().collect();
    let resolved = event(
        id(1, 7),
        &[(a, 6), (b, 1), (c, 1)],
        CONFLICT,
        Change::Resolve {
            bases,
            entry: Some(entry("merged.tja", Some(ROOT), EntryKind::File([26; 32]))),
        },
    );
    add(&mut original, resolved.clone());
    add(&mut restored, resolved);
    assert_eq!(
        Projection::new(&restored).path(CONFLICT),
        Ok(vec!["songs", "merged.tja"])
    );
    assert_eq!(
        Projection::new(&original).path(CONFLICT),
        Projection::new(&restored).path(CONFLICT)
    );
    let second_snapshot = ReplicaSnapshot::capture(&restored);
    let second_restore = second_snapshot.restore().unwrap();
    assert_eq!(
        Projection::new(&second_restore).path(CONFLICT),
        Ok(vec!["songs", "merged.tja"])
    );
    assert_eq!(second_snapshot.deleted_names, snapshot.deleted_names);
    assert_eq!(restored.apply(renamed), Err(Reject::InvalidSequence));
    let old_context = event(
        id(2, 2),
        &[(a, 3), (b, 1)],
        [14; 16],
        Change::Create(entry("stale.tja", Some(ROOT), EntryKind::File([27; 32]))),
    );
    assert_eq!(restored.apply(old_context), Err(Reject::InvalidContext));
}

#[test]
fn snapshot_rejects_missing_author_anchor_and_bad_head() {
    let mut replica = Replica::default();
    add(
        &mut replica,
        event(
            id(1, 1),
            &[],
            ROOT,
            Change::Create(entry("songs", None, EntryKind::Directory)),
        ),
    );
    let snapshot = ReplicaSnapshot::capture(&replica);
    let mut missing = snapshot.clone();
    missing.anchors.clear();
    assert!(missing.restore().is_err());
    let mut invalid = snapshot;
    invalid.heads[0].context = VersionVector::from([([1; 32], 1)]);
    assert!(invalid.restore().is_err());
}
