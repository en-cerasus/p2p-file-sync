use p2p_sync_core::{
    auth::{PeerSigningKey, Role, Roster},
    blob::{Blob, BlobStore},
    publish::{publish_file, revise_file, PublishError},
    replica::EntryKind,
    sha256,
    store::Store,
};

#[test]
fn selected_files_are_verified_and_signed_and_names_are_collision_checked() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("selected.tja");
    let data = b"TITLE:Selected chart";
    std::fs::write(&source, data).unwrap();

    let key = PeerSigningKey::from_bytes(&[11; 32]);
    let peer = key.verifying_key().to_bytes();
    let roster = Roster::new([4; 16], 1, [(peer, Role::Writer)].into());
    let blobs = BlobStore::open(directory.path().join("completed")).unwrap();
    let mut store = Store::open(":memory:", roster.membership().clone()).unwrap();
    let id = publish_file(&source, &mut store, &roster, &key, &blobs, None, "譜面.tja").unwrap();
    let event = roster
        .verify_event(store.signed_event(id).unwrap())
        .unwrap();
    let hash = sha256(data);
    assert_eq!(event.change.entry().unwrap().kind, EntryKind::File(hash));
    assert!(blobs
        .open_verified(Blob {
            hash,
            length: data.len() as u64
        })
        .is_ok());
    assert_eq!(
        publish_file(&source, &mut store, &roster, &key, &blobs, None, "譜面.TJA").unwrap(),
        id
    );

    std::fs::write(&source, b"different file").unwrap();
    assert!(matches!(
        publish_file(&source, &mut store, &roster, &key, &blobs, None, "譜面.TJA"),
        Err(PublishError::NameConflict)
    ));
    assert_eq!(store.replica().clock()[&peer], 1);

    let readonly = Roster::new([4; 16], 1, [(peer, Role::Reader)].into());
    assert!(matches!(
        publish_file(
            &source,
            &mut store,
            &readonly,
            &key,
            &blobs,
            None,
            "別の譜面.tja"
        ),
        Err(PublishError::Auth(_))
    ));
}

#[test]
fn updates_and_tombstones_share_the_same_object_and_retain_previous_versions() {
    use p2p_sync_core::generation::{CheckpointDataError, GenerationTransition, TransitionError};
    use std::time::SystemTime;
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("song.tja");
    std::fs::write(&source, b"first").unwrap();
    let key = PeerSigningKey::from_bytes(&[11; 32]);
    let peer = key.verifying_key().to_bytes();
    let roster = Roster::new([4; 16], 1, [(peer, Role::Writer)].into());
    let blobs = BlobStore::open(directory.path().join("completed")).unwrap();
    let database = directory.path().join("sync.db");
    let mut store = Store::open(&database, roster.membership().clone()).unwrap();

    let first = publish_file(&source, &mut store, &roster, &key, &blobs, None, "song.tja").unwrap();
    let object = store.replica().get(first).unwrap().object;
    assert_eq!(
        revise_file(Some(&source), &mut store, &roster, &key, &blobs, first).unwrap(),
        first
    );

    std::fs::write(&source, b"second").unwrap();
    let second = revise_file(Some(&source), &mut store, &roster, &key, &blobs, first).unwrap();
    assert_eq!(store.replica().get(second).unwrap().object, object);
    assert!(matches!(
        revise_file(None, &mut store, &roster, &key, &blobs, first),
        Err(PublishError::StaleBase)
    ));

    let last = revise_file(None, &mut store, &roster, &key, &blobs, second).unwrap();
    let removal = roster
        .verify_event(store.signed_event(last).unwrap())
        .unwrap();
    assert_eq!(removal.object, object);
    assert!(removal.change.entry().is_none());
    assert_eq!(store.replica().clock()[&peer], 3);
    drop(store);
    let mut store = Store::open(&database, roster.membership().clone()).unwrap();
    let history = store.archives(SystemTime::now()).unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].event, second);
    assert_eq!(history[0].replaced_by, last);
    assert_eq!(history[1].event, first);
    assert_eq!(history[1].replaced_by, second);
    assert_eq!(history[1].path, Some(vec!["song.tja".into()]));
    assert_eq!(store.protections().count(), 2);
    assert!(store
        .protections()
        .all(|protection| protection.can_release(store.replica().clock())));
    let checkpoint = store.generation_checkpoint(SystemTime::now()).unwrap();
    assert_eq!(checkpoint.heads, [last]);
    assert!(checkpoint
        .events
        .iter()
        .any(|event| event.id == last && event.change.entry().is_none()));
    assert!(checkpoint.events.iter().any(|event| event.id == first));
    assert_eq!(checkpoint.archives, history);
    let mut bytes = checkpoint.encode().unwrap();
    let administrator = PeerSigningKey::from_bytes(&[27; 32]);
    let transition = GenerationTransition {
        share: checkpoint.share,
        previous: checkpoint.generation,
        next: checkpoint.generation + 1,
        checkpoint: sha256(&bytes),
        members: [(peer, Role::Writer)].into(),
    };
    let wire = transition.sign(&administrator).unwrap();
    let verified =
        GenerationTransition::verify(&wire, &administrator.verifying_key(), checkpoint.share, 1)
            .unwrap();
    let authenticated = verified.verify_checkpoint(&bytes, &roster).unwrap();
    assert_eq!(authenticated, checkpoint);
    *bytes.last_mut().unwrap() ^= 1;
    assert_eq!(
        verified.verify_checkpoint(&bytes, &roster),
        Err(TransitionError::WrongCheckpoint)
    );
    let mut inconsistent = authenticated.clone();
    inconsistent.heads.clear();
    let bytes = inconsistent.encode().unwrap();
    let transition = GenerationTransition {
        checkpoint: sha256(&bytes),
        ..transition
    };
    let signed = transition.sign(&administrator).unwrap();
    let verified = GenerationTransition::verify(
        &signed,
        &administrator.verifying_key(),
        authenticated.share,
        1,
    )
    .unwrap();
    assert_eq!(
        verified.verify_checkpoint(&bytes, &roster),
        Err(TransitionError::InvalidHistory),
    );
    let staged = BlobStore::open(directory.path().join("staged")).unwrap();
    let empty = BlobStore::open(directory.path().join("empty")).unwrap();
    assert!(matches!(
        authenticated.stage_contents(&empty, &staged),
        Err(CheckpointDataError::Content { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound
    ));
    assert_eq!(authenticated.stage_contents(&blobs, &staged).unwrap(), 2);
    assert_eq!(authenticated.stage_contents(&empty, &staged).unwrap(), 2);
    let archived = history[0].content;
    assert!(staged.open_verified(archived).is_ok());
    let name: String = archived
        .hash
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    std::fs::write(directory.path().join("staged").join(name), b"changed").unwrap();
    assert!(matches!(
        authenticated.stage_contents(&blobs, &staged),
        Err(CheckpointDataError::Content { hash, source })
            if hash == archived.hash && source.kind() == std::io::ErrorKind::InvalidData
    ));
    assert_eq!(std::fs::read(source).unwrap(), b"second");
    for contents in [b"first".as_slice(), b"second".as_slice()] {
        assert!(blobs
            .open_verified(Blob {
                hash: sha256(contents),
                length: contents.len() as u64
            })
            .is_ok());
    }
}

#[test]
fn archived_file_restoration_reuses_identity_and_rejects_a_stale_review() {
    use p2p_sync_core::publish::restore_archived_file;
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("song.tja");
    std::fs::write(&source, b"first").unwrap();
    let key = PeerSigningKey::from_bytes(&[19; 32]);
    let peer = key.verifying_key().to_bytes();
    let roster = Roster::new([4; 16], 1, [(peer, Role::Writer)].into());
    let blobs = BlobStore::open(directory.path().join("files")).unwrap();
    let mut store = Store::open(":memory:", roster.membership().clone()).unwrap();
    let first = publish_file(&source, &mut store, &roster, &key, &blobs, None, "song.tja").unwrap();
    let object = store.replica().get(first).unwrap().object;
    std::fs::write(&source, b"second").unwrap();
    let second = revise_file(Some(&source), &mut store, &roster, &key, &blobs, first).unwrap();
    let deletion = revise_file(None, &mut store, &roster, &key, &blobs, second).unwrap();
    assert!(matches!(
        restore_archived_file(&mut store, &roster, &key, &blobs, first, second),
        Err(PublishError::StaleBase)
    ));
    let restored =
        restore_archived_file(&mut store, &roster, &key, &blobs, first, deletion).unwrap();
    let event = roster
        .verify_event(store.signed_event(restored).unwrap())
        .unwrap();
    assert_eq!(event.object, object);
    assert_eq!(
        event.change.entry().unwrap().kind,
        p2p_sync_core::replica::EntryKind::File(sha256(b"first"))
    );
    assert!(store
        .replica()
        .get(deletion)
        .unwrap()
        .change
        .entry()
        .is_none());
    assert_eq!(
        store.archives(std::time::SystemTime::now()).unwrap().len(),
        2
    );
    let reverted =
        restore_archived_file(&mut store, &roster, &key, &blobs, second, restored).unwrap();
    assert_eq!(store.replica().get(reverted).unwrap().object, object);
    assert_eq!(
        store.archives(std::time::SystemTime::now()).unwrap().len(),
        3
    );
}

#[test]
fn migration_baseline_rejects_old_events_and_preserves_deleted_identity() {
    use p2p_sync_core::{
        catchup::{outgoing_page, receive_page, CatchupError},
        generation::{BaselineError, GenerationBaseline, GenerationTransition},
        replica::{Apply, Change, Entry, EntryKind, Event, EventId, Reject},
        wire::serve_pull,
    };
    let folder = tempfile::tempdir().unwrap();
    let source = folder.path().join("song.tja");
    std::fs::write(&source, b"song").unwrap();
    let blobs = BlobStore::open(folder.path().join("files")).unwrap();
    let author = PeerSigningKey::from_bytes(&[31; 32]);
    let replacement = PeerSigningKey::from_bytes(&[32; 32]);
    let administrator = PeerSigningKey::from_bytes(&[33; 32]);
    let old_peer = author.verifying_key().to_bytes();
    let new_peer = replacement.verifying_key().to_bytes();
    let roster = Roster::new([4; 16], 1, [(old_peer, Role::Writer)].into());
    let mut store = Store::open(":memory:", roster.membership().clone()).unwrap();
    let first = publish_file(
        &source, &mut store, &roster, &author, &blobs, None, "song.tja",
    )
    .unwrap();
    let deleted = revise_file(None, &mut store, &roster, &author, &blobs, first).unwrap();
    let object = store.replica().get(deleted).unwrap().object;
    let checkpoint = store
        .generation_checkpoint(std::time::SystemTime::now())
        .unwrap();
    let bytes = checkpoint.encode().unwrap();
    let members = [(new_peer, Role::Writer)].into();
    let transition = GenerationTransition {
        share: [4; 16],
        previous: 1,
        next: 2,
        checkpoint: sha256(&bytes),
        members,
    }
    .sign(&administrator)
    .unwrap();
    let load = || {
        GenerationBaseline::load(
            &transition,
            &bytes,
            &administrator.verifying_key(),
            &roster,
            &blobs,
        )
        .unwrap()
    };
    let mut baseline = load();
    assert!(matches!(
        baseline.receive(store.signed_event(first).unwrap()),
        Err(BaselineError::Authentication(_))
    ));
    let current = Roster::new([4; 16], 2, [(new_peer, Role::Writer)].into());
    let mut event = Event {
        id: EventId {
            peer: new_peer,
            sequence: 1,
        },
        context: Default::default(),
        object,
        change: Change::Create(Entry {
            parent: None,
            name: "song.tja".into(),
            kind: EntryKind::File(sha256(b"song")),
        }),
    };
    let signed = current.sign_event(&replacement, &event).unwrap();
    assert!(matches!(
        baseline.receive(&signed),
        Err(BaselineError::BeforeBaseline)
    ));
    event.context = checkpoint.frontier;
    let signed = current.sign_event(&replacement, &event).unwrap();
    assert!(matches!(
        baseline.receive(&signed),
        Err(BaselineError::Rejected(Reject::InvalidBasis))
    ));
    assert_eq!(baseline.replica().heads(object).next().unwrap().id, deleted);
    event.object = [98; 16];
    let signed = current.sign_event(&replacement, &event).unwrap();
    assert_eq!(baseline.receive(&signed).unwrap(), Apply::Added);
    let database = folder.path().join("new-generation.db");
    let mut migrated = Store::open_with_baseline(&database, load()).unwrap();
    assert_eq!(
        current.receive(&mut migrated, &signed).unwrap(),
        Apply::Added
    );
    assert_eq!(
        migrated
            .archives(std::time::SystemTime::now())
            .unwrap()
            .len(),
        1
    );
    drop(migrated);
    assert!(matches!(
        Store::open(&database, current.membership().clone()),
        Err(p2p_sync_core::store::StoreError::WrongBaseline)
    ));
    let mut migrated = Store::open_with_baseline(&database, load()).unwrap();
    assert_eq!(migrated.replica().get(event.id), Some(&event));
    assert_eq!(migrated.replica().heads(object).next().unwrap().id, deleted);
    let inherited = event.context.clone();
    let page = outgoing_page(&mut migrated, &inherited).unwrap();
    assert_eq!(page.events, vec![signed.as_slice()]);
    assert!(!page.has_more);
    let mut other =
        Store::open_with_baseline(folder.path().join("second-generation-peer.db"), load()).unwrap();
    let received = receive_page(&mut other, &current, &page.events).unwrap();
    assert_eq!(received.added, 1);
    assert_eq!(other.replica().get(event.id), Some(&event));
    assert!(matches!(
        outgoing_page(&mut migrated, &Default::default()),
        Err(CatchupError::BeforeBaseline)
    ));
    let request = [b"P2P1".as_slice(), &[1], &0_u32.to_be_bytes()].concat();
    let mut stream = std::io::Cursor::new(request.clone());
    serve_pull(&mut stream, &mut migrated).unwrap();
    assert_eq!(
        &stream.into_inner()[request.len()..],
        [b"P2P1".as_slice(), &[18], &0_u32.to_be_bytes()].concat()
    );
    let mut invented = inherited;
    invented.insert(old_peer, deleted.sequence + 1);
    assert!(matches!(
        outgoing_page(&mut migrated, &invented),
        Err(CatchupError::InvalidFrontier)
    ));
    assert_eq!(
        migrated
            .archives(std::time::SystemTime::now())
            .unwrap()
            .len(),
        1
    );
    let occupied = folder.path().join("existing-generation.db");
    let mut existing = Store::open(&occupied, current.membership().clone()).unwrap();
    publish_file(
        &source,
        &mut existing,
        &current,
        &replacement,
        &blobs,
        None,
        "existing.tja",
    )
    .unwrap();
    assert!(matches!(
        Store::open_with_baseline(&occupied, load()),
        Err(p2p_sync_core::store::StoreError::WrongBaseline)
    ));
}

#[test]
fn repeated_generation_keeps_revoked_peers_signed_history() {
    use p2p_sync_core::generation::{GenerationBaseline, GenerationTransition};
    let folder = tempfile::tempdir().unwrap();
    let blobs = BlobStore::open(folder.path().join("files")).unwrap();
    let retained = PeerSigningKey::from_bytes(&[71; 32]);
    let removed = PeerSigningKey::from_bytes(&[72; 32]);
    let newcomer = PeerSigningKey::from_bytes(&[73; 32]);
    let admin = PeerSigningKey::from_bytes(&[74; 32]);
    let share = [75; 16];
    let first_roster = Roster::new(share, 1, [
        (retained.verifying_key().to_bytes(), Role::Writer),
        (removed.verifying_key().to_bytes(), Role::Writer),
    ].into());
    let first_file = folder.path().join("first.tja");
    std::fs::write(&first_file, b"first").unwrap();
    let mut first = Store::open(folder.path().join("first.db"),
        first_roster.membership().clone()).unwrap();
    let first_id = publish_file(&first_file, &mut first, &first_roster,
        &removed, &blobs, None, "first.tja").unwrap();
    let first_checkpoint = first.generation_checkpoint(std::time::SystemTime::now()).unwrap();
    let first_bytes = first_checkpoint.encode().unwrap();
    let second_roles = [(retained.verifying_key().to_bytes(), Role::Writer)].into();
    let first_transition = GenerationTransition { share, previous: 1, next: 2,
        checkpoint: sha256(&first_bytes), members: second_roles }.sign(&admin).unwrap();
    let second_baseline = GenerationBaseline::load(&first_transition, &first_bytes,
        &admin.verifying_key(), &first_roster, &blobs).unwrap();
    let second_roster = Roster::new(share, 2,
        [(retained.verifying_key().to_bytes(), Role::Writer)].into());
    let mut second = Store::open_with_baseline(folder.path().join("second.db"),
        second_baseline).unwrap();
    let second_file = folder.path().join("second.tja");
    std::fs::write(&second_file, b"second").unwrap();
    let second_id = publish_file(&second_file, &mut second, &second_roster,
        &retained, &blobs, None, "second.tja").unwrap();
    let second_checkpoint = second.generation_checkpoint(std::time::SystemTime::now()).unwrap();
    assert_eq!(second_checkpoint.events.len(), 2);
    let second_bytes = second_checkpoint.encode().unwrap();
    let second_transition = GenerationTransition { share, previous: 2, next: 3,
        checkpoint: sha256(&second_bytes), members: [
            (retained.verifying_key().to_bytes(), Role::Writer),
            (newcomer.verifying_key().to_bytes(), Role::Reader),
        ].into() }.sign(&admin).unwrap();
    let third = GenerationBaseline::load(&second_transition, &second_bytes,
        &admin.verifying_key(), &second_roster, &blobs).unwrap();
    assert!(third.replica().get(first_id).is_some());
    assert!(third.replica().get(second_id).is_some());
    assert_eq!(third.replica().clock(), &second_checkpoint.frontier);
    drop(second);
    let reopened = Store::open_with_baseline(folder.path().join("second.db"),
        GenerationBaseline::load(&first_transition, &first_bytes,
            &admin.verifying_key(), &first_roster, &blobs).unwrap()).unwrap();
    assert!(reopened.replica().get(first_id).is_some());
    assert!(reopened.replica().get(second_id).is_some());
}

#[test]
fn shared_move_keeps_the_file_identity_and_hash_and_refuses_collisions() {
    use p2p_sync_core::{
        projection::Projection,
        publish::{publish_tree, relocate_file, relocate_file_with_content},
    };
    let folder = tempfile::tempdir().unwrap();
    let root = folder.path().join("share");
    std::fs::create_dir_all(root.join("folder")).unwrap();
    std::fs::write(root.join("song.tja"), b"song").unwrap();
    std::fs::write(root.join("folder/taken.tja"), b"taken").unwrap();
    let key = PeerSigningKey::from_bytes(&[15; 32]);
    let peer = key.verifying_key().to_bytes();
    let roster = Roster::new([8; 16], 1, [(peer, Role::Writer)].into());
    let blobs = BlobStore::open(folder.path().join("files")).unwrap();
    let mut store = Store::open(":memory:", roster.membership().clone()).unwrap();
    publish_tree(&root, &mut store, &roster, &key, &blobs).unwrap();
    let (object, base) = store
        .replica()
        .objects()
        .find_map(|id| {
            let head = store.replica().heads(id).next()?;
            (head.change.entry()?.name == "song.tja").then_some((id, head.id))
        })
        .unwrap();
    let parent = store
        .replica()
        .objects()
        .find(|&id| {
            Projection::new(store.replica())
                .path(id)
                .is_ok_and(|path| path == ["folder"])
        })
        .unwrap();
    assert!(matches!(
        relocate_file(&mut store, &roster, &key, base, Some(parent), "TAKEN.tja"),
        Err(PublishError::NameConflict)
    ));
    let id = relocate_file(&mut store, &roster, &key, base, Some(parent), "renamed.tja").unwrap();
    assert_eq!(store.replica().get(id).unwrap().object, object);
    assert_eq!(
        store
            .replica()
            .get(base)
            .unwrap()
            .change
            .entry()
            .unwrap()
            .kind,
        store
            .replica()
            .get(id)
            .unwrap()
            .change
            .entry()
            .unwrap()
            .kind,
    );
    assert_eq!(
        Projection::new(store.replica()).path(object).unwrap(),
        ["folder", "renamed.tja"]
    );
    assert_eq!(store.protections().count(), 0);
    assert_eq!(std::fs::read(root.join("song.tja")).unwrap(), b"song");

    let changed = b"song with edits";
    let replacement = Blob { hash: sha256(changed), length: changed.len() as u64 };
    blobs.put(replacement, &changed[..]).unwrap();
    let revised = relocate_file_with_content(
        &mut store, &roster, &key, &blobs, id, Some(parent), "edited.tja", replacement,
    ).unwrap();
    let event = roster.verify_event(store.signed_event(revised).unwrap()).unwrap();
    assert_eq!(event.object, object);
    assert_eq!(event.change.entry().unwrap().kind, EntryKind::File(replacement.hash));
    assert_eq!(Projection::new(store.replica()).path(object).unwrap(), ["folder", "edited.tja"]);
    assert_eq!(store.protections().count(), 1);
    assert_eq!(std::fs::read(root.join("song.tja")).unwrap(), b"song");
}

#[test]
fn tree_publication_is_repeatable_and_skips_directory_links() {
    use p2p_sync_core::{projection::Projection, publish::publish_tree};
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    std::fs::create_dir_all(source.join("譜面")).unwrap();
    std::fs::create_dir(source.join("空")).unwrap();
    std::fs::write(source.join("譜面/song.tja"), b"song").unwrap();

    let outside = root.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("secret.tja"), b"do not publish").unwrap();
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&outside, source.join("link")).is_ok();
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_dir(&outside, source.join("link")).is_ok();

    let key = PeerSigningKey::from_bytes(&[11; 32]);
    let peer = key.verifying_key().to_bytes();
    let roster = Roster::new([4; 16], 1, [(peer, Role::Writer)].into());
    let blobs = BlobStore::open(root.path().join("completed")).unwrap();
    let mut store = Store::open(":memory:", roster.membership().clone()).unwrap();
    for _ in 0..2 {
        let report = publish_tree(&source, &mut store, &roster, &key, &blobs).unwrap();
        assert_eq!(
            (report.files, report.directories, report.skipped),
            (1, 2, usize::from(linked))
        );
        assert_eq!(store.replica().clock()[&peer], 3);
    }
    let projection = Projection::new(store.replica());
    assert!(store
        .replica()
        .objects()
        .any(|object| projection.path(object) == Ok(vec!["譜面", "song.tja"])));
}

#[test]
fn refresh_updates_changed_files_without_deleting_missing_files_or_reviving_tombstones() {
    use p2p_sync_core::publish::{publish_tree, refresh_tree};
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    std::fs::create_dir(&source).unwrap();
    let chart = source.join("譜面.tja");
    let absent = source.join("removed-locally.tja");
    std::fs::write(&chart, b"old").unwrap();
    std::fs::write(&absent, b"keep").unwrap();
    let key = PeerSigningKey::from_bytes(&[19; 32]);
    let peer = key.verifying_key().to_bytes();
    let roster = Roster::new([4; 16], 1, [(peer, Role::Writer)].into());
    let blobs = BlobStore::open(root.path().join("blobs")).unwrap();
    let mut store = Store::open(":memory:", roster.membership().clone()).unwrap();
    publish_tree(&source, &mut store, &roster, &key, &blobs).unwrap();

    std::fs::write(&chart, b"new").unwrap();
    std::fs::remove_file(absent).unwrap();
    refresh_tree(&source, &mut store, &roster, &key, &blobs).unwrap();
    refresh_tree(&source, &mut store, &roster, &key, &blobs).unwrap();
    assert_eq!(store.replica().clock()[&peer], 3);
    let head = p2p_sync_core::replica::EventId { peer, sequence: 3 };
    assert_eq!(
        store
            .replica()
            .get(head)
            .unwrap()
            .change
            .entry()
            .unwrap()
            .kind,
        EntryKind::File(sha256(b"new"))
    );
    assert_eq!(store.replica().objects().count(), 2);

    revise_file(None, &mut store, &roster, &key, &blobs, head).unwrap();
    assert!(matches!(
        refresh_tree(&source, &mut store, &roster, &key, &blobs),
        Err(PublishError::NameConflict)
    ));
    assert_eq!(store.replica().clock()[&peer], 4);
}
