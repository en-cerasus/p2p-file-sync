use std::{
    collections::BTreeSet,
    io::{self, Seek},
    path::Path,
};

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, File, OpenOptions};

use crate::{
    auth::{AuthError, PeerSigningKey, Roster},
    blob::{Blob, BlobStore},
    chunks::Manifest,
    local_target::open_root,
    materialize::AppliedFile,
    names::{collision_key, NameError},
    projection::Projection,
    replica::{Apply, Change, Entry, EntryKind, Event, EventId, ObjectId, Replica, VersionVector},
    store::{Store, StoreError},
};

#[derive(Debug)]
pub enum PublishError {
    Io(io::Error),
    Store(StoreError),
    Auth(AuthError),
    InvalidName(NameError),
    InvalidParent,
    NameConflict,
    SequenceExhausted,
    StaleBase,
    MissingBaseContent,
    Retry,
    TooDeep,
}

/// Publish a regular file explicitly selected by the local user. The new
/// event is signed only after its content is safely in the completed store.
pub fn publish_file(
    source: &Path,
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    completed: &BlobStore,
    parent: Option<ObjectId>,
    name: &str,
) -> Result<EventId, PublishError> {
    collision_key(name).map_err(PublishError::InvalidName)?;
    let peer = authorize(store, roster, key)?;
    let blob = store_file(source, completed)?;
    publish_entry(
        store,
        roster,
        key,
        peer,
        None,
        Entry {
            parent,
            name: name.into(),
            kind: EntryKind::File(blob.hash),
        },
    )
}

#[derive(Debug, Default)]
pub struct TreeSummary {
    pub files: usize,
    pub directories: usize,
    pub skipped: usize,
}

/// Publish the contents of a user-selected root. Operations are idempotent
/// per entry and a failure leaves already published entries available.
pub fn publish_tree(
    root: &Path,
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    completed: &BlobStore,
) -> Result<TreeSummary, PublishError> {
    scan_tree(root, store, roster, key, completed, false)
}

/// Register new entries and update changed regular files in the selected
/// folder. Missing entries are left as-is.
pub fn refresh_tree(
    root: &Path,
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    completed: &BlobStore,
) -> Result<TreeSummary, PublishError> {
    scan_tree(root, store, roster, key, completed, true)
}

/// Register only the physical ancestor directories of a user-selected file.
/// This lets a reviewed move preserve its file ID without scanning the new
/// file as an unrelated creation first.
pub fn publish_directory_path(
    root: &Path,
    components: &[&str],
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
) -> Result<Option<ObjectId>, PublishError> {
    let peer = authorize(store, roster, key)?;
    let mut directory = open_root(root).map_err(PublishError::Io)?;
    let mut parent = None;
    for &name in components {
        collision_key(name).map_err(PublishError::InvalidName)?;
        directory = directory.open_dir_nofollow(name).map_err(PublishError::Io)?;
        let id = publish_entry(
            store,
            roster,
            key,
            peer,
            None,
            Entry {
                parent,
                name: name.to_owned(),
                kind: EntryKind::Directory,
            },
        )?;
        let event = store.replica().get(id).ok_or(PublishError::Retry)?;
        if event.change.entry().is_none_or(|entry| entry.name != name) {
            return Err(PublishError::NameConflict);
        }
        parent = Some(event.object);
    }
    Ok(parent)
}

fn scan_tree(
    root: &Path,
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    completed: &BlobStore,
    update: bool,
) -> Result<TreeSummary, PublishError> {
    let peer = authorize(store, roster, key)?;
    let directory = open_root(root).map_err(PublishError::Io)?;
    let mut context = TreePublisher {
        store,
        roster,
        key,
        peer,
        completed,
        update,
        summary: TreeSummary::default(),
    };
    context.visit(&directory, None, 0)?;
    Ok(context.summary)
}

struct TreePublisher<'a> {
    store: &'a mut Store,
    roster: &'a Roster,
    key: &'a PeerSigningKey,
    peer: crate::replica::PeerId,
    completed: &'a BlobStore,
    update: bool,
    summary: TreeSummary,
}

impl TreePublisher<'_> {
    fn visit(
        &mut self,
        directory: &Dir,
        parent: Option<ObjectId>,
        depth: usize,
    ) -> Result<(), PublishError> {
        if depth >= 128 {
            return Err(PublishError::TooDeep);
        }
        let mut children = directory
            .entries()
            .map_err(PublishError::Io)?
            .collect::<io::Result<Vec<_>>>()
            .map_err(PublishError::Io)?;
        children.sort_by_cached_key(|entry| entry.file_name());
        let mut names = BTreeSet::new();
        let mut entries = Vec::new();
        for child in children {
            let kind = child.file_type().map_err(PublishError::Io)?;
            if !kind.is_dir() && !kind.is_file() {
                self.summary.skipped += 1;
                continue;
            }
            let name = child
                .file_name()
                .into_string()
                .map_err(|_| PublishError::InvalidName(NameError::InvalidComponent))?;
            if crate::names::recovery_name(&name) {
                self.summary.skipped += 1;
                continue;
            }
            let key = collision_key(&name).map_err(PublishError::InvalidName)?;
            if !names.insert(key) {
                return Err(PublishError::NameConflict);
            }
            entries.push((name, kind));
        }
        for (name, kind) in entries {
            if kind.is_dir() {
                let child = directory
                    .open_dir_nofollow(&name)
                    .map_err(PublishError::Io)?;
                let id = self.add(Entry {
                    parent,
                    name,
                    kind: EntryKind::Directory,
                })?;
                let object = self
                    .store
                    .replica()
                    .get(id)
                    .ok_or(PublishError::Retry)?
                    .object;
                self.summary.directories += 1;
                self.visit(&child, Some(object), depth + 1)?;
            } else {
                let file = open_regular(directory, name.as_ref()).map_err(PublishError::Io)?;
                let blob = store_open_file(file, self.completed)?;
                self.add(Entry {
                    parent,
                    name,
                    kind: EntryKind::File(blob.hash),
                })?;
                self.summary.files += 1;
            }
        }
        Ok(())
    }

    fn add(&mut self, entry: Entry) -> Result<EventId, PublishError> {
        publish_entry(
            self.store,
            self.roster,
            self.key,
            self.peer,
            self.update.then_some(self.completed),
            entry,
        )
    }
}

fn publish_entry(
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    peer: crate::replica::PeerId,
    updates: Option<&BlobStore>,
    entry: Entry,
) -> Result<EventId, PublishError> {
    let parent = entry.parent;
    let name_key = collision_key(&entry.name).map_err(PublishError::InvalidName)?;

    store.refresh().map_err(PublishError::Store)?;
    let replica = store.replica();
    let projection = Projection::new(replica);
    if let Some(parent) = parent {
        if projection.path(parent).is_err()
            || !replica.heads(parent).any(|head| {
                head.change
                    .entry()
                    .is_some_and(|entry| entry.kind == EntryKind::Directory)
            })
        {
            return Err(PublishError::InvalidParent);
        }
    }
    let mut occupied = replica.objects().filter_map(|object| {
        replica.heads(object).find(|head| {
            head.change.entry().is_some_and(|entry| {
                entry.parent == parent
                    && collision_key(&entry.name).is_ok_and(|key| key == name_key)
            })
        })
    });
    if let Some(existing) = occupied.next() {
        if occupied.next().is_some()
            || replica.has_conflict(existing.object)
            || store.signed_event(existing.id).is_none()
        {
            return Err(PublishError::NameConflict);
        }
        let prior = existing.change.entry().ok_or(PublishError::StaleBase)?;
        if prior.kind == entry.kind {
            return Ok(existing.id);
        }
        let base = existing.id;
        let EntryKind::File(hash) = entry.kind else {
            return Err(PublishError::NameConflict);
        };
        drop(occupied);
        if let Some(completed) = updates {
            return revise_content(Some(hash), store, roster, key, peer, completed, base);
        }
        return Err(PublishError::NameConflict);
    }
    drop(occupied);
    if updates.is_some()
        && replica.objects().any(|object| {
            replica.heads(object).any(|head| {
                let matches_path = |base| {
                    replica
                        .get(base)
                        .and_then(|event| event.change.entry())
                        .is_some_and(|prior| {
                            prior.parent == parent
                                && collision_key(&prior.name).is_ok_and(|key| key == name_key)
                        })
                };
                match &head.change {
                    Change::Revise { base, entry: None } => matches_path(*base),
                    Change::Resolve { bases, entry: None } => {
                        bases.iter().copied().any(matches_path)
                    }
                    _ => false,
                }
            })
        })
    {
        return Err(PublishError::NameConflict);
    }
    let mut object = [0; 16];
    getrandom::fill(&mut object)
        .map_err(|error| PublishError::Io(io::Error::other(error.to_string())))?;
    let change = Change::Create(entry);
    append_change(store, roster, key, peer, object, change, None)
}

/// Publish a new version of an existing regular file, or a deletion when
/// source is absent. The previous contents remain in the blob store.
pub fn revise_file(
    source: Option<&Path>,
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    completed: &BlobStore,
    base: EventId,
) -> Result<EventId, PublishError> {
    let peer = authorize(store, roster, key)?;
    let replacement = source.map(|path| store_file(path, completed)).transpose()?;
    revise_content(
        replacement.map(|blob| blob.hash),
        store,
        roster,
        key,
        peer,
        completed,
        base,
    )
}

/// Publish an archived local edit from the frontier known before history
/// recovery. Later remote edits or deletion remain concurrent heads.
pub(crate) fn publish_recovered_revision(
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    completed: &BlobStore,
    base: EventId,
    mut context: VersionVector,
    replacement: Blob,
) -> Result<EventId, PublishError> {
    let peer = authorize(store, roster, key)?;
    store.refresh().map_err(PublishError::Store)?;
    let replica = store.replica();
    advance_recovery_context(replica, peer, &mut context)?;
    let event = replica.get(base).ok_or(PublishError::StaleBase)?;
    let object = event.object;
    let visible = replica.heads_at(object, &context);
    if visible.len() != 1 || !visible.contains(&base)
        || replica.has_conflict(object)
        || store.signed_event(base).is_none()
    {
        return Err(PublishError::StaleBase);
    }
    let Some(entry) = event.change.entry() else { return Err(PublishError::StaleBase) };
    let EntryKind::File(old_hash) = entry.kind else { return Err(PublishError::StaleBase) };
    if replacement.hash == old_hash {
        return Err(PublishError::StaleBase);
    }
    completed.open_verified(replacement).map_err(PublishError::Io)?;
    let old_content = verified_content(completed, old_hash)?;
    let path = Projection::at(replica, &context).path(object)
        .map_err(|_| PublishError::StaleBase)?;
    let previous = AppliedFile {
        event: base,
        contents: Some(old_content),
        path: Some(path.into_iter().map(str::to_owned).collect()),
    };
    let change = Change::Revise {
        base,
        entry: Some(Entry { kind: EntryKind::File(replacement.hash), ..entry.clone() }),
    };
    append_change_at(store, roster, key, peer, object, change, Some(previous), context)
}

/// Reissue an offline file that had no identity at the pre-recovery frontier.
/// Refuse any path used in retained signed history, including a subsequently deleted
/// file, so this operation cannot revive or silently replace another object.
pub(crate) fn publish_recovered_creation(
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    completed: &BlobStore,
    path: &[String],
    context: VersionVector,
    replacement: Blob,
) -> Result<EventId, PublishError> {
    completed.open_verified(replacement).map_err(PublishError::Io)?;
    publish_recovered_entry(store, roster, key, path, context,
        EntryKind::File(replacement.hash), true)
}

/// Keep an archived file's new ancestor at the same recovery frontier. An
/// existing directory is reused only when its identity and path still match.
pub(crate) fn ensure_recovered_directory(
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    path: &[String],
    context: VersionVector,
    archived: bool,
) -> Result<EventId, PublishError> {
    publish_recovered_entry(store, roster, key, path, context, EntryKind::Directory, archived)
}

fn publish_recovered_entry(
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    path: &[String],
    mut context: VersionVector,
    kind: EntryKind,
    allow_create: bool,
) -> Result<EventId, PublishError> {
    let Some((name, ancestors)) = path.split_last() else {
        return Err(PublishError::InvalidParent);
    };
    let target = path.iter().map(|part| collision_key(part))
        .collect::<Result<Vec<_>, _>>().map_err(PublishError::InvalidName)?;
    let peer = authorize(store, roster, key)?;
    store.refresh().map_err(PublishError::Store)?;
    let replica = store.replica();
    advance_recovery_context(replica, peer, &mut context)?;
    let before = Projection::at(replica, &context);
    let current = Projection::new(replica);
    let existing = replica.objects().filter(|&object| {
        before.path(object).ok().and_then(|path| {
            path.into_iter().map(collision_key).collect::<Result<Vec<_>, _>>().ok()
        }).is_some_and(|path| path == target)
    }).collect::<Vec<_>>();
    if !existing.is_empty() {
        let [object] = existing.as_slice() else { return Err(PublishError::NameConflict) };
        if kind != EntryKind::Directory || replica.has_conflict(*object) {
            return Err(PublishError::NameConflict);
        }
        let heads = replica.heads_at(*object, &context);
        if heads.len() != 1 { return Err(PublishError::InvalidParent) }
        let head = *heads.first().expect("one directory head");
        if !replica.get(head).and_then(|event| event.change.entry())
            .is_some_and(|entry| entry.kind == EntryKind::Directory)
            || !replica.heads(*object).all(|event| event.change.entry()
                .is_some_and(|entry| entry.kind == EntryKind::Directory))
            || current.path(*object).ok().and_then(|path| {
                path.into_iter().map(collision_key).collect::<Result<Vec<_>, _>>().ok()
            }).is_none_or(|path| path != target)
        {
            return Err(PublishError::InvalidParent);
        }
        return Ok(head);
    }
    if !allow_create { return Err(PublishError::InvalidParent) }
    let parent = if ancestors.is_empty() {
        None
    } else {
        let parents = replica.objects().filter(|&object| {
            before.path(object).ok().and_then(|path| {
                path.into_iter().map(collision_key).collect::<Result<Vec<_>, _>>().ok()
            }).is_some_and(|path| path == target[..target.len() - 1])
        }).collect::<Vec<_>>();
        let [object] = parents.as_slice() else { return Err(PublishError::InvalidParent) };
        let heads = replica.heads_at(*object, &context);
        if heads.len() != 1 || !replica.get(*heads.first().expect("one parent head"))
            .and_then(|event| event.change.entry())
            .is_some_and(|entry| entry.kind == EntryKind::Directory)
            || current.path(*object).ok().and_then(|path| {
                path.into_iter().map(collision_key).collect::<Result<Vec<_>, _>>().ok()
            }).is_none_or(|path| path != target[..target.len() - 1])
        {
            return Err(PublishError::InvalidParent);
        }
        Some(*object)
    };
    if !current.vacant(parent, name) || !before.vacant(parent, name) {
        return Err(PublishError::NameConflict);
    }
    // Scan superseded entries too: a tombstone may no longer be a head.
    for (author, maximum) in replica.clock() {
        for sequence in 1..=*maximum {
            let event = replica.get(EventId { peer: *author, sequence })
                .ok_or(PublishError::StaleBase)?;
            let Some(entry) = event.change.entry() else { continue };
            if collision_key(&entry.name).ok() != target.last().cloned() {
                continue;
            }
            let same_path = if let Some(ancestor) = entry.parent {
                let historical = Projection::at(replica, &event.context);
                let prefix = historical.path(ancestor).map_err(|_| PublishError::NameConflict)?;
                prefix.into_iter().map(collision_key)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(PublishError::InvalidName)? == target[..target.len() - 1]
            } else {
                target.len() == 1
            };
            if same_path { return Err(PublishError::NameConflict) }
        }
    }
    let mut object = [0; 16];
    getrandom::fill(&mut object)
        .map_err(|error| PublishError::Io(io::Error::other(error.to_string())))?;
    append_change_at(store, roster, key, peer, object,
        Change::Create(Entry { parent, name: name.clone(), kind }), None, context)
}

fn advance_recovery_context(
    replica: &Replica,
    peer: crate::replica::PeerId,
    context: &mut VersionVector,
) -> Result<(), PublishError> {
    let old_local = context.get(&peer).copied().unwrap_or(0);
    let current_local = replica.clock().get(&peer).copied().unwrap_or(0);
    if old_local > current_local || context.iter().any(|(peer, sequence)| {
            replica.clock().get(peer).copied().unwrap_or(0) < *sequence
        })
    {
        return Err(PublishError::StaleBase);
    }
    // Earlier local reissues may have advanced our sequence. None may have
    // learned a remote event beyond this recovery frontier.
    if old_local < current_local {
        for sequence in (old_local + 1)..=current_local {
            let prior = replica.get(EventId { peer, sequence }).ok_or(PublishError::StaleBase)?;
            if prior.context.iter().any(|(other, seen)| {
                *other != peer && *seen > context.get(other).copied().unwrap_or(0)
            }) {
                return Err(PublishError::StaleBase);
            }
        }
    }
    if current_local != 0 {
        context.insert(peer, current_local);
    }
    Ok(())
}

/// Change the shared path of a regular file without changing its identity or bytes.
pub fn relocate_file(
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    base: EventId,
    parent: Option<ObjectId>,
    name: &str,
) -> Result<EventId, PublishError> {
    relocate_content(store, roster, key, base, parent, name, None)
}

/// Publish a path and content change in one signed revision. The replacement
/// must already be safely cached; a peer never observes an intermediate path.
pub fn relocate_file_with_content(
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    completed: &BlobStore,
    base: EventId,
    parent: Option<ObjectId>,
    name: &str,
    replacement: Blob,
) -> Result<EventId, PublishError> {
    completed.open_verified(replacement).map_err(PublishError::Io)?;
    relocate_content(store, roster, key, base, parent, name, Some((completed, replacement)))
}

fn relocate_content(
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    base: EventId,
    parent: Option<ObjectId>,
    name: &str,
    replacement: Option<(&BlobStore, Blob)>,
) -> Result<EventId, PublishError> {
    let peer = authorize(store, roster, key)?;
    let target_key = collision_key(name).map_err(PublishError::InvalidName)?;
    store.refresh().map_err(PublishError::Store)?;
    let replica = store.replica();
    let event = replica.get(base).ok_or(PublishError::StaleBase)?;
    let object = event.object;
    let mut heads = replica.heads(object);
    if heads.next().map(|head| head.id) != Some(base)
        || heads.next().is_some()
        || store.signed_event(base).is_none()
    {
        return Err(PublishError::StaleBase);
    }
    let original = event.change.entry().ok_or(PublishError::StaleBase)?;
    drop(heads);
    let EntryKind::File(hash) = original.kind else {
        return Err(PublishError::StaleBase);
    };
    let projection = Projection::new(replica);
    let old_path = projection
        .path(object)
        .map_err(|_| PublishError::StaleBase)?;
    if let Some(parent) = parent {
        if projection.path(parent).is_err()
            || !replica.heads(parent).any(|head| {
                head.change
                    .entry()
                    .is_some_and(|entry| entry.kind == EntryKind::Directory)
            })
        {
            return Err(PublishError::InvalidParent);
        }
    }
    let new_hash = replacement.map_or(hash, |(_, blob)| blob.hash);
    if original.parent == parent && original.name == name && new_hash == hash {
        return Ok(base);
    }
    let same_slot = original.parent == parent
        && collision_key(&original.name).is_ok_and(|original_key| original_key == target_key);
    if !same_slot && !projection.vacant(parent, name) {
        return Err(PublishError::NameConflict);
    }
    let previous = if let Some((completed, blob)) = replacement.filter(|(_, blob)| blob.hash != hash) {
        completed.open_verified(blob).map_err(PublishError::Io)?;
        Some(AppliedFile {
            event: base,
            contents: Some(verified_content(completed, hash)?),
            path: Some(old_path.into_iter().map(str::to_owned).collect()),
        })
    } else {
        None
    };
    let change = Change::Revise {
        base,
        entry: Some(Entry {
            parent,
            name: name.into(),
            kind: EntryKind::File(new_hash),
        }),
    };
    append_change(store, roster, key, peer, object, change, previous)
}

fn revise_content(
    replacement: Option<crate::replica::ContentHash>,
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    peer: crate::replica::PeerId,
    completed: &BlobStore,
    base: EventId,
) -> Result<EventId, PublishError> {
    store.refresh().map_err(PublishError::Store)?;
    let replica = store.replica();
    let original = replica.get(base).ok_or(PublishError::StaleBase)?;
    let object = original.object;
    let mut heads = replica.heads(object);
    if heads.next().map(|event| event.id) != Some(base)
        || heads.next().is_some()
        || store.signed_event(base).is_none()
    {
        return Err(PublishError::StaleBase);
    }
    drop(heads);
    let path = Projection::new(replica)
        .path(object)
        .map_err(|_| PublishError::StaleBase)?;
    let Some(
        entry @ Entry {
            kind: EntryKind::File(old_hash),
            ..
        },
    ) = original.change.entry()
    else {
        return Err(PublishError::StaleBase);
    };
    let mut old = completed
        .open_candidate(*old_hash)
        .map_err(PublishError::Io)?;
    let metadata = old.metadata().map_err(PublishError::Io)?;
    if !metadata.is_file() {
        return Err(PublishError::MissingBaseContent);
    }
    let old_manifest = Manifest::build(&mut old, metadata.len()).map_err(PublishError::Io)?;
    if old_manifest.file().hash != *old_hash {
        return Err(PublishError::MissingBaseContent);
    }
    if replacement == Some(*old_hash) {
        return Ok(base);
    }

    let updated = replacement.map(|hash| Entry {
        kind: EntryKind::File(hash),
        ..entry.clone()
    });
    let change = Change::Revise {
        base,
        entry: updated,
    };
    let previous = AppliedFile {
        event: base,
        contents: Some(old_manifest.file()),
        path: Some(path.into_iter().map(str::to_owned).collect()),
    };
    append_change(store, roster, key, peer, object, change, Some(previous))
}

/// Resolve exactly the versions reviewed by the caller for a conflicting file.
/// Choosing a deletion head keeps the deletion.
pub fn resolve_file_conflict(
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    completed: &BlobStore,
    choice: EventId,
    reviewed: BTreeSet<EventId>,
) -> Result<EventId, PublishError> {
    let peer = authorize(store, roster, key)?;
    store.refresh().map_err(PublishError::Store)?;
    let replica = store.replica();
    let selected = replica.get(choice).ok_or(PublishError::StaleBase)?;
    let object = selected.object;
    let heads: BTreeSet<_> = replica.heads(object).map(|event| event.id).collect();
    if !replica.has_conflict(object) || heads != reviewed || !heads.contains(&choice) {
        return Err(PublishError::StaleBase);
    }
    let mut verified = BTreeSet::new();
    for head in replica.heads(object) {
        if store.signed_event(head.id).is_none() {
            return Err(PublishError::StaleBase);
        }
        match head.change.entry().map(|entry| &entry.kind) {
            Some(EntryKind::File(hash)) if verified.insert(*hash) => {
                verified_content(completed, *hash)?;
            }
            Some(EntryKind::Directory) => return Err(PublishError::StaleBase),
            _ => {}
        }
    }
    let entry = selected.change.entry().cloned();
    if let Some(entry) = &entry {
        let projection = Projection::new(replica);
        if !projection.available_to(object, entry) {
            return Err(PublishError::NameConflict);
        }
        if let Some(parent) = entry.parent {
            if projection.path(parent).is_err()
                || !replica.heads(parent).any(|head| {
                    head.change
                        .entry()
                        .is_some_and(|entry| entry.kind == EntryKind::Directory)
                })
            {
                return Err(PublishError::InvalidParent);
            }
        }
    }
    append_change(
        store,
        roster,
        key,
        peer,
        object,
        Change::Resolve {
            bases: heads,
            entry,
        },
        None,
    )
}

fn verified_content(
    completed: &BlobStore,
    hash: crate::replica::ContentHash,
) -> Result<Blob, PublishError> {
    let file = completed.open_candidate(hash).map_err(PublishError::Io)?;
    let length = file.metadata().map_err(PublishError::Io)?.len();
    drop(file);
    let blob = Blob { hash, length };
    completed.open_verified(blob).map_err(PublishError::Io)?;
    Ok(blob)
}

/// Restore an unexpired archived file as a revision of the reviewed current
/// head. History is retained and the restored object keeps its identity.
pub fn restore_archived_file(
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    completed: &BlobStore,
    archived: EventId,
    reviewed: EventId,
) -> Result<EventId, PublishError> {
    let peer = authorize(store, roster, key)?;
    store.refresh().map_err(PublishError::Store)?;
    let archive = store
        .archives(std::time::SystemTime::now())
        .map_err(PublishError::Store)?
        .into_iter()
        .find(|archive| archive.event == archived)
        .ok_or(PublishError::StaleBase)?;
    let replica = store.replica();
    let mut heads = replica.heads(archive.object);
    let current = heads.next().ok_or(PublishError::StaleBase)?;
    if current.id != reviewed || heads.next().is_some() {
        return Err(PublishError::StaleBase);
    }
    drop(heads);
    let entry = replica
        .get(archived)
        .and_then(|event| event.change.entry())
        .filter(|entry| entry.kind == EntryKind::File(archive.content.hash))
        .cloned()
        .ok_or(PublishError::StaleBase)?;
    completed
        .open_verified(archive.content)
        .map_err(PublishError::Io)?;
    let projection = Projection::new(replica);
    if !projection.available_to(archive.object, &entry) {
        return Err(PublishError::NameConflict);
    }
    if let Some(parent) = entry.parent {
        if projection.path(parent).is_err()
            || !replica.heads(parent).any(|head| {
                head.change
                    .entry()
                    .is_some_and(|entry| entry.kind == EntryKind::Directory)
            })
        {
            return Err(PublishError::InvalidParent);
        }
    }
    if current.change.entry() == Some(&entry) {
        return Ok(reviewed);
    }
    // Save the replaced current version, just like an ordinary publication.
    let previous = match current.change.entry().map(|entry| &entry.kind) {
        Some(EntryKind::File(hash)) => Some(AppliedFile {
            event: reviewed,
            contents: Some(verified_content(completed, *hash)?),
            path: Some(
                projection
                    .path(archive.object)
                    .map_err(|_| PublishError::StaleBase)?
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
            ),
        }),
        None => None,
        Some(EntryKind::Directory) => return Err(PublishError::StaleBase),
    };
    append_change(
        store,
        roster,
        key,
        peer,
        archive.object,
        Change::Revise {
            base: reviewed,
            entry: Some(entry),
        },
        previous,
    )
}

fn append_change(
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    peer: crate::replica::PeerId,
    object: ObjectId,
    change: Change,
    previous: Option<AppliedFile>,
) -> Result<EventId, PublishError> {
    let context = store.replica().clock().clone();
    append_change_at(store, roster, key, peer, object, change, previous, context)
}

fn append_change_at(
    store: &mut Store,
    roster: &Roster,
    key: &PeerSigningKey,
    peer: crate::replica::PeerId,
    object: ObjectId,
    change: Change,
    previous: Option<AppliedFile>,
    context: crate::replica::VersionVector,
) -> Result<EventId, PublishError> {
    let sequence = context
        .get(&peer)
        .copied()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or(PublishError::SequenceExhausted)?;
    let event = Event {
        id: EventId { peer, sequence },
        context,
        object,
        change,
    };
    let wire = roster.sign_event(key, &event).map_err(PublishError::Auth)?;
    let id = event.id;
    let outcome = if let Some(previous) = previous {
        store
            .apply_publication(event, wire, previous)
            .map_err(PublishError::Store)?
    } else {
        roster.receive(store, &wire).map_err(PublishError::Auth)?
    };
    match outcome {
        Apply::Added | Apply::Duplicate => Ok(id),
        Apply::MissingDependencies(_) => Err(PublishError::Retry),
    }
}

fn authorize(
    store: &Store,
    roster: &Roster,
    key: &PeerSigningKey,
) -> Result<crate::replica::PeerId, PublishError> {
    let peer = key.verifying_key().to_bytes();
    roster.check_writer(&peer).map_err(PublishError::Auth)?;
    if store.membership() != roster.membership() {
        return Err(PublishError::Auth(AuthError::WrongScope));
    }
    Ok(peer)
}

pub(crate) fn store_file(source: &Path, completed: &BlobStore) -> Result<Blob, PublishError> {
    let input = open_selected_file(source).map_err(PublishError::Io)?;
    store_open_file(input, completed)
}

fn store_open_file(mut input: File, completed: &BlobStore) -> Result<Blob, PublishError> {
    let length = input.metadata().map_err(PublishError::Io)?.len();
    let manifest = Manifest::build(&mut input, length).map_err(PublishError::Io)?;
    let blob = manifest.file();
    input.rewind().map_err(PublishError::Io)?;
    completed.put(blob, &mut input).map_err(PublishError::Io)?;
    Ok(blob)
}

fn open_selected_file(path: &Path) -> io::Result<cap_std::fs::File> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing filename"))?;
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let directory = open_root(parent)?;
    open_regular(&directory, name)
}

fn open_regular(directory: &Dir, name: &std::ffi::OsStr) -> io::Result<File> {
    if !directory.symlink_metadata(name)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source is not a regular file",
        ));
    }
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    let file = directory.open_with(name, &options)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source is not a regular file",
        ));
    }
    Ok(file)
}
