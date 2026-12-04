use std::{collections::{BTreeMap, BTreeSet}, fs, io::{self, Read, Seek, SeekFrom, Write}, path::Path};

use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, OpenOptions};
use serde::{Deserialize, Serialize};

use crate::{
    blob::{Blob, BlobStore},
    chunks::Manifest,
    local_target::open_root,
    names::{collision_key, recovery_name},
    projection::Projection,
    replica::{Change, EntryKind, EventId, Replica, VersionVector},
};

#[derive(Debug, Deserialize, Serialize)]
pub struct SourceArchiveReport {
    pub candidates: Vec<Vec<String>>,
    pub files: Vec<ArchivedSourceFile>,
    pub directories: Vec<Vec<String>>,
    pub missing: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_origin: Option<RecoveryOrigin>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RecoveryOrigin {
    pub id: String,
    pub frontier: Vec<RecoveryFrontier>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RecoveryFrontier {
    pub peer: String,
    pub sequence: u64,
}

impl RecoveryOrigin {
    pub(crate) fn from_clock(clock: &VersionVector) -> io::Result<Self> {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|error| io::Error::other(error.to_string()))?;
        Ok(Self {
            id: id.iter().map(|byte| format!("{byte:02x}")).collect(),
            frontier: clock.iter().map(|(peer, sequence)| RecoveryFrontier {
                peer: peer.iter().map(|byte| format!("{byte:02x}")).collect(),
                sequence: *sequence,
            }).collect(),
        })
    }

    pub(crate) fn context(&self) -> io::Result<VersionVector> {
        let valid_hex = |value: &str, bytes: usize| {
            value.len() == bytes * 2 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        };
        if !valid_hex(&self.id, 16) || self.frontier.len() > 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid recovery origin"));
        }
        let mut clock = VersionVector::new();
        for head in &self.frontier {
            if !valid_hex(&head.peer, 32) || head.sequence == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid recovery frontier"));
            }
            let bytes = (0..32).map(|index| {
                u8::from_str_radix(&head.peer[index * 2..index * 2 + 2], 16)
            }).collect::<Result<Vec<_>, _>>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid recovery peer"))?;
            let peer: [u8; 32] = bytes.try_into().expect("32 parsed bytes");
            if clock.insert(peer, head.sequence).is_some() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "duplicate recovery peer"));
            }
        }
        Ok(clock)
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ArchivedSourceFile {
    pub path: Vec<String>,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SourceAdoptionPreview {
    pub files: Vec<AdoptionCandidate>,
    pub directories: Vec<AdoptionCandidate>,
    pub missing: Vec<Vec<String>>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct AdoptionCandidate {
    pub path: Vec<String>,
    pub status: AdoptionStatus,
    pub current_versions: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdoptionStatus {
    Identical,
    Different,
    DeletedPath,
    TypeConflict,
    Ambiguous,
    UnmatchedPath,
}

/// Compare verified archived files with current signed heads. No archived
/// content is published, moved, or applied by this preview.
pub(crate) fn preview_adoption(report: &SourceArchiveReport, replica: &Replica)
    -> SourceAdoptionPreview
{
    let projection = Projection::new(replica);
    let mut current = BTreeMap::<Vec<String>, Vec<(EventId, EntryKind)>>::new();
    let mut deleted = BTreeMap::<Vec<String>, Vec<EventId>>::new();
    let mut unresolved = false;
    let mut unresolved_paths = BTreeSet::<Vec<String>>::new();
    for object in replica.objects() {
        let heads: Vec<_> = replica.heads(object).collect();
        if heads.iter().any(|head| head.change.entry().is_some()) {
            match projection.path(object) {
                Ok(path) => {
                    if let Some(key) = path_key(path.into_iter()) {
                        for head in &heads {
                            if let Some(entry) = head.change.entry() {
                                current.entry(key.clone()).or_default()
                                    .push((head.id, entry.kind.clone()));
                            }
                        }
                    } else {
                        unresolved = true;
                    }
                }
                Err(_) => {
                    for head in &heads {
                        let Some(entry) = head.change.entry() else { continue };
                        let mut path = if let Some(parent) = entry.parent {
                            match projection.path(parent) {
                                Ok(path) => path.into_iter().map(str::to_owned).collect::<Vec<_>>(),
                                Err(_) => { unresolved = true; continue }
                            }
                        } else {
                            Vec::new()
                        };
                        path.push(entry.name.clone());
                        if let Some(key) = path_key(path.iter().map(String::as_str)) {
                            unresolved_paths.insert(key);
                        } else {
                            unresolved = true;
                        }
                    }
                },
            }
        }
        for head in heads {
            if head.change.entry().is_some() { continue; }
            let bases: Vec<EventId> = match &head.change {
                Change::Revise { base, .. } => vec![*base],
                Change::Resolve { bases, .. } => bases.iter().copied().collect(),
                Change::Create(_) => Vec::new(),
            };
            for base in bases {
                let Some(entry) = replica.get(base).and_then(|event| event.change.entry()) else {
                    continue;
                };
                let mut path = if let Some(parent) = entry.parent {
                    let Ok(path) = projection.path(parent) else { continue };
                    path.into_iter().map(str::to_owned).collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                path.push(entry.name.clone());
                if let Some(key) = path_key(path.iter().map(String::as_str)) {
                    deleted.entry(key).or_default().push(head.id);
                }
            }
        }
    }
    let files = report.files.iter().map(|file| {
        let key = path_key(file.path.iter().map(String::as_str));
        let matches = key.as_ref().and_then(|key| current.get(key));
        let tombstones = key.as_ref().and_then(|key| deleted.get(key));
        let versions = matches.map(|heads| heads.iter().map(|(id, _)| format_event(*id)).collect())
            .or_else(|| tombstones.map(|heads| heads.iter().map(|id| format_event(*id)).collect()))
            .unwrap_or_default();
        let status = if key.as_ref().is_some_and(|key| unresolved_paths.iter()
            .any(|path| key.starts_with(path) || path.starts_with(key))) {
            AdoptionStatus::Ambiguous
        } else { match matches {
            Some(_) if tombstones.is_some() => AdoptionStatus::Ambiguous,
            Some(heads) if heads.len() == 1 => match &heads[0].1 {
                EntryKind::File(hash) => {
                    let expected: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
                    if expected == file.sha256 { AdoptionStatus::Identical }
                    else { AdoptionStatus::Different }
                }
                EntryKind::Directory => AdoptionStatus::TypeConflict,
            },
            Some(_) => AdoptionStatus::Ambiguous,
            None if tombstones.is_some() => AdoptionStatus::DeletedPath,
            None if unresolved => AdoptionStatus::Ambiguous,
            None => AdoptionStatus::UnmatchedPath,
        }};
        AdoptionCandidate { path: file.path.clone(), status, current_versions: versions }
    }).collect();
    let directories = report.directories.iter().map(|path| {
        let key = path_key(path.iter().map(String::as_str));
        let matches = key.as_ref().and_then(|key| current.get(key));
        let tombstones = key.as_ref().and_then(|key| deleted.get(key));
        let versions = matches.map(|heads| heads.iter().map(|(id, _)| format_event(*id)).collect())
            .or_else(|| tombstones.map(|heads| heads.iter().map(|id| format_event(*id)).collect()))
            .unwrap_or_default();
        let status = if key.as_ref().is_some_and(|key| unresolved_paths.iter()
            .any(|path| key.starts_with(path) || path.starts_with(key))) {
            AdoptionStatus::Ambiguous
        } else { match matches {
            Some(_) if tombstones.is_some() => AdoptionStatus::Ambiguous,
            Some(heads) if heads.len() == 1 => match &heads[0].1 {
                EntryKind::Directory => AdoptionStatus::Identical,
                EntryKind::File(_) => AdoptionStatus::TypeConflict,
            },
            Some(_) => AdoptionStatus::Ambiguous,
            None if tombstones.is_some() => AdoptionStatus::DeletedPath,
            None if unresolved => AdoptionStatus::Ambiguous,
            None => AdoptionStatus::UnmatchedPath,
        }};
        AdoptionCandidate { path: path.clone(), status, current_versions: versions }
    }).collect();
    SourceAdoptionPreview { files, directories, missing: report.missing.clone() }
}

fn path_key<'a>(components: impl Iterator<Item = &'a str>) -> Option<Vec<String>> {
    components.map(|name| collision_key(name).ok()).collect()
}

fn format_event(id: EventId) -> String {
    let peer: String = id.peer.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{peer}:{}", id.sequence)
}

/// Save physical review candidates without modifying the source or emitting
/// an event. A missing manifest means this new archive is incomplete.
pub(crate) fn archive(root: &Path, replica: &Replica, output: &Path,
                      recovery_origin: Option<RecoveryOrigin>)
    -> io::Result<SourceArchiveReport>
{
    let paths = candidates(root, replica)?;
    fs::create_dir(output)?;
    let source = open_root(root)?;
    let saved = output.join("source");
    fs::create_dir(&saved)?;
    let mut report = SourceArchiveReport {
        candidates: paths.clone(), files: Vec::new(), directories: Vec::new(), missing: Vec::new(),
        recovery_origin,
    };
    let mut covered = Vec::<Vec<String>>::new();
    for path in paths {
        if covered.iter().any(|parent| path.starts_with(parent)) {
            continue;
        }
        if copy_candidate(&source, &saved, &path, &mut report)? {
            covered.push(path);
        }
    }
    let manifest = serde_json::to_vec_pretty(&report).map_err(io::Error::other)?;
    let mut file = fs::OpenOptions::new().write(true).create_new(true)
        .open(output.join("manifest.json"))?;
    file.write_all(&manifest)?;
    file.sync_all()?;
    Ok(report)
}

/// Recheck every copied file against the manifest without trusting a path
/// from the manifest to escape the archive's `source` directory.
pub fn verify_archive(output: &Path) -> io::Result<SourceArchiveReport> {
    let archive = open_root(output)?;
    if !archive.symlink_metadata("manifest.json")?.is_file()
        || !archive.symlink_metadata("source")?.is_dir()
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid archive layout"));
    }
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    let file = archive.open_with("manifest.json", &options)?;
    if file.metadata()?.len() > 8 * 1024 * 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "archive manifest too large"));
    }
    let mut bytes = Vec::new();
    file.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 8 * 1024 * 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "archive manifest too large"));
    }
    let report: SourceArchiveReport = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid archive manifest"))?;
    if let Some(origin) = &report.recovery_origin {
        origin.context()?;
    }
    let root = archive.open_dir_nofollow("source")?;
    let mut seen = BTreeSet::new();
    let mut expected_directories = BTreeSet::new();
    for entry in &report.files {
        validate_archive_path(&entry.path)?;
        if !seen.insert(entry.path.clone()) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "duplicate archive file"));
        }
        for length in 1..entry.path.len() {
            expected_directories.insert(entry.path[..length].to_vec());
        }
        let (name, parents) = entry.path.split_last().expect("validated nonempty path");
        let mut directory = root.try_clone()?;
        for parent in parents {
            directory = directory.open_dir_nofollow(parent)?;
        }
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No);
        let mut file = directory.open_with(name, &options)?;
        let length = file.metadata()?.len();
        if length != entry.bytes {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "archive file size changed"));
        }
        let hash = Manifest::build(&mut file, length)?.file().hash;
        let expected: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
        if expected != entry.sha256 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "archive file hash changed"));
        }
    }
    for path in &report.directories {
        validate_archive_path(path)?;
        expected_directories.insert(path.clone());
        for length in 1..path.len() {
            expected_directories.insert(path[..length].to_vec());
        }
        let mut directory = root.try_clone()?;
        for name in path {
            directory = directory.open_dir_nofollow(name)?;
        }
    }
    for path in report.candidates.iter().chain(&report.missing) {
        validate_archive_path(path)?;
    }
    let mut actual_files = BTreeSet::new();
    let mut actual_directories = BTreeSet::new();
    scan_archive_tree(&root, &mut Vec::new(), &mut actual_files,
                      &mut actual_directories, 0)?;
    if seen != actual_files || expected_directories != actual_directories {
        return Err(io::Error::new(io::ErrorKind::InvalidData,
            "archive contents do not match manifest"));
    }
    Ok(report)
}

/// Check that the supported physical source tree still matches a complete
/// archive made with an empty replica. This reads the source without copying
/// or following symbolic links, so edits after archiving block activation.
pub(crate) fn verify_source_matches_full_archive(root: &Path, archive: &Path) -> io::Result<()> {
    let report = verify_archive(archive)?;
    if report.recovery_origin.is_some()
        || candidates(root, &Replica::default())? != report.candidates
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "source changed after archive"));
    }
    let root = open_root(root)?;
    for entry in &report.files {
        validate_archive_path(&entry.path)?;
        let (name, parents) = entry.path.split_last().expect("validated path");
        let mut directory = root.try_clone()?;
        for parent in parents {
            directory = directory.open_dir_nofollow(parent)?;
        }
        let mut options = OpenOptions::new();
        options.read(true).follow(FollowSymlinks::No);
        let mut file = directory.open_with(name, &options)?;
        let length = file.metadata()?.len();
        if length != entry.bytes {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "source size changed"));
        }
        let hash = Manifest::build(&mut file, length)?.file().hash;
        let expected: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
        if expected != entry.sha256 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "source content changed"));
        }
    }
    Ok(())
}

/// Reopen one verified manifest entry without following links and cache the
/// exact bytes that will be referenced by a signed recovery revision.
pub(crate) fn cache_archived_file(output: &Path, entry: &ArchivedSourceFile,
                                  completed: &BlobStore) -> io::Result<Blob> {
    validate_archive_path(&entry.path)?;
    let archive = open_root(output)?.open_dir_nofollow("source")?;
    let (name, parents) = entry.path.split_last().expect("validated path");
    let mut directory = archive;
    for parent in parents {
        directory = directory.open_dir_nofollow(parent)?;
    }
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    let mut file = directory.open_with(name, &options)?;
    let length = file.metadata()?.len();
    if length != entry.bytes {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "archived file size changed"));
    }
    let blob = Manifest::build(&mut file, length)?.file();
    let hash: String = blob.hash.iter().map(|byte| format!("{byte:02x}")).collect();
    if hash != entry.sha256 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "archived file hash changed"));
    }
    file.rewind()?;
    completed.put(blob, &mut file)?;
    Ok(blob)
}

fn scan_archive_tree(directory: &Dir, prefix: &mut Vec<String>,
                     files: &mut BTreeSet<Vec<String>>,
                     directories: &mut BTreeSet<Vec<String>>,
                     depth: usize) -> io::Result<()> {
    if depth >= 128 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "archive tree too deep"));
    }
    let mut children = directory.entries()?.collect::<io::Result<Vec<_>>>()?;
    children.sort_by_cached_key(|entry| entry.file_name());
    let mut names = BTreeSet::new();
    for child in children {
        let name = child.file_name().into_string()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid archive name"))?;
        let key = collision_key(&name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid archive name"))?;
        if !names.insert(key) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "archive name collision"));
        }
        let kind = directory.symlink_metadata(&name)?.file_type();
        prefix.push(name.clone());
        if kind.is_dir() {
            directories.insert(prefix.clone());
            scan_archive_tree(&directory.open_dir_nofollow(&name)?, prefix,
                              files, directories, depth + 1)?;
        } else if kind.is_file() {
            files.insert(prefix.clone());
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidData,
                "unsupported archive item"));
        }
        prefix.pop();
    }
    Ok(())
}

fn validate_archive_path(path: &[String]) -> io::Result<()> {
    if path.is_empty() || path.len() > 128 || path.iter().any(|name| collision_key(name).is_err()) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid archive path"));
    }
    Ok(())
}

/// Returns true when a directory covers all nested candidates.
fn copy_candidate(root: &Dir, output: &Path, path: &[String],
                  report: &mut SourceArchiveReport) -> io::Result<bool> {
    let (name, parents) = path.split_last().ok_or_else(|| io::Error::other("empty candidate"))?;
    let mut directory = root.try_clone()?;
    for parent in parents {
        match directory.open_dir_nofollow(parent) {
            Ok(next) => directory = next,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                report.missing.push(path.to_vec());
                return Ok(false);
            }
            Err(error) => return Err(error),
        }
    }
    let kind = match directory.symlink_metadata(name) {
        Ok(metadata) => metadata.file_type(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            report.missing.push(path.to_vec());
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    let target = path.iter().fold(output.to_path_buf(), |base, name| base.join(name));
    if kind.is_dir() {
        let child = directory.open_dir_nofollow(name)?;
        copy_directory(&child, &target, path, report, 0)?;
        Ok(true)
    } else if kind.is_file() {
        copy_file(&directory, name, &target, path, report)?;
        Ok(false)
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported source item"))
    }
}

fn copy_directory(source: &Dir, target: &Path, path: &[String],
                  report: &mut SourceArchiveReport, depth: usize) -> io::Result<()> {
    if depth >= 128 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "source tree too deep"));
    }
    fs::create_dir_all(target)?;
    report.directories.push(path.to_vec());
    let mut children = source.entries()?.collect::<io::Result<Vec<_>>>()?;
    children.sort_by_cached_key(|entry| entry.file_name());
    for entry in children {
        let name = entry.file_name().into_string()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid source name"))?;
        if recovery_name(&name) { continue; }
        collision_key(&name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid source name"))?;
        let mut child_path = path.to_vec();
        child_path.push(name.clone());
        let child_target = target.join(&name);
        let kind = source.symlink_metadata(&name)?.file_type();
        if kind.is_dir() {
            copy_directory(&source.open_dir_nofollow(&name)?, &child_target,
                           &child_path, report, depth + 1)?;
        } else if kind.is_file() {
            copy_file(source, &name, &child_target, &child_path, report)?;
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported source item"));
        }
    }
    Ok(())
}

fn copy_file(source: &Dir, name: &str, target: &Path, path: &[String],
             report: &mut SourceArchiveReport) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No);
    let mut input = source.open_with(name, &options)?;
    fs::create_dir_all(target.parent().ok_or_else(|| io::Error::other("missing parent"))?)?;
    let mut output = fs::OpenOptions::new().read(true).write(true)
        .create_new(true).open(target)?;
    let length = io::copy(&mut input, &mut output)?;
    output.sync_all()?;
    input.seek(SeekFrom::Start(0))?;
    let original = Manifest::build(&mut input, length)?.file();
    output.seek(SeekFrom::Start(0))?;
    let copied = Manifest::build(&mut output, length)?.file();
    if original.hash != copied.hash {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "source changed during archive"));
    }
    report.files.push(ArchivedSourceFile {
        path: path.to_vec(), bytes: length,
        sha256: original.hash.iter().map(|byte| format!("{byte:02x}")).collect(),
    });
    Ok(())
}

/// Compare a physical source folder with the recovered shared heads without
/// storing blobs or publishing events. Each returned path needs user review.
pub(crate) fn candidates(root: &Path, replica: &Replica) -> io::Result<Vec<Vec<String>>> {
    let projection = Projection::new(replica);
    let mut expected = BTreeMap::new();
    for object in replica.objects() {
        let mut heads = replica.heads(object);
        let Some(head) = heads.next() else { continue };
        if heads.any(|other| other.change.entry() != head.change.entry()) {
            continue;
        }
        let (Ok(path), Some(entry)) = (projection.path(object), head.change.entry()) else {
            continue;
        };
        expected.insert(
            path.into_iter().map(str::to_owned).collect::<Vec<_>>(),
            entry.kind.clone(),
        );
    }
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    visit(&open_root(root)?, &mut Vec::new(), &expected, &mut seen, &mut found, 0)?;
    // A local deletion is also a difference that needs review. Report the
    // missing parent once instead of listing every child below it.
    for path in expected.keys() {
        if !seen.contains(path) && !found.iter().any(|candidate| path.starts_with(candidate)) {
            found.push(path.clone());
        }
    }
    found.sort();
    Ok(found)
}

fn visit(
    directory: &Dir,
    prefix: &mut Vec<String>,
    expected: &BTreeMap<Vec<String>, EntryKind>,
    seen: &mut BTreeSet<Vec<String>>,
    found: &mut Vec<Vec<String>>,
    depth: usize,
) -> io::Result<()> {
    if depth >= 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "source tree too deep",
        ));
    }
    let mut children = directory.entries()?.collect::<io::Result<Vec<_>>>()?;
    children.sort_by_cached_key(|entry| entry.file_name());
    let mut names = std::collections::BTreeSet::new();
    for child in children {
        let kind = child.file_type()?;
        let name = child
            .file_name()
            .into_string()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid source name"))?;
        if recovery_name(&name) {
            continue;
        }
        if !kind.is_dir() && !kind.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported source item"));
        }
        let key = collision_key(&name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid source name"))?;
        if !names.insert(key) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "source name collision",
            ));
        }
        prefix.push(name.clone());
        seen.insert(prefix.clone());
        if kind.is_dir() {
            if expected.get(prefix) != Some(&EntryKind::Directory) {
                found.push(prefix.clone());
            }
            let child = directory.open_dir_nofollow(&name)?;
            visit(&child, prefix, expected, seen, found, depth + 1)?;
        } else {
            if !directory.symlink_metadata(&name)?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "source changed while reviewing",
                ));
            }
            let mut options = OpenOptions::new();
            options.read(true).follow(FollowSymlinks::No);
            let mut file = directory.open_with(&name, &options)?;
            let length = file.metadata()?.len();
            let actual = Manifest::build(&mut file, length)?.file().hash;
            if expected.get(prefix) != Some(&EntryKind::File(actual)) {
                found.push(prefix.clone());
            }
        }
        prefix.pop();
    }
    Ok(())
}
