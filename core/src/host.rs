use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    time::Duration,
};

use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    RootCertStore,
};
use serde::{Deserialize, Serialize};

use crate::{
    auth::{AuthError, PeerSigningKey, Role, Roster},
    blob::{Blob, BlobStore},
    compaction::{self, AgreementError, ReadinessError},
    direct::{self, DirectError, PeerEndpoint},
    generation::{
        BaselineError, CheckpointDataError, GenerationBaseline, GenerationCheckpoint, GenerationTransition,
        TransitionError, MAX_TRANSITION_BYTES,
    },
    local_target::{open_root, NewFileTarget},
    materialize::FileTarget,
    names::collision_key,
    peer_status,
    projection::Projection,
    publish::{
        ensure_recovered_directory, publish_directory_path, publish_file, publish_tree,
        refresh_tree, relocate_file,
        relocate_file_with_content, publish_recovered_creation, publish_recovered_revision,
        resolve_file_conflict,
        restore_archived_file, revise_file,
        store_file, PublishError, TreeSummary,
    },
    recovery::{self, RecoveryError},
    rejoin::{self, RejoinStateArchiveError, RejoinStateArchiveReport},
    replica::{EntryKind, Event, EventId, PeerId, VersionVector},
    store::{Store, StoreError},
    sync::{Destination, FileResult},
    tls::{CertificatePin, Client, Credentials, Server, TlsError},
};

const MAX_CONFIG_BYTES: u64 = 256 * 1024;
const MAX_CREDENTIAL_BYTES: u64 = 64 * 1024;
const MAX_MEMBERS: usize = 1024;
const MAX_CHECKPOINT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_RECOVERY_ANCHOR_BYTES: u64 = 1024 * 1024 + 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    share: String,
    generation: u64,
    members: BTreeMap<String, ConfigRole>,
    #[serde(default, rename = "member_names")]
    _member_names: Option<BTreeMap<String, String>>,
    address: SocketAddr,
    server_name: String,
    server_pin: String,
    event_peer: Option<String>,
    #[serde(default)]
    fallback_peers: Vec<EndpointConfig>,
    ca_der: PathBuf,
    certificate_der: PathBuf,
    private_key_der: PathBuf,
    event_key: Option<PathBuf>,
    migration: Option<MigrationConfig>,
    recovery_anchor: Option<RecoveryAnchorConfig>,
    auto_recovery_anchor: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointConfig {
    address: SocketAddr,
    server_name: String,
    server_pin: String,
    event_peer: Option<String>,
    connect_timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MigrationConfig {
    previous_server: PathBuf,
    administrator_public_key: PathBuf,
    bundle: PathBuf,
}

impl Config {
    fn endpoints(&self) -> Result<Vec<PeerEndpoint>, HostError> {
        if self.fallback_peers.len() > 8 {
            return Err(HostError::Configuration);
        }
        let primary = (
            self.address,
            self.server_name.as_str(),
            self.server_pin.as_str(),
            self.event_peer.as_deref(),
            None,
        );
        std::iter::once(primary)
            .chain(self.fallback_peers.iter().map(|peer| {
                (
                    peer.address,
                    peer.server_name.as_str(),
                    peer.server_pin.as_str(),
                    peer.event_peer.as_deref(),
                    peer.connect_timeout_ms,
                )
            }))
            .map(|(address, server_name, certificate, event_peer, connect_timeout_ms)| {
                let connect_timeout = connect_timeout_ms
                    .map(|value| {
                        (100..=15_000)
                            .contains(&value)
                            .then(|| Duration::from_millis(value))
                            .ok_or(HostError::Configuration)
                    })
                    .transpose()?;
                Ok(PeerEndpoint {
                    address,
                    server_name: ServerName::try_from(server_name.to_owned())
                        .map_err(|_| HostError::Configuration)?,
                    certificate: hex(certificate)?,
                    event_peer: event_peer.map(hex::<32>).transpose()?,
                    connect_timeout,
                })
            })
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SenderConfig {
    share: String,
    generation: u64,
    members: BTreeMap<String, ConfigRole>,
    #[serde(default, rename = "member_names")]
    _member_names: Option<BTreeMap<String, String>>,
    bind: SocketAddr,
    client_pin: Option<String>,
    client_pins: Option<Vec<String>>,
    client_identities: Option<BTreeMap<String, String>>,
    ca_der: PathBuf,
    certificate_der: PathBuf,
    private_key_der: PathBuf,
    event_key: PathBuf,
    migration: Option<MigrationConfig>,
    recovery_anchor: Option<RecoveryAnchorConfig>,
    auto_recovery_anchor: Option<PathBuf>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RejoinSwitch {
    version: u8,
    configuration: PathBuf,
    state_root: PathBuf,
    source: PathBuf,
    old_source: PathBuf,
    prepared_source: PathBuf,
    state: PathBuf,
    old_state: PathBuf,
    prepared_state: PathBuf,
    archive: PathBuf,
    staged_db: PathBuf,
    staged_files: PathBuf,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReceiverRejoinSwitch {
    version: u8,
    configuration: PathBuf,
    state_root: PathBuf,
    destination: PathBuf,
    old_destination: PathBuf,
    prepared_destination: PathBuf,
    state: PathBuf,
    old_state: PathBuf,
    prepared_state: PathBuf,
    archive: PathBuf,
    staged_db: PathBuf,
    staged_files: PathBuf,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CompactionSwitch {
    version: u8,
    configuration: PathBuf,
    state_root: PathBuf,
    source: PathBuf,
    state: PathBuf,
    old_state: PathBuf,
    prepared_state: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecoveryAnchorConfig {
    pub(crate) file: PathBuf,
    pub(crate) peer: String,
}

fn verify_receiver_anchor(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    roster: &Roster,
    store: &mut Store,
    anchor: Option<&RecoveryAnchorConfig>,
    own_peer: Option<PeerId>,
) -> Result<(), HostError> {
    let Some(anchor) = anchor else { return Ok(()) };
    let trusted_peer = hex::<32>(&anchor.peer)?;
    if own_peer == Some(trusted_peer) {
        return Err(HostError::Configuration);
    }
    let directory = configuration.parent().ok_or(HostError::Configuration)?;
    let path = fs::canonicalize(directory.join(&anchor.file)).map_err(HostError::Io)?;
    if path.starts_with(fs::canonicalize(state_root).map_err(HostError::Io)?)
        || path.starts_with(fs::canonicalize(destination).map_err(HostError::Io)?)
    {
        return Err(HostError::Configuration);
    }
    let wire = read_bounded(&path, MAX_RECOVERY_ANCHOR_BYTES)?;
    recovery::verify_anchor(roster, store, &wire, trusted_peer).map_err(HostError::Recovery)
}

pub struct Sender {
    address: SocketAddr,
    client_pins: Vec<CertificatePin>,
    client_identity_peers: BTreeMap<CertificatePin, PeerId>,
    server: Server,
    roster: Roster,
    signer: PeerSigningKey,
    store: Store,
    completed: BlobStore,
    write_lock: PathBuf,
    private_paths: Vec<PathBuf>,
    baseline_digest: Option<[u8; 32]>,
    generation_marker: PathBuf,
    recovery_review_marker: PathBuf,
    recovery_anchor: Option<(PathBuf, PeerId)>,
    _session_lock: File,
    peer_status_configuration: PathBuf,
}

impl Sender {
    pub fn open(configuration: &Path, state_root: &Path) -> Result<Self, HostError> {
        Self::open_internal(configuration, state_root, false)
    }

    fn open_internal(
        configuration: &Path,
        state_root: &Path,
        recovery_only: bool,
    ) -> Result<Self, HostError> {
        let config: SenderConfig =
            serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
                .map_err(|_| HostError::Configuration)?;
        let roster = build_roster(&config.share, config.generation, config.members)?;
        let pins = match (config.client_pin, config.client_pins) {
            (Some(pin), None) => vec![pin],
            (None, Some(pins)) if pins.len() <= MAX_MEMBERS => pins,
            _ => return Err(HostError::Configuration),
        };
        let mut client_pins = pins
            .iter()
            .map(|pin| hex(pin))
            .collect::<Result<Vec<_>, _>>()?;
        client_pins.sort_unstable();
        if client_pins.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(HostError::Configuration);
        }
        let (roots, credentials) = read_credentials(
            configuration,
            &config.ca_der,
            &config.certificate_der,
            &config.private_key_der,
        )?;
        let material = read_bounded(
            &configuration
                .parent()
                .ok_or(HostError::Configuration)?
                .join(&config.event_key),
            32,
        )?;
        let seed: &[u8; 32] = material
            .as_slice()
            .try_into()
            .map_err(|_| HostError::Configuration)?;
        let signer = PeerSigningKey::from_bytes(seed);
        if !roster
            .roles()
            .contains_key(&signer.verifying_key().to_bytes())
        {
            return Err(HostError::Configuration);
        }
        let mut client_identity_peers = BTreeMap::new();
        if config.generation > 1 || config.client_identities.is_some() {
            let identities = config.client_identities.as_ref().ok_or(HostError::Configuration)?;
            if identities.len() != client_pins.len() {
                return Err(HostError::Configuration);
            }
            let mut mapped_pins = BTreeSet::new();
            for (peer, pin) in identities {
                let peer = hex::<32>(peer)?;
                let pin = hex::<32>(pin)?;
                if peer == signer.verifying_key().to_bytes()
                    || !roster.membership().members.contains(&peer)
                    || !mapped_pins.insert(pin)
                    || client_identity_peers.insert(pin, peer).is_some()
                {
                    return Err(HostError::Configuration);
                }
            }
            if mapped_pins != client_pins.iter().copied().collect() {
                return Err(HostError::Configuration);
            }
        }
        let share_root = state_root.join(config.share.to_ascii_lowercase());
        fs::create_dir_all(&share_root).map_err(HostError::Io)?;
        let session_lock = OpenOptions::new().read(true).write(true).create(true)
            .truncate(false).open(share_root.join("rejoin-run.lock")).map_err(HostError::Io)?;
        session_lock.try_lock_shared().map_err(|_| HostError::RejoinIncomplete)?;
        if share_root.join("rejoin-switch.json").try_exists().map_err(HostError::Io)?
            || share_root.join("compaction-switch.json").try_exists().map_err(HostError::Io)?
            || share_root.join("receiver-rejoin-switch.json").try_exists().map_err(HostError::Io)?
        {
            return Err(HostError::RejoinIncomplete);
        }
        let generation_marker = share_root.join("active-generation");
        let root = share_root.join(config.generation.to_string());
        fs::create_dir_all(&root).map_err(HostError::Io)?;
        let completed = BlobStore::open(root.join("files")).map_err(HostError::Io)?;
        let config_directory = configuration.parent().ok_or(HostError::Configuration)?;
        let (mut store, baseline_digest) = open_host_store(
            &root,
            &completed,
            &roster,
            config_directory,
            config.migration.as_ref(),
            config.recovery_anchor.as_ref().map(|anchor| (
                anchor, signer.verifying_key().to_bytes(), state_root,
            )),
        )?;
        store
            .enable_event_witness(
                share_root.join("witness").join(config.generation.to_string()).join("sender"),
            )
            .map_err(HostError::Store)?;
        if recovery_only && config.recovery_anchor.is_none() {
            return Err(HostError::Configuration);
        }
        let mut recovery_behind = false;
        let mut recovery_anchor = None;
        if let Some(anchor) = &config.recovery_anchor {
            let trusted_peer = hex::<32>(&anchor.peer)?;
            if trusted_peer == signer.verifying_key().to_bytes() {
                return Err(HostError::Configuration);
            }
            let path = fs::canonicalize(config_directory.join(&anchor.file)).map_err(HostError::Io)?;
            if path.starts_with(fs::canonicalize(state_root).map_err(HostError::Io)?) {
                return Err(HostError::Configuration);
            }
            let wire = read_bounded(&path, MAX_RECOVERY_ANCHOR_BYTES)?;
            match recovery::verify_anchor(&roster, &mut store, &wire, trusted_peer) {
                Err(RecoveryError::Behind(_)) if recovery_only => recovery_behind = true,
                Ok(()) => {}
                Err(error) => return Err(HostError::Recovery(error)),
            }
            recovery_anchor = Some((path, trusted_peer));
        }
        let server = Server::with_baseline(
            roots,
            credentials,
            roster.membership().share,
            roster.membership().generation,
            baseline_digest,
        )
        .map_err(HostError::Tls)?;
        let private_paths = [
            configuration.to_owned(),
            share_root,
            config_directory.to_owned(),
            config_directory.join(config.private_key_der),
            config_directory.join(&config.event_key),
        ]
        .into_iter()
        .chain(
            config
                .migration
                .as_ref()
                .into_iter()
                .map(|migration| config_directory.join(&migration.bundle)),
        )
        .map(|path| fs::canonicalize(path).map_err(HostError::Io))
        .collect::<Result<_, _>>()?;
        let mut sender = Self {
            address: config.bind,
            client_pins,
            client_identity_peers,
            server,
            roster,
            signer,
            store,
            completed,
            write_lock: root.join("write.lock"),
            private_paths,
            baseline_digest,
            generation_marker,
            recovery_review_marker: root.join("recovery-review-required"),
            recovery_anchor,
            _session_lock: session_lock,
            peer_status_configuration: configuration.to_owned(),
        };
        if recovery_only {
            if recovery_behind {
                sender.mark_recovery_review_required()?;
            }
            return Ok(sender);
        }
        activate_generation(
            &sender.generation_marker,
            config.generation,
            baseline_digest,
        )?;
        let _lock = sender.lock_state()?;
        sender.sweep_archives()?;
        Ok(sender)
    }

    /// Import missing signed history before returning to normal startup.
    /// No source scan, publication, serving, or archive sweep runs while the
    /// local database remains behind the trusted anchor.
    pub fn recover_from_anchor(
        configuration: &Path,
        state_root: &Path,
        peers: &Path,
    ) -> Result<usize, HostError> {
        let mut sender = Self::open_internal(configuration, state_root, true)?;
        let added = sender.catch_up(peers)?;
        drop(sender);
        Self::open(configuration, state_root)?;
        Ok(added)
    }

    /// Fetch a signed compact baseline from the pinned peer, then archive
    /// the old database, cache, witnesses and source differences while the
    /// host state lock is held. This never activates the incoming baseline.
    pub fn archive_rejoin_from_peer(
        configuration: &Path,
        state_root: &Path,
        peers: &Path,
        source: &Path,
        output: &Path,
    ) -> Result<RejoinStateArchiveReport, HostError> {
        let mut sender = Self::open_internal(configuration, state_root, true)?;
        let (anchor_path, anchor_peer) = sender.recovery_anchor.as_ref()
            .ok_or(HostError::Configuration)?;
        let external_anchor = read_bounded(anchor_path, MAX_RECOVERY_ANCHOR_BYTES)?;
        let peer_config: Config = serde_json::from_slice(&read_bounded(peers, MAX_CONFIG_BYTES)?)
            .map_err(|_| HostError::Configuration)?;
        let peer = peer_config.endpoints()?.into_iter().next()
            .ok_or(HostError::Configuration)?;
        let owner = peer.event_peer.ok_or(HostError::Configuration)?;
        if owner != *anchor_peer {
            return Err(HostError::Configuration);
        }
        let scope = build_roster(&peer_config.share, peer_config.generation, peer_config.members)?;
        if scope.membership() != sender.roster.membership() || owner == sender.signer.verifying_key().to_bytes() {
            return Err(HostError::Configuration);
        }
        let (roots, credentials) = read_credentials(
            peers, &peer_config.ca_der, &peer_config.certificate_der, &peer_config.private_key_der,
        )?;
        let client = Client::with_baseline(
            roots, credentials, sender.roster.membership().share,
            sender.roster.membership().generation, sender.baseline_digest,
        ).map_err(HostError::Tls)?;
        let bundle = direct::fetch_rejoin_bundle(
            &client, &peer, Duration::from_secs(15), &sender.roster, owner,
            &external_anchor, &sender.signer,
        ).map_err(HostError::Direct)?;
        let _lock = sender.lock_state()?;
        let source = sender.validate_source_root(source)?;
        let share_root = sender.generation_marker.parent().ok_or(HostError::Configuration)?;
        let generation_root = sender.write_lock.parent().ok_or(HostError::Configuration)?;
        ensure_sender_generation_exclusive(generation_root)?;
        rejoin::archive_old_state(
            &sender.roster, &mut sender.store, &source, share_root,
            &generation_root.join("files"), output, &bundle, owner,
            &bundle.plan.anchor_wire,
        ).map_err(HostError::RejoinArchive)
    }

    /// Verify a completed old-state archive and write a new compact database
    /// outside the active state and source directories. No switch occurs.
    pub fn stage_rejoin_database(
        configuration: &Path,
        state_root: &Path,
        source: &Path,
        archive: &Path,
        output: &Path,
    ) -> Result<(), HostError> {
        let sender = Self::open_internal(configuration, state_root, true)?;
        let (anchor_path, owner) = sender.recovery_anchor.as_ref()
            .ok_or(HostError::Configuration)?;
        let owner_anchor = read_bounded(anchor_path, MAX_RECOVERY_ANCHOR_BYTES)?;
        let _lock = sender.lock_state()?;
        let source = sender.validate_source_root(source)?;
        rejoin::stage_database_from_archive(
            &sender.roster, &sender.signer, &source, state_root,
            archive, output, *owner, &owner_anchor,
        ).map_err(HostError::RejoinArchive)
    }

    /// Pull current baseline files into a separate resumable destination.
    /// The staged database must already carry this peer's verified plan.
    pub fn fetch_rejoin_files(
        configuration: &Path,
        state_root: &Path,
        peers: &Path,
        source: &Path,
        staged_db: &Path,
        output: &Path,
    ) -> Result<crate::sync::SyncReport, HostError> {
        let sender = Self::open_internal(configuration, state_root, true)?;
        let (anchor_path, owner) = sender.recovery_anchor.as_ref()
            .ok_or(HostError::Configuration)?;
        let owner_anchor = read_bounded(anchor_path, MAX_RECOVERY_ANCHOR_BYTES)?;
        let _lock = sender.lock_state()?;
        let source = sender.validate_source_root(source)?;
        let state_root = fs::canonicalize(state_root).map_err(HostError::Io)?;
        let staged_db = fs::canonicalize(staged_db).map_err(HostError::Io)?;
        if staged_db.starts_with(&source) || staged_db.starts_with(&state_root) {
            return Err(HostError::Configuration);
        }
        let mut staged = Store::open_pruned_verified(
            &staged_db, &sender.roster, sender.signer.verifying_key().to_bytes(), &owner_anchor,
        ).map_err(HostError::Store)?;
        let plan = staged.authenticated_compaction_plan().ok_or(HostError::Configuration)?;
        if plan.anchor_peer != *owner {
            return Err(HostError::Configuration);
        }
        let marker = crate::sha256(
            &crate::store::encode(plan).map_err(HostError::Store)?,
        );
        let parent = fs::canonicalize(output.parent().ok_or(HostError::Configuration)?)
            .map_err(HostError::Io)?;
        let output = parent.join(output.file_name().ok_or(HostError::Configuration)?);
        if output.starts_with(&source) || output.starts_with(&state_root)
            || output == staged_db || output == parent
        {
            return Err(HostError::Configuration);
        }
        match fs::create_dir(&output) {
            Ok(()) => {
                let mut file = OpenOptions::new().write(true).create_new(true)
                    .open(output.join("baseline.bind")).map_err(HostError::Io)?;
                file.write_all(&marker).map_err(HostError::Io)?;
                file.sync_all().map_err(HostError::Io)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if !fs::symlink_metadata(&output).map_err(HostError::Io)?.is_dir()
                    || fs::read(output.join("baseline.bind")).map_err(HostError::Io)? != marker
                {
                    return Err(HostError::Configuration);
                }
            }
            Err(error) => return Err(HostError::Io(error)),
        }
        let destination = output.join("destination");
        fs::create_dir_all(&destination).map_err(HostError::Io)?;
        let completed = BlobStore::open(output.join("files")).map_err(HostError::Io)?;
        let chunks = BlobStore::open(output.join("chunks")).map_err(HostError::Io)?;
        let config: Config = serde_json::from_slice(&read_bounded(peers, MAX_CONFIG_BYTES)?)
            .map_err(|_| HostError::Configuration)?;
        let peer = config.endpoints()?.into_iter().next().ok_or(HostError::Configuration)?;
        if peer.event_peer != Some(*owner) {
            return Err(HostError::Configuration);
        }
        let (roots, credentials) = read_credentials(
            peers, &config.ca_der, &config.certificate_der, &config.private_key_der,
        )?;
        if build_roster(&config.share, config.generation, config.members)?.membership()
            != sender.roster.membership()
        {
            return Err(HostError::Configuration);
        }
        let client = Client::with_baseline(
            roots, credentials, sender.roster.membership().share,
            sender.roster.membership().generation, sender.baseline_digest,
        ).map_err(HostError::Tls)?;
        let report = direct::pull_with_identity(
            &client, &peer, Duration::from_secs(15), &mut staged,
            &sender.roster, Destination {
                root: &destination, chunks: &chunks, completed: &completed,
            }, &sender.signer,
        ).map_err(HostError::Direct)?;
        if report.files.iter().any(|(_, result)| !matches!(
            result, FileResult::Published | FileResult::Present | FileResult::Updated
        )) || !crate::source_review::candidates(&destination, staged.replica())
            .map_err(HostError::Io)?.is_empty()
        {
            return Err(HostError::RejoinIncomplete);
        }
        Ok(report)
    }

    /// Recheck every staged and archived input immediately before a future
    /// active-state transition. This has no write path into the active state.
    pub fn verify_rejoin_ready(
        configuration: &Path,
        state_root: &Path,
        source: &Path,
        archive: &Path,
        staged_db: &Path,
        staged_files: &Path,
    ) -> Result<(usize, u64), HostError> {
        let mut sender = Self::open_internal(configuration, state_root, true)?;
        let (anchor_path, owner) = sender.recovery_anchor.as_ref()
            .ok_or(HostError::Configuration)?;
        let owner_anchor = read_bounded(anchor_path, MAX_RECOVERY_ANCHOR_BYTES)?;
        let _lock = sender.lock_state()?;
        let source = sender.validate_source_root(source)?;
        let state_root = fs::canonicalize(state_root).map_err(HostError::Io)?;
        ensure_sender_generation_exclusive(
            sender.write_lock.parent().ok_or(HostError::Configuration)?,
        )?;
        let archive = fs::canonicalize(archive).map_err(HostError::Io)?;
        let staged_db = fs::canonicalize(staged_db).map_err(HostError::Io)?;
        let staged_files = fs::canonicalize(staged_files).map_err(HostError::Io)?;
        if staged_db.starts_with(&source) || staged_db.starts_with(&state_root)
            || staged_db.starts_with(&archive)
            || staged_files.starts_with(&source) || staged_files.starts_with(&state_root)
        {
            return Err(HostError::Configuration);
        }
        let (old_report, bundle) = rejoin::verify_archive_for_owner(
            &sender.roster, &archive, *owner,
        ).map_err(HostError::RejoinArchive)?;
        recovery::verify_compaction_hash_states(
            &sender.roster, &bundle.plan.prefix_hash_states, &owner_anchor,
            *owner, &bundle.plan.frontier,
        ).map_err(HostError::Recovery)?;
        rejoin::verify_current_database_against_archive(&mut sender.store, &old_report)
            .map_err(HostError::RejoinArchive)?;
        crate::source_review::verify_source_matches_full_archive(
            &source, &archive.join("source-all"),
        ).map_err(HostError::Io)?;
        let mut staged = Store::open_pruned_verified(
            &staged_db, &sender.roster, sender.signer.verifying_key().to_bytes(), &owner_anchor,
        ).map_err(HostError::Store)?;
        staged.refresh().map_err(HostError::Store)?;
        let plan = staged.authenticated_compaction_plan().ok_or(HostError::Configuration)?;
        if plan.anchor_peer != *owner || plan.frontier != bundle.plan.frontier
            || plan.checkpoint != bundle.plan.checkpoint
            || plan.prefix_hash_states != bundle.plan.prefix_hash_states
            || plan.acknowledgements != bundle.plan.acknowledgements
            || fs::read(staged_files.join("baseline.bind")).map_err(HostError::Io)?
                != crate::sha256(&crate::store::encode(plan).map_err(HostError::Store)?)
            || !staged.pending_files().map_err(|_| HostError::RejoinIncomplete)?.is_empty()
        {
            return Err(HostError::RejoinIncomplete);
        }
        let destination = staged_files.join("destination");
        if !crate::source_review::candidates(&destination, staged.replica())
            .map_err(HostError::Io)?.is_empty()
        {
            return Err(HostError::RejoinIncomplete);
        }
        let completed = BlobStore::open_existing(staged_files.join("files"))
            .map_err(HostError::Io)?;
        let mut hashes = BTreeSet::new();
        for object in staged.replica().objects() {
            let heads: Vec<_> = staged.replica().heads(object).collect();
            if heads.len() != 1 {
                return Err(HostError::RejoinIncomplete);
            }
            if let Some(EntryKind::File(hash)) = heads[0].change.entry().map(|entry| &entry.kind) {
                hashes.insert(*hash);
            }
        }
        let mut total_bytes = 0_u64;
        for hash in &hashes {
            let file = completed.open_candidate(*hash).map_err(HostError::Io)?;
            let length = file.metadata().map_err(HostError::Io)?.len();
            drop(file);
            completed.open_verified(Blob { hash: *hash, length }).map_err(HostError::Io)?;
            total_bytes = total_bytes.checked_add(length).ok_or(HostError::Configuration)?;
        }
        Ok((hashes.len(), total_bytes))
    }

    /// Copy the verified incoming tree beside the active source directory.
    /// The copy is independently hashed and remains inert until activation.
    pub fn prepare_rejoin_source_swap(
        configuration: &Path,
        state_root: &Path,
        source: &Path,
        archive: &Path,
        staged_db: &Path,
        staged_files: &Path,
        output: &Path,
    ) -> Result<usize, HostError> {
        Self::verify_rejoin_ready(
            configuration, state_root, source, archive, staged_db, staged_files,
        )?;
        let source = fs::canonicalize(source).map_err(HostError::Io)?;
        let parent = source.parent().ok_or(HostError::Configuration)?;
        let output_parent = fs::canonicalize(
            output.parent().ok_or(HostError::Configuration)?,
        ).map_err(HostError::Io)?;
        if output_parent != parent {
            return Err(HostError::Configuration);
        }
        let output = output_parent.join(output.file_name().ok_or(HostError::Configuration)?);
        if output.try_exists().map_err(HostError::Io)? {
            return Err(HostError::Configuration);
        }
        let staged_destination = staged_files.join("destination");
        let report = crate::source_review::archive(
            &staged_destination, &crate::replica::Replica::default(), &output, None,
        ).map_err(HostError::Io)?;
        crate::source_review::verify_source_matches_full_archive(
            &staged_destination, &output,
        ).map_err(HostError::Io)?;
        Self::verify_rejoin_ready(
            configuration, state_root, &source, archive, staged_db, staged_files,
        )?;
        Ok(report.files.len())
    }

    /// Build a complete replacement generation directory beside the active
    /// one, without changing the active database or its cache.
    pub fn prepare_rejoin_state_swap(
        configuration: &Path,
        state_root: &Path,
        source: &Path,
        archive: &Path,
        staged_db: &Path,
        staged_files: &Path,
        output: &Path,
    ) -> Result<usize, HostError> {
        Self::verify_rejoin_ready(
            configuration, state_root, source, archive, staged_db, staged_files,
        )?;
        let sender = Self::open_internal(configuration, state_root, true)?;
        let (anchor_path, _owner) = sender.recovery_anchor.as_ref()
            .ok_or(HostError::Configuration)?;
        let owner_anchor = read_bounded(anchor_path, MAX_RECOVERY_ANCHOR_BYTES)?;
        let active = sender.write_lock.parent().ok_or(HostError::Configuration)?;
        let parent = fs::canonicalize(active.parent().ok_or(HostError::Configuration)?)
            .map_err(HostError::Io)?;
        let output_parent = fs::canonicalize(
            output.parent().ok_or(HostError::Configuration)?,
        ).map_err(HostError::Io)?;
        if parent != output_parent || output.try_exists().map_err(HostError::Io)? {
            return Err(HostError::Configuration);
        }
        let output = parent.join(output.file_name().ok_or(HostError::Configuration)?);
        let mut staged = Store::open_pruned_verified(
            staged_db, &sender.roster, sender.signer.verifying_key().to_bytes(), &owner_anchor,
        ).map_err(HostError::Store)?;
        staged.refresh().map_err(HostError::Store)?;
        let expected = crate::replica::ReplicaSnapshot::capture(staged.replica());
        fs::create_dir(&output).map_err(HostError::Io)?;
        staged.snapshot_database(&output.join("sync.db")).map_err(HostError::Store)?;
        let copied = BlobStore::open(output.join("files")).map_err(HostError::Io)?;
        let original = BlobStore::open_existing(staged_files.join("files"))
            .map_err(HostError::Io)?;
        let mut hashes = BTreeSet::new();
        for object in staged.replica().objects() {
            let heads: Vec<_> = staged.replica().heads(object).collect();
            if heads.len() != 1 {
                return Err(HostError::RejoinIncomplete);
            }
            if let Some(EntryKind::File(hash)) = heads[0].change.entry().map(|entry| &entry.kind) {
                hashes.insert(*hash);
            }
        }
        for hash in &hashes {
            let candidate = original.open_candidate(*hash).map_err(HostError::Io)?;
            let length = candidate.metadata().map_err(HostError::Io)?.len();
            drop(candidate);
            copied.put(Blob { hash: *hash, length },
                original.open_verified(Blob { hash: *hash, length }).map_err(HostError::Io)?,
            ).map_err(HostError::Io)?;
        }
        let mut check = Store::open_pruned_verified(
            output.join("sync.db"), &sender.roster,
            sender.signer.verifying_key().to_bytes(), &owner_anchor,
        ).map_err(HostError::Store)?;
        check.refresh().map_err(HostError::Store)?;
        if crate::replica::ReplicaSnapshot::capture(check.replica()) != expected
            || !check.pending_files().map_err(|_| HostError::RejoinIncomplete)?.is_empty()
        {
            return Err(HostError::RejoinIncomplete);
        }
        for hash in &hashes {
            let file = copied.open_candidate(*hash).map_err(HostError::Io)?;
            let length = file.metadata().map_err(HostError::Io)?.len();
            drop(file);
            copied.open_verified(Blob { hash: *hash, length }).map_err(HostError::Io)?;
        }
        Self::verify_rejoin_ready(
            configuration, state_root, source, archive, staged_db, staged_files,
        )?;
        Ok(hashes.len())
    }

    /// Recheck both inert replacement directories against the signed staged
    /// state and the archived active state before any rename is attempted.
    pub fn verify_rejoin_switch_ready(
        configuration: &Path,
        state_root: &Path,
        source: &Path,
        archive: &Path,
        staged_db: &Path,
        staged_files: &Path,
        prepared_source: &Path,
        prepared_state: &Path,
    ) -> Result<usize, HostError> {
        Self::verify_rejoin_ready(
            configuration, state_root, source, archive, staged_db, staged_files,
        )?;
        let sender = Self::open_internal(configuration, state_root, true)?;
        let (anchor_path, owner) = sender.recovery_anchor.as_ref()
            .ok_or(HostError::Configuration)?;
        let anchor = read_bounded(anchor_path, MAX_RECOVERY_ANCHOR_BYTES)?;
        let source = fs::canonicalize(source).map_err(HostError::Io)?;
        let prepared_source = fs::canonicalize(prepared_source).map_err(HostError::Io)?;
        let active_state = fs::canonicalize(sender.write_lock.parent()
            .ok_or(HostError::Configuration)?).map_err(HostError::Io)?;
        let prepared_state = fs::canonicalize(prepared_state).map_err(HostError::Io)?;
        if prepared_source.parent() != source.parent()
            || prepared_state.parent() != active_state.parent()
            || prepared_source == source || prepared_state == active_state
        {
            return Err(HostError::Configuration);
        }
        crate::source_review::verify_source_matches_full_archive(
            &staged_files.join("destination"), &prepared_source,
        ).map_err(HostError::Io)?;
        let mut staged = Store::open_pruned_verified(
            staged_db, &sender.roster, sender.signer.verifying_key().to_bytes(), &anchor,
        ).map_err(HostError::Store)?;
        let mut prepared = Store::open_pruned_verified(
            prepared_state.join("sync.db"), &sender.roster,
            sender.signer.verifying_key().to_bytes(), &anchor,
        ).map_err(HostError::Store)?;
        staged.refresh().map_err(HostError::Store)?;
        prepared.refresh().map_err(HostError::Store)?;
        recovery::verify_anchor(&sender.roster, &mut prepared, &anchor, *owner)
            .map_err(HostError::Recovery)?;
        if prepared.authenticated_compaction_plan() != staged.authenticated_compaction_plan()
            || prepared.event_order() != staged.event_order()
            || crate::replica::ReplicaSnapshot::capture(prepared.replica())
                != crate::replica::ReplicaSnapshot::capture(staged.replica())
            || !prepared.pending_files().map_err(|_| HostError::RejoinIncomplete)?.is_empty()
        {
            return Err(HostError::RejoinIncomplete);
        }
        let cache = BlobStore::open_existing(prepared_state.join("files"))
            .map_err(HostError::Io)?;
        let mut hashes = BTreeSet::new();
        for object in prepared.replica().objects() {
            let heads: Vec<_> = prepared.replica().heads(object).collect();
            if heads.len() != 1 {
                return Err(HostError::RejoinIncomplete);
            }
            if let Some(EntryKind::File(hash)) = heads[0].change.entry().map(|entry| &entry.kind) {
                hashes.insert(*hash);
            }
        }
        for hash in &hashes {
            let file = cache.open_candidate(*hash).map_err(HostError::Io)?;
            let length = file.metadata().map_err(HostError::Io)?.len();
            drop(file);
            cache.open_verified(Blob { hash: *hash, length }).map_err(HostError::Io)?;
        }
        Ok(hashes.len())
    }

    /// Freeze a fully reviewed rejoin and move its replacement directories
    /// into place. The old directories are retained under unique sibling names.
    pub fn activate_rejoin_switch(
        configuration: &Path,
        state_root: &Path,
        source: &Path,
        archive: &Path,
        staged_db: &Path,
        staged_files: &Path,
        prepared_source: &Path,
        prepared_state: &Path,
    ) -> Result<(PathBuf, PathBuf), HostError> {
        Self::verify_rejoin_switch_ready(
            configuration, state_root, source, archive, staged_db, staged_files,
            prepared_source, prepared_state,
        )?;
        let mut sender = Self::open_internal(configuration, state_root, true)?;
        let source = sender.validate_source_root(source)?;
        let owner = sender.recovery_anchor.as_ref()
            .ok_or(HostError::Configuration)?.1;
        let (old_report, _) = rejoin::verify_archive_for_owner(
            &sender.roster, archive, owner,
        ).map_err(HostError::RejoinArchive)?;
        let mut nonce = [0_u8; 16];
        getrandom::fill(&mut nonce)
            .map_err(|error| HostError::Io(std::io::Error::other(error.to_string())))?;
        let id: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
        let state = fs::canonicalize(sender.write_lock.parent()
            .ok_or(HostError::Configuration)?).map_err(HostError::Io)?;
        let source_name = source.file_name().and_then(|name| name.to_str())
            .ok_or(HostError::Configuration)?;
        let state_name = state.file_name().and_then(|name| name.to_str())
            .ok_or(HostError::Configuration)?;
        let old_source = source.with_file_name(format!("{source_name}.rejoin-old-{id}"));
        let old_state = state.with_file_name(format!("{state_name}.rejoin-old-{id}"));
        if old_source.try_exists().map_err(HostError::Io)?
            || old_state.try_exists().map_err(HostError::Io)?
        {
            return Err(HostError::Configuration);
        }
        let plan = RejoinSwitch {
            version: 1,
            configuration: fs::canonicalize(configuration).map_err(HostError::Io)?,
            state_root: fs::canonicalize(state_root).map_err(HostError::Io)?,
            source,
            old_source,
            prepared_source: fs::canonicalize(prepared_source).map_err(HostError::Io)?,
            state,
            old_state,
            prepared_state: fs::canonicalize(prepared_state).map_err(HostError::Io)?,
            archive: fs::canonicalize(archive).map_err(HostError::Io)?,
            staged_db: fs::canonicalize(staged_db).map_err(HostError::Io)?,
            staged_files: fs::canonicalize(staged_files).map_err(HostError::Io)?,
        };
        let _state_lock = sender.lock_state()?;
        rejoin::verify_current_database_against_archive(&mut sender.store, &old_report)
            .map_err(HostError::RejoinArchive)?;
        crate::source_review::verify_source_matches_full_archive(
            &plan.source, &plan.archive.join("source-all"),
        ).map_err(HostError::Io)?;
        let marker = plan.state.parent().ok_or(HostError::Configuration)?
            .join("rejoin-switch.json");
        let bytes = serde_json::to_vec_pretty(&plan).map_err(|_| HostError::Configuration)?;
        write_bundle_file(marker.parent().ok_or(HostError::Configuration)?,
            "rejoin-switch.json", &bytes)?;
        drop(_state_lock);
        drop(sender);
        Self::resume_rejoin_switch(configuration, state_root)
    }

    /// Continue a switch from its durable marker after the host has stopped.
    /// The marker remains if any move or verification fails.
    pub fn resume_rejoin_switch(
        configuration: &Path,
        state_root: &Path,
    ) -> Result<(PathBuf, PathBuf), HostError> {
        let config: SenderConfig = serde_json::from_slice(
            &read_bounded(configuration, MAX_CONFIG_BYTES)?,
        ).map_err(|_| HostError::Configuration)?;
        let state_root = fs::canonicalize(state_root).map_err(HostError::Io)?;
        let share_root = state_root.join(config.share.to_ascii_lowercase());
        let marker = share_root.join("rejoin-switch.json");
        let plan: RejoinSwitch = serde_json::from_slice(&read_bounded(&marker, 32 * 1024)?)
            .map_err(|_| HostError::Configuration)?;
        validate_rejoin_switch(
            &plan, configuration, &state_root, &config.share, config.generation,
        )?;
        let session = OpenOptions::new().read(true).write(true).create(false)
            .open(share_root.join("rejoin-run.lock")).map_err(HostError::Io)?;
        session.try_lock().map_err(|_| HostError::RejoinIncomplete)?;
        run_rejoin_switch(&plan, &config)?;
        fs::remove_file(&marker).map_err(HostError::Io)?;
        Ok((plan.old_source, plan.old_state))
    }

    fn lock_state(&self) -> Result<File, HostError> {
        let file = self.open_state_lock()?;
        file.lock().map_err(HostError::Io)?;
        self.check_generation()?;
        Ok(file)
    }

    fn check_generation(&self) -> Result<(), HostError> {
        if self.generation_marker.parent().ok_or(HostError::Configuration)?
            .join("rejoin-switch.json").try_exists().map_err(HostError::Io)?
            || self.generation_marker.parent().ok_or(HostError::Configuration)?
                .join("compaction-switch.json").try_exists().map_err(HostError::Io)?
            || self.generation_marker.parent().ok_or(HostError::Configuration)?
                .join("receiver-rejoin-switch.json").try_exists().map_err(HostError::Io)?
        {
            return Err(HostError::RejoinIncomplete);
        }
        check_generation(
            &self.generation_marker,
            self.roster.membership().generation,
            self.baseline_digest,
            false,
        )
    }

    fn open_state_lock(&self) -> Result<File, HostError> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.write_lock)
            .map_err(HostError::Io)
    }

    fn mark_recovery_review_required(&self) -> Result<(), HostError> {
        let lock = self.open_state_lock()?;
        lock.lock().map_err(HostError::Io)?;
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&self.recovery_review_marker)
        {
            Ok(mut file) => {
                let origin = crate::source_review::RecoveryOrigin::from_clock(
                    self.store.replica().clock()).map_err(HostError::Io)?;
                let bytes = serde_json::to_vec(&origin).map_err(|_| HostError::Configuration)?;
                file.write_all(&bytes).map_err(HostError::Io)?;
                file.sync_all().map_err(HostError::Io)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(HostError::Io(error)),
        }
    }

    fn ensure_source_review_complete(&self) -> Result<(), HostError> {
        if self.recovery_review_marker.try_exists().map_err(HostError::Io)? {
            return Err(HostError::RecoveryReviewRequired);
        }
        Ok(())
    }

    pub fn recovery_review_candidates(
        &mut self,
        root: &Path,
    ) -> Result<Vec<Vec<String>>, HostError> {
        let _lock = self.lock_state()?;
        let root = self.validate_source_root(root)?;
        self.store.refresh().map_err(HostError::Store)?;
        crate::source_review::candidates(&root, self.store.replica()).map_err(HostError::Io)
    }

    /// Copy current physical differences into a new, separate archive. The
    /// source and the recovery review gate remain unchanged.
    pub fn archive_recovered_source(
        &mut self,
        root: &Path,
        output: &Path,
    ) -> Result<crate::source_review::SourceArchiveReport, HostError> {
        let _lock = self.lock_state()?;
        if !self.recovery_review_marker.try_exists().map_err(HostError::Io)? {
            return Err(HostError::Configuration);
        }
        let root = self.validate_source_root(root)?;
        let parent = output.parent().ok_or(HostError::Configuration)?;
        let parent = fs::canonicalize(parent).map_err(HostError::Io)?;
        let name = output.file_name().ok_or(HostError::Configuration)?;
        let output = parent.join(name);
        let state_root = self.generation_marker.parent()
            .and_then(Path::parent).ok_or(HostError::Configuration)?;
        let state_root = fs::canonicalize(state_root).map_err(HostError::Io)?;
        if output.starts_with(&root) || output.starts_with(&state_root) {
            return Err(HostError::Configuration);
        }
        self.store.refresh().map_err(HostError::Store)?;
        let bytes = read_bounded(&self.recovery_review_marker, 128 * 1024)?;
        let origin = if bytes.is_empty() { None } else {
            Some(serde_json::from_slice(&bytes).map_err(|_| HostError::Configuration)?)
        };
        if let Some(origin) = &origin {
            crate::source_review::RecoveryOrigin::context(origin).map_err(HostError::Io)?;
        }
        crate::source_review::archive(&root, self.store.replica(), &output, origin)
            .map_err(HostError::Io)
    }

    /// Verify an existing archive, then compare its files with the current
    /// signed heads. This does not change the archive, source, or history.
    pub fn preview_recovered_source_archive(
        &mut self,
        archive: &Path,
    ) -> Result<crate::source_review::SourceAdoptionPreview, HostError> {
        let _lock = self.lock_state()?;
        self.store.refresh().map_err(HostError::Store)?;
        let report = crate::source_review::verify_archive(archive).map_err(HostError::Io)?;
        Ok(crate::source_review::preview_adoption(&report, self.store.replica()))
    }

    fn verified_recovered_archive(&self, archive: &Path)
        -> Result<(crate::source_review::SourceArchiveReport, VersionVector), HostError>
    {
        if !self.recovery_review_marker.try_exists().map_err(HostError::Io)? {
            return Err(HostError::RecoveryReviewRequired);
        }
        let saved = read_bounded(&self.recovery_review_marker, 128 * 1024)?;
        let marker: crate::source_review::RecoveryOrigin = serde_json::from_slice(&saved)
            .map_err(|_| HostError::Configuration)?;
        let context = marker.context().map_err(HostError::Io)?;
        let report = crate::source_review::verify_archive(archive).map_err(HostError::Io)?;
        let origin = report.recovery_origin.as_ref().ok_or(HostError::Configuration)?;
        if origin.id != marker.id || origin.context().map_err(HostError::Io)? != context {
            return Err(HostError::Configuration);
        }
        Ok((report, context))
    }

    /// Reissue one archived file at the pre-recovery frontier. An old edit
    /// remains concurrent with remote changes; a new file gets a new identity.
    pub fn adopt_recovered_source_file(
        &mut self,
        archive: &Path,
        shared_path: &str,
    ) -> Result<EventId, HostError> {
        let _lock = self.lock_state()?;
        let (report, context) = self.verified_recovered_archive(archive)?;
        let target: Vec<_> = shared_path.split('/').map(collision_key)
            .collect::<Result<_, _>>()
            .map_err(|error| HostError::Publish(PublishError::InvalidName(error)))?;
        let file = report.files.iter().find(|file| {
            file.path.iter().map(|name| collision_key(name)).collect::<Result<Vec<_>, _>>()
                .is_ok_and(|key| key == target)
        }).ok_or(HostError::Configuration)?;
        self.store.refresh().map_err(HostError::Store)?;
        let base = {
            let replica = self.store.replica();
            let before = Projection::at(replica, &context);
            let mut candidates = replica.objects().filter(|&object| {
                before.path(object).ok().and_then(|path| {
                    path.into_iter().map(collision_key).collect::<Result<Vec<_>, _>>().ok()
                }).is_some_and(|path| path == target)
            });
            let object = candidates.next();
            if candidates.next().is_some() {
                return Err(HostError::Publish(PublishError::NameConflict));
            }
            if let Some(object) = object {
                if replica.has_conflict(object) {
                    return Err(HostError::Publish(PublishError::NameConflict));
                }
                let visible = replica.heads_at(object, &context);
                if visible.len() != 1 {
                    return Err(HostError::Publish(PublishError::StaleBase));
                }
                let base = *visible.first().expect("one visible head");
                if !replica.get(base).and_then(|event| event.change.entry())
                    .is_some_and(|entry| matches!(entry.kind, EntryKind::File(_)))
                {
                    return Err(HostError::Publish(PublishError::StaleBase));
                }
                let current = Projection::new(replica);
                for other in replica.objects().filter(|&other| other != object) {
                    match current.path(other) {
                        Ok(path) if path.iter().copied().map(collision_key)
                            .collect::<Result<Vec<_>, _>>().is_ok_and(|path| path == target) => {
                                return Err(HostError::Publish(PublishError::NameConflict));
                            }
                        Err(_) if replica.heads(other).filter_map(|head| head.change.entry())
                            .any(|entry| collision_key(&entry.name).ok() == target.last().cloned()) => {
                            return Err(HostError::Publish(PublishError::NameConflict));
                        }
                        _ => {}
                    }
                }
                Some(base)
            } else {
                None
            }
        };
        let replacement = crate::source_review::cache_archived_file(archive, file, &self.completed)
            .map_err(HostError::Io)?;
        match base {
            Some(base) => publish_recovered_revision(&mut self.store, &self.roster, &self.signer,
                &self.completed, base, context, replacement),
            None => {
                for depth in 1..file.path.len() {
                    let ancestor = &file.path[..depth];
                    let archived = report.directories.iter().any(|directory| {
                        directory.iter().map(|name| collision_key(name))
                            .collect::<Result<Vec<_>, _>>()
                            .is_ok_and(|path| path == target[..depth])
                    });
                    ensure_recovered_directory(&mut self.store, &self.roster, &self.signer,
                        ancestor, context.clone(), archived).map_err(HostError::Publish)?;
                }
                publish_recovered_creation(&mut self.store, &self.roster, &self.signer,
                    &self.completed, &file.path, context, replacement)
            },
        }.map_err(HostError::Publish)
    }

    /// Register one verified archived directory, including an empty one.
    /// Ancestors are reused or published at the pre-recovery frontier.
    pub fn adopt_recovered_source_directory(
        &mut self,
        archive: &Path,
        shared_path: &str,
    ) -> Result<EventId, HostError> {
        let _lock = self.lock_state()?;
        let (report, context) = self.verified_recovered_archive(archive)?;
        let target = shared_path.split('/').map(collision_key)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| HostError::Publish(PublishError::InvalidName(error)))?;
        let directory = report.directories.iter().find(|directory| {
            directory.iter().map(|name| collision_key(name))
                .collect::<Result<Vec<_>, _>>()
                .is_ok_and(|path| path == target)
        }).ok_or(HostError::Configuration)?;
        self.store.refresh().map_err(HostError::Store)?;
        let current = Projection::new(self.store.replica());
        if self.store.replica().objects().any(|object| {
            current.path(object).ok().and_then(|path| {
                path.into_iter().map(collision_key).collect::<Result<Vec<_>, _>>().ok()
            }).is_some_and(|path| path == target)
        }) {
            return Err(HostError::Publish(PublishError::NameConflict));
        }
        let mut published = None;
        for depth in 1..=directory.len() {
            let prefix = &directory[..depth];
            let archived = report.directories.iter().any(|item| {
                item.iter().map(|name| collision_key(name))
                    .collect::<Result<Vec<_>, _>>()
                    .is_ok_and(|path| path == target[..depth])
            });
            published = Some(ensure_recovered_directory(
                &mut self.store, &self.roster, &self.signer, prefix, context.clone(), archived,
            ).map_err(HostError::Publish)?);
        }
        published.ok_or(HostError::Configuration)
    }

    /// Resume automatic source scanning only when the selected source folder
    /// contains no files or directories that differ from recovered history.
    pub fn resume_tree_refresh(&mut self, root: &Path) -> Result<(), HostError> {
        let _lock = self.lock_state()?;
        let root = self.validate_source_root(root)?;
        self.store.refresh().map_err(HostError::Store)?;
        if !crate::source_review::candidates(&root, self.store.replica())
            .map_err(HostError::Io)?
            .is_empty()
        {
            return Err(HostError::RecoveryReviewRequired);
        }
        match fs::remove_file(&self.recovery_review_marker) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(HostError::Io(error)),
        }
    }

    fn sweep_archives(&mut self) -> Result<(), HostError> {
        self.store
            .sweep_sender_archives(&self.completed, std::time::SystemTime::now())
            .map_err(HostError::Store)
    }

    /// Export a signed history frontier for a different trusted peer to hold.
    /// Existing output is never replaced. The caller must transfer it outside
    /// this device's restorable state before treating it as rollback evidence.
    pub fn export_recovery_anchor(&mut self, output: &Path) -> Result<(), HostError> {
        let _lock = self.lock_state()?;
        let wire = recovery::sign_anchor(&self.roster, &mut self.store, &self.signer)
            .map_err(HostError::Recovery)?;
        let parent = output.parent().ok_or(HostError::Configuration)?;
        let name = output.file_name().and_then(|name| name.to_str()).ok_or(HostError::Configuration)?;
        write_bundle_file(parent, name, &wire)
    }

    /// Fetch a signed anchor from the manually pinned primary peer and save
    /// it outside this device's state root without replacing an older file.
    pub fn fetch_recovery_anchor(
        &self,
        configuration: &Path,
        trusted_peer: PeerId,
        output: &Path,
    ) -> Result<(), HostError> {
        let parent = output.parent().ok_or(HostError::Configuration)?;
        let parent = fs::canonicalize(parent).map_err(HostError::Io)?;
        let state_root = self.generation_marker.parent()
            .and_then(Path::parent).ok_or(HostError::Configuration)?;
        let state_root = fs::canonicalize(state_root).map_err(HostError::Io)?;
        if parent.starts_with(state_root) {
            return Err(HostError::Configuration);
        }
        let name = output.file_name().and_then(|name| name.to_str()).ok_or(HostError::Configuration)?;
        let wire = self.request_recovery_anchor(configuration, trusted_peer)?;
        write_bundle_file(&parent, name, &wire)
    }

    /// Fetch and register the first external anchor only when it matches the
    /// current durable history. A failed verification leaves configuration
    /// unchanged; an interrupted config write may leave an unused new anchor.
    pub fn register_recovery_anchor(
        &mut self,
        configuration: &Path,
        peers: &Path,
        trusted_peer: PeerId,
        output: &Path,
    ) -> Result<(), HostError> {
        let original = read_bounded(configuration, MAX_CONFIG_BYTES)?;
        let config: SenderConfig = serde_json::from_slice(&original)
            .map_err(|_| HostError::Configuration)?;
        if config.recovery_anchor.is_some()
            || build_roster(&config.share, config.generation, config.members)?.membership()
                != self.roster.membership()
        {
            return Err(HostError::Configuration);
        }
        let parent = output.parent().ok_or(HostError::Configuration)?;
        let parent = fs::canonicalize(parent).map_err(HostError::Io)?;
        let state_root = self.generation_marker.parent()
            .and_then(Path::parent).ok_or(HostError::Configuration)?;
        if parent.starts_with(fs::canonicalize(state_root).map_err(HostError::Io)?) {
            return Err(HostError::Configuration);
        }
        let name = output.file_name().and_then(|name| name.to_str())
            .ok_or(HostError::Configuration)?;
        let output = parent.join(name);
        let wire = self.request_recovery_anchor(peers, trusted_peer)?;
        let _lock = self.lock_state()?;
        recovery::verify_anchor(&self.roster, &mut self.store, &wire, trusted_peer)
            .map_err(HostError::Recovery)?;
        if read_bounded(configuration, MAX_CONFIG_BYTES)? != original {
            return Err(HostError::Configuration);
        }
        let mut updated: serde_json::Value = serde_json::from_slice(&original)
            .map_err(|_| HostError::Configuration)?;
        updated.as_object_mut().ok_or(HostError::Configuration)?.insert(
            "recovery_anchor".into(),
            serde_json::json!({"file": output.to_str().ok_or(HostError::Configuration)?,
                               "peer": trusted_peer.iter().map(|byte| format!("{byte:02x}")).collect::<String>()}),
        );
        let updated = serde_json::to_vec_pretty(&updated).map_err(|_| HostError::Configuration)?;
        if updated.len() as u64 > MAX_CONFIG_BYTES {
            return Err(HostError::Configuration);
        }
        write_bundle_file(&parent, name, &wire)?;
        replace_bundle_file(configuration, &updated)
    }

    /// Advance the configured external anchor only after its old and new
    /// signatures agree with the same fully caught-up local history.
    pub fn refresh_recovery_anchor(
        &mut self,
        configuration: &Path,
        peers: &Path,
    ) -> Result<usize, HostError> {
        self.refresh_recovery_anchor_cancellable(configuration, peers, &|| false)
    }

    fn refresh_recovery_anchor_cancellable(
        &mut self,
        configuration: &Path,
        peers: &Path,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<usize, HostError> {
        if cancelled() {
            return Err(HostError::Direct(DirectError::Cancelled));
        }
        let config: SenderConfig = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
            .map_err(|_| HostError::Configuration)?;
        let roster = build_roster(&config.share, config.generation, config.members)?;
        if roster.membership() != self.roster.membership() {
            return Err(HostError::Configuration);
        }
        let anchor = config.recovery_anchor.ok_or(HostError::Configuration)?;
        let trusted_peer = hex::<32>(&anchor.peer)?;
        let path = configuration.parent().ok_or(HostError::Configuration)?.join(anchor.file);
        let path = fs::canonicalize(path).map_err(HostError::Io)?;
        let state_root = self.generation_marker.parent()
            .and_then(Path::parent).ok_or(HostError::Configuration)?;
        if path.starts_with(fs::canonicalize(state_root).map_err(HostError::Io)?) {
            return Err(HostError::Configuration);
        }
        let candidate = self.request_recovery_anchor(peers, trusted_peer)?;
        let added = self.catch_up_cancellable(peers, cancelled)?;
        if cancelled() {
            return Err(HostError::Direct(DirectError::Cancelled));
        }
        let _lock = self.lock_state()?;
        let previous = read_bounded(&path, MAX_RECOVERY_ANCHOR_BYTES)?;
        recovery::verify_anchor_advance(
            &self.roster, &mut self.store, &previous, &candidate, trusted_peer,
        ).map_err(HostError::Recovery)?;
        replace_bundle_file(&path, &candidate)?;
        Ok(added)
    }

    /// Use a registered external anchor whenever a writer imports peer history.
    /// The anchor is advanced only after the old and new signatures both match.
    pub fn catch_up_with_anchor_cancellable(
        &mut self,
        configuration: &Path,
        peers: &Path,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<usize, HostError> {
        let config: SenderConfig = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
            .map_err(|_| HostError::Configuration)?;
        if config.recovery_anchor.is_some() {
            self.refresh_recovery_anchor_cancellable(configuration, peers, cancelled)
        } else {
            let auto_anchor = config.auto_recovery_anchor.clone();
            let added = self.catch_up_cancellable(peers, cancelled)?;
            if let Some(output) = auto_anchor {
                let output = configuration
                    .parent()
                    .ok_or(HostError::Configuration)?
                    .join(output);
                let peer_config: Config = serde_json::from_slice(
                    &read_bounded(peers, MAX_CONFIG_BYTES)?,
                )
                .map_err(|_| HostError::Configuration)?;
                let trusted = peer_config
                    .endpoints()?
                    .into_iter()
                    .next()
                    .and_then(|peer| peer.event_peer)
                    .ok_or(HostError::Configuration)?;
                self.register_recovery_anchor(configuration, peers, trusted, &output)?;
            }
            Ok(added)
        }
    }

    pub fn catch_up_with_anchor(
        &mut self,
        configuration: &Path,
        peers: &Path,
    ) -> Result<usize, HostError> {
        self.catch_up_with_anchor_cancellable(configuration, peers, &|| false)
    }

    fn request_recovery_anchor(
        &self,
        configuration: &Path,
        trusted_peer: PeerId,
    ) -> Result<Vec<u8>, HostError> {
        self.check_generation()?;
        if trusted_peer == self.signer.verifying_key().to_bytes()
            || !self.roster.membership().members.contains(&trusted_peer)
        {
            return Err(HostError::Configuration);
        }
        let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
            .map_err(|_| HostError::Configuration)?;
        let peer = config.endpoints()?.into_iter().next().ok_or(HostError::Configuration)?;
        let roster = build_roster(&config.share, config.generation, config.members)?;
        if roster.membership() != self.roster.membership() {
            return Err(HostError::Configuration);
        }
        let (roots, credentials) = read_credentials(
            configuration,
            &config.ca_der,
            &config.certificate_der,
            &config.private_key_der,
        )?;
        let client = Client::with_baseline(
            roots,
            credentials,
            roster.membership().share,
            roster.membership().generation,
            self.baseline_digest,
        ).map_err(HostError::Tls)?;
        let wire = direct::fetch_recovery_anchor(
            &client, &peer, Duration::from_secs(15), &self.roster, trusted_peer, &self.signer,
        ).map_err(HostError::Direct)?;
        Ok(wire)
    }

    pub fn publish(&mut self, source: &Path) -> Result<EventId, HostError> {
        let source = fs::canonicalize(source).map_err(HostError::Io)?;
        if self.private_paths.iter().any(|private| source.starts_with(private)) {
            return Err(HostError::Configuration);
        }
        let _lock = self.lock_state()?;
        self.ensure_source_review_complete()?;
        let name = source
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(HostError::Configuration)?;
        publish_file(
            &source,
            &mut self.store,
            &self.roster,
            &self.signer,
            &self.completed,
            None,
            name,
        )
        .map_err(HostError::Publish)
    }

    pub fn publish_tree(&mut self, root: &Path) -> Result<TreeSummary, HostError> {
        let root = self.validate_source_root(root)?;
        let _lock = self.lock_state()?;
        self.ensure_source_review_complete()?;
        publish_tree(
            &root,
            &mut self.store,
            &self.roster,
            &self.signer,
            &self.completed,
        )
        .map_err(HostError::Publish)
    }

    /// Keep application state and private credential material outside an
    /// automatically republished source tree.
    pub fn validate_source_root(&self, root: &Path) -> Result<PathBuf, HostError> {
        let root = fs::canonicalize(root).map_err(HostError::Io)?;
        if !root.is_dir()
            || self.private_paths.iter().any(|private| {
                private.starts_with(&root) || (private.is_dir() && root.starts_with(private))
            })
        {
            return Err(HostError::Configuration);
        }
        Ok(root)
    }

    pub fn refresh_tree(&mut self, root: &Path) -> Result<TreeSummary, HostError> {
        let _lock = self.lock_state()?;
        self.ensure_source_review_complete()?;
        self.sweep_archives()?;
        refresh_tree(
            root,
            &mut self.store,
            &self.roster,
            &self.signer,
            &self.completed,
        )
        .map_err(HostError::Publish)
    }

    /// Persist this writer's history proof only after source reconciliation,
    /// verified local bodies, and a durable draft recovery snapshot.
    pub fn acknowledge_history(&mut self, root: &Path) -> Result<(), HostError> {
        let _lock = self.lock_state()?;
        self.ensure_source_review_complete()?;
        let root = self.validate_source_root(root)?;
        let wire = compaction::sign_reconciled_history_ack(
            &self.roster,
            &mut self.store,
            &self.signer,
            &root,
            &self.completed,
        )
        .map_err(HostError::HistoryReadiness)?;
        self.store
            .save_local_history_snapshot(&self.roster)
            .map_err(HostError::Store)?;
        self.store
            .load_local_history_snapshot(&self.roster)
            .map_err(HostError::Store)?
            .ok_or(HostError::Configuration)?;
        compaction::receive_history_ack(&self.roster, &mut self.store, &wire)
            .map_err(HostError::HistoryAgreement)
    }

    /// Check all local preconditions for a future journal compaction without
    /// deleting history or changing the active baseline.
    pub fn compaction_readiness(
        &mut self,
        root: &Path,
    ) -> Result<compaction::CompactionReadiness, HostError> {
        let _lock = self.lock_state()?;
        self.ensure_source_review_complete()?;
        let root = self.validate_source_root(root)?;
        let (path, peer) = self.recovery_anchor.as_ref()
            .ok_or(HostError::CompactionReadiness(
                compaction::CompactionReadinessError::MissingExternalAnchor,
            ))?;
        let wire = read_bounded(path, MAX_RECOVERY_ANCHOR_BYTES)?;
        compaction::verify_compaction_readiness(
            &self.roster,
            &mut self.store,
            &self.signer,
            &root,
            &self.completed,
            &wire,
            *peer,
        )
        .map_err(HostError::CompactionReadiness)
    }

    /// Persist the exact proofs from a fresh compaction preflight. No journal
    /// rows are removed and the active startup path is unchanged.
    pub fn seal_compaction_plan(
        &mut self,
        root: &Path,
    ) -> Result<compaction::CompactionPlan, HostError> {
        let _lock = self.lock_state()?;
        self.ensure_source_review_complete()?;
        let root = self.validate_source_root(root)?;
        let (path, peer) = self.recovery_anchor.as_ref()
            .ok_or(HostError::CompactionReadiness(
                compaction::CompactionReadinessError::MissingExternalAnchor,
            ))?;
        let wire = read_bounded(path, MAX_RECOVERY_ANCHOR_BYTES)?;
        compaction::seal_compaction_plan(
            &self.roster, &mut self.store, &self.signer, &root,
            &self.completed, &wire, *peer,
        ).map_err(HostError::CompactionReadiness)
    }

    /// Revalidate the saved plan against current files, journal, witnesses,
    /// signed peer proofs, and the independently stored anchor file.
    pub fn verify_compaction_plan(
        &mut self,
        root: &Path,
    ) -> Result<compaction::CompactionPlan, HostError> {
        let _lock = self.lock_state()?;
        self.ensure_source_review_complete()?;
        let root = self.validate_source_root(root)?;
        let (path, peer) = self.recovery_anchor.as_ref()
            .ok_or(HostError::CompactionReadiness(
                compaction::CompactionReadinessError::MissingExternalAnchor,
            ))?;
        let wire = read_bounded(path, MAX_RECOVERY_ANCHOR_BYTES)?;
        let ready = compaction::verify_compaction_readiness(
            &self.roster, &mut self.store, &self.signer, &root,
            &self.completed, &wire, *peer,
        ).map_err(HostError::CompactionReadiness)?;
        let plan = compaction::verify_sealed_compaction_plan(
            &self.roster, &mut self.store, self.signer.verifying_key().to_bytes(),
        ).map_err(HostError::CompactionReadiness)?
            .ok_or(HostError::CompactionReadiness(
                compaction::CompactionReadinessError::MissingPlan,
            ))?;
        if plan.anchor_wire != wire || plan.anchor_peer != *peer
            || plan.frontier != ready.frontier
            || plan.checkpoint != ready.checkpoint
            || plan.snapshot_digest != ready.snapshot_digest
        {
            return Err(HostError::CompactionReadiness(
                compaction::CompactionReadinessError::ChangedDuringReview,
            ));
        }
        Ok(plan)
    }

    /// Compact an independently copied generation directory. The active
    /// journal, cache, witness files and source remain unchanged.
    pub fn stage_verified_compaction(
        &mut self,
        root: &Path,
        output: &Path,
    ) -> Result<compaction::CompactionPlan, HostError> {
        let _lock = self.lock_state()?;
        self.ensure_source_review_complete()?;
        let root = self.validate_source_root(root)?;
        let (anchor_path, anchor_peer) = self.recovery_anchor.as_ref()
            .ok_or(HostError::CompactionReadiness(
                compaction::CompactionReadinessError::MissingExternalAnchor,
            ))?;
        let anchor = read_bounded(anchor_path, MAX_RECOVERY_ANCHOR_BYTES)?;
        let plan = compaction::verify_sealed_compaction_plan(
            &self.roster, &mut self.store, self.signer.verifying_key().to_bytes(),
        ).map_err(HostError::CompactionReadiness)?
            .ok_or(HostError::CompactionReadiness(
                compaction::CompactionReadinessError::MissingPlan,
            ))?;
        let ready = compaction::verify_compaction_readiness(
            &self.roster, &mut self.store, &self.signer, &root,
            &self.completed, &anchor, *anchor_peer,
        ).map_err(HostError::CompactionReadiness)?;
        if plan.anchor_wire != anchor || plan.anchor_peer != *anchor_peer
            || plan.frontier != ready.frontier || plan.checkpoint != ready.checkpoint
            || plan.snapshot_digest != ready.snapshot_digest
        {
            return Err(HostError::CompactionReadiness(
                compaction::CompactionReadinessError::ChangedDuringReview,
            ));
        }
        let state = fs::canonicalize(self.write_lock.parent()
            .ok_or(HostError::Configuration)?).map_err(HostError::Io)?;
        ensure_sender_generation_exclusive(&state)?;
        let parent = fs::canonicalize(output.parent().ok_or(HostError::Configuration)?)
            .map_err(HostError::Io)?;
        let name = output.file_name().and_then(|name| name.to_str())
            .ok_or(HostError::Configuration)?;
        if state.parent() != Some(parent.as_path()) || name.parse::<u64>().is_ok()
            || output.try_exists().map_err(HostError::Io)?
        {
            return Err(HostError::Configuration);
        }
        let output = parent.join(name);
        fs::create_dir(&output).map_err(HostError::Io)?;
        self.store.snapshot_database(&output.join("sync.db"))
            .map_err(HostError::Store)?;
        rejoin::copy_flat(&state.join("files"), &output.join("files"))
            .map_err(HostError::RejoinArchive)?;
        let witness = self.store.event_witness_path().ok_or(HostError::Configuration)?;
        rejoin::copy_flat(witness, &output.join("witness"))
            .map_err(HostError::RejoinArchive)?;
        let mut staged = Store::open(output.join("sync.db"), self.roster.membership().clone())
            .map_err(HostError::Store)?;
        staged.enable_event_witness(output.join("witness"))
            .map_err(HostError::Store)?;
        let staged_blobs = BlobStore::open_existing(output.join("files"))
            .map_err(HostError::Io)?;
        let staged_plan = compaction::prune_verified_history(
            &self.roster, &mut staged, &self.signer, &root,
            &staged_blobs, &anchor, *anchor_peer,
        ).map_err(HostError::CompactionReadiness)?;
        if staged_plan != plan {
            return Err(HostError::RejoinIncomplete);
        }
        drop(staged);
        let mut verified = Store::open_pruned_verified(
            output.join("sync.db"), &self.roster,
            self.signer.verifying_key().to_bytes(), &anchor,
        ).map_err(HostError::Store)?;
        verified.enable_event_witness(output.join("witness"))
            .map_err(HostError::Store)?;
        verified.verify_event_witness().map_err(HostError::Store)?;
        if crate::replica::ReplicaSnapshot::capture(verified.replica())
                != crate::replica::ReplicaSnapshot::capture(self.store.replica())
            || !crate::source_review::candidates(&root, verified.replica())
                .map_err(HostError::Io)?.is_empty()
        {
            return Err(HostError::RejoinIncomplete);
        }
        let current = compaction::verify_sealed_compaction_plan(
            &self.roster, &mut self.store, self.signer.verifying_key().to_bytes(),
        ).map_err(HostError::CompactionReadiness)?;
        if current.as_ref() != Some(&plan) {
            return Err(HostError::RejoinIncomplete);
        }
        let marker = crate::sha256(&crate::store::encode(&plan).map_err(HostError::Store)?);
        write_bundle_file(&output, "compaction-ready.bin", &marker)?;
        Ok(plan)
    }

    /// Activate a verified compact generation while retaining the old one.
    /// The durable marker allows the operation to resume after interruption.
    pub fn activate_staged_compaction(
        configuration: &Path,
        state_root: &Path,
        source: &Path,
        prepared_state: &Path,
    ) -> Result<PathBuf, HostError> {
        let mut sender = Self::open(configuration, state_root)?;
        sender.verify_compaction_plan(source)?;
        let source = sender.validate_source_root(source)?;
        let state = fs::canonicalize(sender.write_lock.parent()
            .ok_or(HostError::Configuration)?).map_err(HostError::Io)?;
        let prepared_state = fs::canonicalize(prepared_state).map_err(HostError::Io)?;
        if prepared_state.parent() != state.parent() || prepared_state == state {
            return Err(HostError::Configuration);
        }
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random)
            .map_err(|error| HostError::Io(std::io::Error::other(error.to_string())))?;
        let id: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let old_state = state.with_file_name(format!(
            "{}.compaction-old-{id}",
            state.file_name().and_then(|name| name.to_str()).ok_or(HostError::Configuration)?,
        ));
        if old_state.try_exists().map_err(HostError::Io)? {
            return Err(HostError::Configuration);
        }
        let plan = CompactionSwitch {
            version: 1,
            configuration: fs::canonicalize(configuration).map_err(HostError::Io)?,
            state_root: fs::canonicalize(state_root).map_err(HostError::Io)?,
            source,
            state,
            old_state,
            prepared_state,
        };
        let config: SenderConfig = serde_json::from_slice(
            &read_bounded(configuration, MAX_CONFIG_BYTES)?,
        ).map_err(|_| HostError::Configuration)?;
        verify_compaction_switch(&plan, &config)?;
        let _lock = sender.lock_state()?;
        let bytes = serde_json::to_vec_pretty(&plan).map_err(|_| HostError::Configuration)?;
        write_bundle_file(plan.state.parent().ok_or(HostError::Configuration)?,
            "compaction-switch.json", &bytes)?;
        drop(_lock);
        drop(sender);
        Self::resume_staged_compaction(configuration, state_root)
    }

    pub fn resume_staged_compaction(
        configuration: &Path,
        state_root: &Path,
    ) -> Result<PathBuf, HostError> {
        let config: SenderConfig = serde_json::from_slice(
            &read_bounded(configuration, MAX_CONFIG_BYTES)?,
        ).map_err(|_| HostError::Configuration)?;
        let state_root = fs::canonicalize(state_root).map_err(HostError::Io)?;
        let share_root = state_root.join(config.share.to_ascii_lowercase());
        let marker = share_root.join("compaction-switch.json");
        let plan: CompactionSwitch = serde_json::from_slice(&read_bounded(&marker, 32 * 1024)?)
            .map_err(|_| HostError::Configuration)?;
        validate_compaction_switch(&plan, configuration, &state_root,
            &config.share, config.generation)?;
        let session = OpenOptions::new().read(true).write(true).create(false)
            .open(share_root.join("rejoin-run.lock")).map_err(HostError::Io)?;
        session.try_lock().map_err(|_| HostError::RejoinIncomplete)?;
        verify_compaction_switch(&plan, &config)?;
        if !plan.old_state.try_exists().map_err(HostError::Io)? {
            fs::rename(&plan.state, &plan.old_state).map_err(HostError::Io)?;
        }
        if !plan.state.try_exists().map_err(HostError::Io)? {
            fs::rename(&plan.prepared_state, &plan.state).map_err(HostError::Io)?;
        }
        verify_compaction_switch(&plan, &config)?;
        fs::remove_file(&marker).map_err(HostError::Io)?;
        Ok(plan.old_state)
    }

    /// Explicitly exchange previously issued proofs with a configured peer.
    /// This is separate from the regular sync session for older app versions.
    pub fn exchange_history_acknowledgements(
        &mut self,
        configuration: &Path,
    ) -> Result<(), HostError> {
        let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
            .map_err(|_| HostError::Configuration)?;
        let peers = config.endpoints()?;
        let scope = build_roster(&config.share, config.generation, config.members)?;
        if scope.membership() != self.roster.membership() {
            return Err(HostError::Configuration);
        }
        let (roots, credentials) = read_credentials(
            configuration,
            &config.ca_der,
            &config.certificate_der,
            &config.private_key_der,
        )?;
        let client = Client::with_baseline(
            roots,
            credentials,
            self.roster.membership().share,
            self.roster.membership().generation,
            self.baseline_digest,
        )
        .map_err(HostError::Tls)?;
        let _lock = self.lock_state()?;
        let mut first_error = None;
        let mut succeeded = false;
        for peer in &peers {
            match direct::exchange_history_acknowledgements(
                &client,
                peer,
                Duration::from_secs(15),
                &mut self.store,
                &self.roster,
                &self.signer,
            ) {
                Ok(()) => succeeded = true,
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        if succeeded {
            Ok(())
        } else {
            Err(first_error.map_or(HostError::Configuration, HostError::Direct))
        }
    }

    /// List locally issued, single-headed shared files whose exact source
    /// name is absent. A missing parent or inaccessible directory is not
    /// evidence of a deletion. The caller must still review each candidate.
    pub fn missing_source_files(
        &mut self,
        root: &Path,
    ) -> Result<Vec<(Vec<String>, EventId)>, HostError> {
        let _lock = self.lock_state()?;
        let root = self.validate_source_root(root)?;
        self.store.refresh().map_err(HostError::Store)?;
        let directory = open_root(&root).map_err(HostError::Io)?;
        let replica = self.store.replica();
        let projection = Projection::new(replica);
        let local_peer = self.signer.verifying_key().to_bytes();
        let mut missing = Vec::new();
        for object in replica.objects() {
            let mut heads = replica.heads(object);
            let Some(head) = heads.next() else { continue };
            if heads.next().is_some()
                || head.id.peer != local_peer
                || !head.change.entry().is_some_and(|entry| matches!(entry.kind, EntryKind::File(_)))
                || self.store.signed_event(head.id).is_none()
            {
                continue;
            }
            let Ok(path) = projection.path(object) else { continue };
            let target = match NewFileTarget::existing(&directory, &path) {
                Ok(target) => target,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(HostError::Io(error)),
            };
            if target.name_is_vacant().map_err(HostError::Io)? {
                missing.push((path.into_iter().map(str::to_owned).collect::<Vec<_>>(), head.id));
            }
        }
        missing.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(missing)
    }

    /// Publish a tombstone only for the version and missing source name the
    /// user reviewed. This leaves the physical source folder untouched.
    pub fn delete_missing_source_file(
        &mut self,
        root: &Path,
        shared_path: &str,
        reviewed: EventId,
    ) -> Result<EventId, HostError> {
        let _lock = self.lock_state()?;
        self.ensure_source_review_complete()?;
        let root = self.validate_source_root(root)?;
        let current = self.shared_head(shared_path, false)?;
        if current != reviewed || current.peer != self.signer.verifying_key().to_bytes() {
            return Err(HostError::Publish(PublishError::StaleBase));
        }
        let object = self.store.replica().get(current).ok_or(HostError::Publish(PublishError::StaleBase))?.object;
        let path = Projection::new(self.store.replica()).path(object)
            .map_err(|_| HostError::Publish(PublishError::StaleBase))?;
        let directory = open_root(&root).map_err(HostError::Io)?;
        let target = NewFileTarget::existing(&directory, &path).map_err(HostError::Io)?;
        if !target.name_is_vacant().map_err(HostError::Io)? {
            return Err(HostError::Publish(PublishError::StaleBase));
        }
        revise_file(None, &mut self.store, &self.roster, &self.signer, &self.completed, current)
            .map_err(HostError::Publish)
    }

    /// Keep the reviewed file ID when the user selects its new physical file.
    /// Both the old vacancy and the destination bytes are checked before a
    /// signed move (possibly with changed contents) is published. No source
    /// file is modified by this call.
    pub fn relocate_missing_source_file(
        &mut self,
        root: &Path,
        shared_path: &str,
        reviewed: EventId,
        destination: &Path,
    ) -> Result<EventId, HostError> {
        let _lock = self.lock_state()?;
        self.ensure_source_review_complete()?;
        let root = self.validate_source_root(root)?;
        let current = self.shared_head(shared_path, false)?;
        if current != reviewed || current.peer != self.signer.verifying_key().to_bytes() {
            return Err(HostError::Publish(PublishError::StaleBase));
        }
        let event = self.store.replica().get(current).ok_or(HostError::Publish(PublishError::StaleBase))?;
        let object = event.object;
        let Some(EntryKind::File(hash)) = event.change.entry().map(|entry| &entry.kind) else {
            return Err(HostError::Publish(PublishError::StaleBase));
        };
        let hash = *hash;
        let old_path = Projection::new(self.store.replica()).path(object)
            .map_err(|_| HostError::Publish(PublishError::StaleBase))?;
        let directory = open_root(&root).map_err(HostError::Io)?;
        let old = NewFileTarget::existing(&directory, &old_path).map_err(HostError::Io)?;
        if !old.name_is_vacant().map_err(HostError::Io)? {
            return Err(HostError::Publish(PublishError::StaleBase));
        }
        let destination = fs::canonicalize(destination).map_err(HostError::Io)?;
        let relative = destination.strip_prefix(&root).map_err(|_| HostError::Configuration)?;
        let components = relative.iter().map(|component| component.to_str().ok_or(HostError::Configuration))
            .collect::<Result<Vec<_>, _>>()?;
        if components.is_empty() {
            return Err(HostError::Configuration);
        }
        for component in &components {
            collision_key(component).map_err(|error| HostError::Publish(PublishError::InvalidName(error)))?;
        }
        let mut target = NewFileTarget::existing(&directory, &components).map_err(HostError::Io)?;
        let stored = self.completed.open_candidate(hash).map_err(HostError::Io)?;
        let expected = Blob { hash, length: stored.metadata().map_err(HostError::Io)?.len() };
        self.completed.open_verified(expected).map_err(HostError::Io)?;
        let observed = target.inspect(object).map_err(HostError::Io)?
            .ok_or(HostError::Publish(PublishError::StaleBase))?;
        let replacement = if observed == expected {
            observed
        } else {
            let copied = store_file(&destination, &self.completed).map_err(HostError::Publish)?;
            if copied != observed {
                return Err(HostError::Publish(PublishError::StaleBase));
            }
            copied
        };
        let (name, parents) = components.split_last().ok_or(HostError::Configuration)?;
        let parent = publish_directory_path(&root, parents, &mut self.store, &self.roster, &self.signer)
            .map_err(HostError::Publish)?;
        if !old.name_is_vacant().map_err(HostError::Io)?
            || target.inspect(object).map_err(HostError::Io)? != Some(replacement)
        {
            return Err(HostError::Publish(PublishError::StaleBase));
        }
        if replacement == expected {
            relocate_file(&mut self.store, &self.roster, &self.signer, current, parent, name)
                .map_err(HostError::Publish)
        } else {
            relocate_file_with_content(
                &mut self.store, &self.roster, &self.signer, &self.completed,
                current, parent, name, replacement,
            ).map_err(HostError::Publish)
        }
    }

    /// Issue a change for a single existing, non-conflicted shared file.
    /// The shared path uses slash-separated protocol components.
    pub fn revise(
        &mut self,
        shared_path: &str,
        source: Option<&Path>,
    ) -> Result<EventId, HostError> {
        let _lock = self.lock_state()?;
        self.ensure_source_review_complete()?;
        let base = self.shared_head(shared_path, false)?;
        revise_file(
            source,
            &mut self.store,
            &self.roster,
            &self.signer,
            &self.completed,
            base,
        )
        .map_err(HostError::Publish)
    }

    pub fn relocate(&mut self, shared_path: &str, destination: &str) -> Result<EventId, HostError> {
        let _lock = self.lock_state()?;
        self.ensure_source_review_complete()?;
        let base = self.shared_head(shared_path, false)?;
        let (parent, name) = match destination.rsplit_once('/') {
            Some((parent, name)) => {
                let event = self.shared_head(parent, true)?;
                let parent = self
                    .store
                    .replica()
                    .get(event)
                    .ok_or(HostError::Publish(PublishError::InvalidParent))?
                    .object;
                (Some(parent), name)
            }
            None => (None, destination),
        };
        relocate_file(
            &mut self.store,
            &self.roster,
            &self.signer,
            base,
            parent,
            name,
        )
        .map_err(HostError::Publish)
    }

    pub fn conflicts(&mut self) -> Result<Vec<Vec<Event>>, HostError> {
        self.store.refresh().map_err(HostError::Store)?;
        let replica = self.store.replica();
        Ok(replica
            .objects()
            .filter(|&object| replica.has_conflict(object))
            .map(|object| replica.heads(object).cloned().collect())
            .collect())
    }

    pub fn history(&mut self) -> Result<serde_json::Value, HostError> {
        self.store.refresh().map_err(HostError::Store)?;
        let history = self
            .store
            .archive_choices(std::time::SystemTime::now())
            .map_err(HostError::Store)?;
        let format_id = |id: EventId| {
            let peer: String = id.peer.iter().map(|byte| format!("{byte:02x}")).collect();
            format!("{peer}:{}", id.sequence)
        };
        Ok(serde_json::Value::Array(
            history
                .into_iter()
                .map(|(selection, archive)| {
                    let current: Vec<_> = self
                        .store
                        .replica()
                        .heads(archive.object)
                        .map(|head| format_id(head.id))
                        .collect();
                    serde_json::json!({
                        "archive": format_id(archive.event),
                        "id": selection.id,
                        "replaced_by": format_id(archive.replaced_by),
                        "current_heads": current,
                        "path": archive.path,
                        "bytes": archive.content.length,
                        "archived_at": archive.archived_at,
                    })
                })
                .collect(),
        ))
    }

    pub fn protected_originals_report(&mut self) -> Result<serde_json::Value, HostError> {
        self.store.refresh().map_err(HostError::Store)?;
        let originals = self
            .store
            .protected_originals(&self.completed)
            .map_err(HostError::Io)?;
        let storage = crate::archive::ProtectedStorage::from_originals(&originals);
        Ok(serde_json::json!({
            "files": storage.files,
            "bytes": storage.bytes,
            "missing": storage.missing,
            "originals": originals,
        }))
    }

    pub fn delete_history(
        &mut self,
        selected: &[crate::archive::ArchiveSelection],
    ) -> Result<usize, HostError> {
        let _lock = self.lock_state()?;
        self.store
            .delete_archives(&self.completed, selected, std::time::SystemTime::now())
            .map_err(HostError::Store)
    }

    pub fn restore_archive(
        &mut self,
        archived: EventId,
        reviewed: EventId,
    ) -> Result<EventId, HostError> {
        let _lock = self.lock_state()?;
        self.ensure_source_review_complete()?;
        restore_archived_file(
            &mut self.store,
            &self.roster,
            &self.signer,
            &self.completed,
            archived,
            reviewed,
        )
        .map_err(HostError::Publish)
    }

    pub fn resolve_conflict(
        &mut self,
        choice: EventId,
        reviewed: BTreeSet<EventId>,
    ) -> Result<EventId, HostError> {
        let _lock = self.lock_state()?;
        self.ensure_source_review_complete()?;
        resolve_file_conflict(
            &mut self.store,
            &self.roster,
            &self.signer,
            &self.completed,
            choice,
            reviewed,
        )
        .map_err(HostError::Publish)
    }

    fn shared_head(&mut self, shared_path: &str, directory: bool) -> Result<EventId, HostError> {
        let target: Vec<_> = shared_path
            .split('/')
            .map(collision_key)
            .collect::<Result<_, _>>()
            .map_err(|error| HostError::Publish(PublishError::InvalidName(error)))?;
        self.store.refresh().map_err(HostError::Store)?;

        {
            let replica = self.store.replica();
            let projection = Projection::new(replica);
            replica
                .objects()
                .find_map(|object| {
                    let mut heads = replica.heads(object);
                    let first = heads.next()?;
                    if heads.next().is_some()
                        || !first.change.entry().is_some_and(|entry| {
                            matches!(entry.kind, EntryKind::Directory) == directory
                        })
                    {
                        return None;
                    }
                    let path = projection.path(object).ok()?;
                    if path.len() == target.len()
                        && path
                            .iter()
                            .zip(&target)
                            .all(|(name, key)| collision_key(name).is_ok_and(|value| value == *key))
                    {
                        Some(first.id)
                    } else {
                        None
                    }
                })
                .ok_or(HostError::Publish(PublishError::StaleBase))
        }
    }

    pub fn bind(&self) -> Result<TcpListener, HostError> {
        self.check_generation()?;
        TcpListener::bind(self.address).map_err(HostError::Io)
    }

    /// Import signed peer changes and verified content into this sender's cache.
    pub fn catch_up(&mut self, configuration: &Path) -> Result<usize, HostError> {
        self.catch_up_cancellable(configuration, &|| false)
    }

    pub fn catch_up_cancellable(
        &mut self,
        configuration: &Path,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<usize, HostError> {
        if cancelled() {
            return Err(HostError::Direct(DirectError::Cancelled));
        }
        let config: Config =
            serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
                .map_err(|_| HostError::Configuration)?;
        let peers = config.endpoints()?;
        let scope = build_roster(&config.share, config.generation, config.members)?;
        if scope.membership() != self.roster.membership() {
            return Err(HostError::Configuration);
        }
        let (roots, credentials) = read_credentials(
            configuration,
            &config.ca_der,
            &config.certificate_der,
            &config.private_key_der,
        )?;
        let client = Client::with_baseline(
            roots,
            credentials,
            self.roster.membership().share,
            self.roster.membership().generation,
            self.baseline_digest,
        )
        .map_err(HostError::Tls)?;
        let _lock = self.lock_state()?;
        let chunks =
            BlobStore::open(self.write_lock.with_file_name("chunks")).map_err(HostError::Io)?;
        self.store.refresh().map_err(HostError::Store)?;
        let before = self.store.event_order().len();
        let mut first_error = None;
        let mut succeeded = false;
        for peer in &peers {
            if cancelled() {
                return Err(HostError::Direct(DirectError::Cancelled));
            }
            match direct::pull_serving_cache_cancellable(
                &client,
                peer,
                Duration::from_secs(15),
                &mut self.store,
                &self.roster,
                &self.signer,
                &chunks,
                &self.completed,
                cancelled,
            ) {
                Ok(_) => succeeded = true,
                Err(DirectError::Cancelled) => {
                    return Err(HostError::Direct(DirectError::Cancelled));
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        if !succeeded {
            return Err(first_error.map_or(HostError::Configuration, HostError::Direct));
        }
        if cancelled() {
            return Err(HostError::Direct(DirectError::Cancelled));
        }
        Ok(self.store.event_order().len().saturating_sub(before))
    }

    /// Merge signed confirmations from this device's receiving state into
    /// its serving state. Both states must have the same trusted roster and
    /// generation; missing successor events are retried on a later import.
    pub fn import_local_confirmations(
        &mut self,
        configuration: &Path,
        receiver_state_root: &Path,
        destination: &Path,
    ) -> Result<usize, HostError> {
        let config: Config =
            serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
                .map_err(|_| HostError::Configuration)?;
        let roster = build_roster(&config.share, config.generation, config.members)?;
        if roster.membership() != self.roster.membership() || !destination.is_dir() {
            return Err(HostError::Configuration);
        }
        let destination = destination.canonicalize().map_err(HostError::Io)?;
        let destination_id = crate::sha256(destination.as_os_str().as_encoded_bytes());
        let destination_id: String = destination_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let source_root = receiver_state_root
            .join(config.share.to_ascii_lowercase())
            .join(config.generation.to_string())
            .join(destination_id);
        if !source_root.join("sync.db").is_file() {
            return Err(HostError::Configuration);
        }
        let source_completed = BlobStore::open(source_root.join("files")).map_err(HostError::Io)?;
        let config_directory = configuration.parent().ok_or(HostError::Configuration)?;
        let (source, baseline_digest) = open_host_store(
            &source_root,
            &source_completed,
            &roster,
            config_directory,
            config.migration.as_ref(),
            None,
        )?;
        if baseline_digest != self.baseline_digest {
            return Err(HostError::Configuration);
        }
        let _lock = self.lock_state()?;
        self.store.refresh().map_err(HostError::Store)?;
        let mut cursor = 0_i64;
        let mut imported = 0;
        loop {
            let page = source
                .signed_confirmations_page(cursor, 128)
                .map_err(HostError::Store)?;
            if page.is_empty() {
                break;
            }
            for (id, wire) in page {
                let confirmation = self
                    .roster
                    .verify_confirmation(&wire)
                    .map_err(HostError::Authentication)?;
                if self.store.replica().get(confirmation.successor).is_some() {
                    self.roster
                        .receive_confirmation(&mut self.store, &wire)
                        .map_err(HostError::Authentication)?;
                    imported += 1;
                }
                cursor = id;
            }
        }
        Ok(imported)
    }

    /// Export migration data. Write the signed transition last so an
    /// interrupted export cannot be mistaken for a completed bundle.
    pub fn prepare_generation(
        &mut self,
        next_configuration: &Path,
        administrator_key: &Path,
        output: &Path,
    ) -> Result<usize, HostError> {
        let old = self.roster.membership();
        let roster = read_sender_roster(next_configuration)?;
        let next = roster.membership().generation;
        if roster.membership().share != old.share || old.generation.checked_add(1) != Some(next) {
            return Err(HostError::Configuration);
        }
        let material = read_bounded(administrator_key, 32)?;
        let seed = material
            .as_slice()
            .try_into()
            .map_err(|_| HostError::Configuration)?;
        let administrator = PeerSigningKey::from_bytes(seed);
        let key_id = administrator.verifying_key().to_bytes();
        if old.members.contains(&key_id) || roster.membership().members.contains(&key_id) {
            return Err(HostError::Configuration);
        }
        let _lock = self.lock_state()?;
        let checkpoint = self
            .store
            .generation_checkpoint(std::time::SystemTime::now())
            .map_err(HostError::Store)?;
        let bytes = checkpoint
            .encode()
            .map_err(StoreError::from)
            .map_err(HostError::Store)?;
        if bytes.len() as u64 > MAX_CHECKPOINT_BYTES {
            return Err(HostError::CheckpointTooLarge);
        }
        let transition = GenerationTransition {
            share: old.share,
            previous: old.generation,
            next,
            checkpoint: crate::sha256(&bytes),
            members: roster.roles().clone(),
        };
        let signature = transition
            .sign(&administrator)
            .map_err(HostError::Transition)?;
        transition
            .verify_checkpoint_with_authority(&bytes, &self.roster, &administrator.verifying_key())
            .map_err(HostError::Transition)?;

        fs::create_dir(output).map_err(HostError::Io)?;
        let staged = BlobStore::open(output.join("files")).map_err(HostError::Io)?;
        let count = checkpoint
            .stage_contents(&self.completed, &staged)
            .map_err(HostError::CheckpointData)?;
        write_bundle_file(output, "checkpoint.bin", &bytes)?;
        write_bundle_file(output, "transition.bin", &signature)?;
        Ok(count)
    }

    /// Ensure a staged transition still describes this complete old-generation
    /// state. The caller must stop old-generation services before using this
    /// as an activation gate; checking alone does not freeze future writes.
    pub fn staged_generation_is_current(&mut self, checkpoint_path: &Path) -> Result<bool, HostError> {
        let _lock = self.lock_state()?;
        let bytes = read_bounded(checkpoint_path, MAX_CHECKPOINT_BYTES)?;
        let expected = GenerationCheckpoint::decode(&bytes)
            .map_err(|_| HostError::Configuration)?;
        let current = self.store.generation_checkpoint(std::time::SystemTime::now())
            .map_err(HostError::Store)?;
        Ok(current == expected)
    }

    pub fn serve(&mut self, socket: TcpStream) -> Result<(), HostError> {
        self.check_generation()?;
        // Another handle may have published while this listener was idle.
        // Read those commits before calculating the peer's event frontier.
        self.store.refresh().map_err(HostError::Store)?;
        if let Some((path, trusted_peer)) = &self.recovery_anchor {
            let wire = read_bounded(path, MAX_RECOVERY_ANCHOR_BYTES)?;
            recovery::verify_anchor(&self.roster, &mut self.store, &wire, *trusted_peer)
                .map_err(HostError::Recovery)?;
        }
        {
            let lock = self.open_state_lock()?;
            // A concurrent outbound pull may be waiting for this peer to serve.
            match lock.try_lock() {
                Ok(()) => self.sweep_archives()?,
                Err(std::fs::TryLockError::WouldBlock) => {}
                Err(std::fs::TryLockError::Error(error)) => return Err(HostError::Io(error)),
            }
        }
        let status_configuration = self.peer_status_configuration.clone();
        let active = RefCell::new(None);
        let observed = RefCell::new(None);
        let result = direct::serve_signed(
            &self.server,
            socket,
            &self.client_pins,
            &self.client_identity_peers,
            Duration::from_secs(15),
            &mut self.store,
            &self.roster,
            &self.completed,
            &self.signer,
            &|peer| {
                if let Some(peer) = peer {
                    *observed.borrow_mut() = Some(peer);
                    *active.borrow_mut() = peer_status::begin(&status_configuration, peer).ok();
                }
            },
        );
        drop(active);
        if let Some(peer) = observed.into_inner() {
            let _ = peer_status::finish(&status_configuration, peer, result.is_ok());
        }
        result.map_err(HostError::Direct)
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ConfigRole {
    Reader,
    Writer,
}

#[derive(Debug)]
pub enum HostError {
    Configuration,
    Authentication(AuthError),
    Io(std::io::Error),
    Store(StoreError),
    Recovery(RecoveryError),
    Tls(TlsError),
    Direct(DirectError),
    Publish(PublishError),
    Transition(TransitionError),
    CheckpointData(CheckpointDataError),
    CheckpointTooLarge,
    Baseline(BaselineError),
    HistoryReadiness(ReadinessError),
    HistoryAgreement(AgreementError),
    CompactionReadiness(compaction::CompactionReadinessError),
    RejoinReview(compaction::RejoinError),
    RejoinArchive(RejoinStateArchiveError),
    RejoinIncomplete,
    InactiveGeneration,
    RecoveryReviewRequired,
    #[cfg(target_os = "ios")]
    Materialize(crate::materialize::MaterializeError),
}

#[cfg(target_os = "ios")]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PendingLocalKind {
    Update,
    Delete,
    Move,
}

#[cfg(target_os = "ios")]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingLocalFile {
    pub object: String,
    pub kind: PendingLocalKind,
    pub source: Vec<String>,
    pub destination: Option<Vec<String>>,
}

#[cfg(target_os = "ios")]
pub enum PendingScanError {
    Layout(HostError),
    Lock(HostError),
    Open(HostError),
    List(HostError),
}

struct LocalReceiverLayout {
    roster: Roster,
    migration: Option<MigrationConfig>,
    recovery_anchor: Option<RecoveryAnchorConfig>,
    own_peer: Option<PeerId>,
    generation: u64,
    destination: PathBuf,
    share_root: PathBuf,
    state: PathBuf,
    witness: PathBuf,
}

/// Serialize receiver work with its own future rejoin switch. Sender sessions
/// have a separate lock so normal two-way synchronization can continue.
fn lock_receiver_session(share_root: &Path) -> Result<File, HostError> {
    let session = lock_receiver_session_raw(share_root)?;
    for marker in ["rejoin-switch.json", "compaction-switch.json",
                   "receiver-rejoin-switch.json"] {
        if share_root.join(marker).try_exists().map_err(HostError::Io)? {
            return Err(HostError::RejoinIncomplete);
        }
    }
    Ok(session)
}

fn lock_receiver_session_raw(share_root: &Path) -> Result<File, HostError> {
    fs::create_dir_all(share_root).map_err(HostError::Io)?;
    let session = OpenOptions::new().read(true).write(true).create(true)
        .truncate(false).open(share_root.join("receiver-run.lock"))
        .map_err(HostError::Io)?;
    session.try_lock().map_err(|_| HostError::RejoinIncomplete)?;
    Ok(session)
}

#[cfg(test)]
mod receiver_switch_lock_tests {
    use super::*;

    #[test]
    fn receiver_switch_marker_and_active_session_block_new_receiver_work() {
        let root = tempfile::tempdir().unwrap();
        let share = root.path().join("share");
        let active = lock_receiver_session(&share).unwrap();
        let sender = OpenOptions::new().read(true).write(true).create(true)
            .truncate(false).open(share.join("rejoin-run.lock")).unwrap();
        sender.try_lock_shared().unwrap();
        assert!(matches!(lock_receiver_session(&share), Err(HostError::RejoinIncomplete)));
        drop(active);
        assert!(lock_receiver_session(&share).is_ok());
        drop(sender);
        fs::write(share.join("receiver-rejoin-switch.json"), b"pending").unwrap();
        assert!(matches!(lock_receiver_session(&share), Err(HostError::RejoinIncomplete)));
    }
}

fn local_receiver_layout(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
) -> Result<LocalReceiverLayout, HostError> {
    let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
        .map_err(|_| HostError::Configuration)?;
    let roster = build_roster(&config.share, config.generation, config.members)?;
    let own_peer = if config.recovery_anchor.is_some() {
        config.event_key.as_ref().map(|name| {
            let seed: [u8; 32] = read_bounded(
                &configuration.parent().ok_or(HostError::Configuration)?.join(name), 32,
            )?.try_into().map_err(|_| HostError::Configuration)?;
            Ok::<_, HostError>(PeerSigningKey::from_bytes(&seed).verifying_key().to_bytes())
        }).transpose()?
    } else { None };
    let destination = destination.canonicalize().map_err(HostError::Io)?;
    if !destination.is_dir() {
        return Err(HostError::Configuration);
    }
    let destination_id: String = crate::sha256(destination.as_os_str().as_encoded_bytes())
        .iter().map(|byte| format!("{byte:02x}")).collect();
    let share_root = state_root.join(config.share.to_ascii_lowercase());
    for marker in ["rejoin-switch.json", "compaction-switch.json",
                   "receiver-rejoin-switch.json"] {
        if share_root.join(marker).try_exists().map_err(HostError::Io)? {
            return Err(HostError::RejoinIncomplete);
        }
    }
    let state = share_root.join(config.generation.to_string()).join(&destination_id);
    let witness = share_root.join("witness").join(config.generation.to_string()).join(&destination_id);
    Ok(LocalReceiverLayout {
        roster, migration: config.migration, recovery_anchor: config.recovery_anchor,
        own_peer,
        generation: config.generation,
        destination, share_root, state, witness,
    })
}

fn open_local_receiver(
    configuration: &Path,
    layout: LocalReceiverLayout,
) -> Result<(Store, BlobStore, PathBuf), HostError> {
    let state_root = layout.share_root.parent().ok_or(HostError::Configuration)?;
    let completed = BlobStore::open(layout.state.join("files")).map_err(HostError::Io)?;
    let (mut store, digest) = open_host_store(
        &layout.state, &completed, &layout.roster,
        configuration.parent().ok_or(HostError::Configuration)?,
        layout.migration.as_ref(),
        layout.recovery_anchor.as_ref().and_then(|anchor| {
            layout.own_peer.map(|peer| (anchor, peer, state_root))
        }),
    )?;
    check_generation(&layout.share_root.join("active-generation"), layout.generation, digest, false)?;
    store.enable_event_witness(layout.witness).map_err(HostError::Store)?;
    verify_receiver_anchor(configuration, state_root, &layout.destination, &layout.roster, &mut store,
                           layout.recovery_anchor.as_ref(), layout.own_peer)?;
    store.refresh().map_err(HostError::Store)?;
    Ok((store, completed, layout.destination))
}

/// Sign a receiver proof after a completed pull and a physical destination
/// review. The caller must serialize destination edits for this entire call.
pub fn acknowledge_receiver_history(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
) -> Result<(), HostError> {
    let layout = local_receiver_layout(configuration, state_root, destination)?;
    let _receiver_session = lock_receiver_session(&layout.share_root)?;
    if !layout.state.join("sync.db").is_file() {
        return Err(HostError::Configuration);
    }
    let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
        .map_err(|_| HostError::Configuration)?;
    let key_path = config.event_key.ok_or(HostError::Configuration)?;
    let material = read_bounded(
        &configuration.parent().ok_or(HostError::Configuration)?.join(key_path),
        32,
    )?;
    let seed = material.as_slice().try_into().map_err(|_| HostError::Configuration)?;
    let signer = PeerSigningKey::from_bytes(seed);
    if !layout.roster.is_reader(signer.verifying_key().as_bytes()) {
        return Err(HostError::Configuration);
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(layout.state.join("history-ack.lock"))
        .map_err(HostError::Io)?;
    lock.lock().map_err(HostError::Io)?;
    let roster = layout.roster.clone();
    let (mut store, completed, root) = open_local_receiver(configuration, layout)?;
    let wire = compaction::sign_reconciled_history_ack(
        &roster, &mut store, &signer, &root, &completed,
    )
    .map_err(HostError::HistoryReadiness)?;
    store.save_local_history_snapshot(&roster).map_err(HostError::Store)?;
    store.load_local_history_snapshot(&roster)
        .map_err(HostError::Store)?
        .ok_or(HostError::Configuration)?;
    compaction::receive_history_ack(&roster, &mut store, &wire)
        .map_err(HostError::HistoryAgreement)
}

#[cfg(target_os = "ios")]
fn pending_local_file(store: &Store, intent: &crate::materialize::FileIntent,
                      staged_path: Option<Vec<String>>)
    -> Result<Option<PendingLocalFile>, HostError> {
    let applied = store.applied_file(intent.object).map_err(HostError::Materialize)?;
    let Some(applied) = applied.filter(|entry| entry.contents == intent.previous) else {
        return Ok(None);
    };
    let Some(source) = applied.path else { return Ok(None) };
    if source.is_empty() { return Ok(None) }
    let (kind, destination) = if intent.desired.is_none() {
        if staged_path.as_ref() != Some(&source) { return Ok(None) }
        (PendingLocalKind::Delete, None)
    } else {
        let Some(path) = staged_path else { return Ok(None) };
        if path.is_empty() { return Ok(None) }
        if path == source {
            (PendingLocalKind::Update, Some(path))
        } else {
            (PendingLocalKind::Move, Some(path))
        }
    };
    if intent.previous.is_none() { return Ok(None) }
    let object = intent.object.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(Some(PendingLocalFile { object, kind, source, destination }))
}

#[cfg(target_os = "ios")]
pub fn pending_local_files(configuration: &Path, state: &Path, destination: &Path)
    -> Result<Vec<PendingLocalFile>, PendingScanError> {
    let layout = local_receiver_layout(configuration, state, destination)
        .map_err(PendingScanError::Layout)?;
    let _receiver_session = lock_receiver_session(&layout.share_root)
        .map_err(PendingScanError::Lock)?;
    if !layout.state.exists() && !layout.witness.exists() {
        return Ok(Vec::new());
    }
    let (store, _, _) = open_local_receiver(configuration, layout)
        .map_err(PendingScanError::Open)?;
    let pending = store.pending_files_with_paths()
        .map_err(|error| PendingScanError::List(HostError::Materialize(error)))?;
    let files: Result<Vec<_>, _> = pending.iter()
        .map(|(intent, path)| pending_local_file(&store, intent, path.clone())).collect();
    Ok(files.map_err(PendingScanError::List)?.into_iter().flatten().collect())
}

/// The caller must hold NSFileCoordinator write access for every URL in the
/// reviewed item for the duration of this call.
#[cfg(target_os = "ios")]
pub fn apply_local_file(configuration: &Path, state: &Path, destination: &Path,
                        reviewed: &PendingLocalFile)
    -> Result<crate::materialize::Recovery, HostError> {
    use crate::local_target::{AppleExistingTarget, AppleMoveTarget};
    let layout = local_receiver_layout(configuration, state, destination)?;
    let _receiver_session = lock_receiver_session(&layout.share_root)?;
    let (mut store, blobs, root) = open_local_receiver(configuration, layout)?;
    let object = hex::<16>(&reviewed.object)?;
    let (intent, path) = store.pending_files_with_paths().map_err(HostError::Materialize)?
        .into_iter().find(|(intent, _)| intent.object == object)
        .ok_or(HostError::Configuration)?;
    if pending_local_file(&store, &intent, path)?.as_ref() != Some(reviewed) {
        return Err(HostError::Configuration);
    }
    let result = match reviewed.kind {
        PendingLocalKind::Update => store.recover_updated_file_with(&blobs, object, |path, intent| {
            let components: Vec<_> = path.iter().map(String::as_str).collect();
            AppleExistingTarget::open(&open_root(&root)?, &components, intent)
        }),
        PendingLocalKind::Delete => store.recover_deleted_file_with(&blobs, object, |path, intent| {
            let components: Vec<_> = path.iter().map(String::as_str).collect();
            AppleExistingTarget::open(&open_root(&root)?, &components, intent)
        }),
        PendingLocalKind::Move => store.recover_moved_file_with(&blobs, object, |old, new, intent, _| {
            let before: Vec<_> = old.iter().map(String::as_str).collect();
            let after: Vec<_> = new.iter().map(String::as_str).collect();
            AppleMoveTarget::open(&open_root(&root)?, &before, &after, intent)
        }),
    };
    let outcome = result.map_err(HostError::Materialize)?;
    if outcome == crate::materialize::Recovery::Superseded {
        store.retire_superseded_apple(&blobs, &root, object).map_err(HostError::Materialize)?;
    }
    Ok(outcome)
}

#[cfg(target_os = "ios")]
pub fn local_receiver_details(configuration: &Path, state: &Path, destination: &Path)
    -> Result<(PullSummaryV3, crate::archive::SyncDetails), HostError> {
    let layout = local_receiver_layout(configuration, state, destination)?;
    let _receiver_session = lock_receiver_session(&layout.share_root)?;
    let (mut store, completed, _) = open_local_receiver(configuration, layout)?;
    let (protected, details) = receiver_details(&mut store, &completed)?;
    Ok((PullSummaryV3 {
        sync: PullSummaryV2::default(),
        protected_files: protected.files,
        protected_bytes: protected.bytes,
        protected_missing: protected.missing,
    }, details))
}

fn generation_marker_bytes(generation: u64, digest: [u8; 32]) -> [u8; 40] {
    let mut marker = [0; 40];
    marker[..8].copy_from_slice(&generation.to_be_bytes());
    marker[8..].copy_from_slice(&digest);
    marker
}

fn check_generation(
    marker: &Path,
    generation: u64,
    digest: Option<[u8; 32]>,
    allow_new_marker: bool,
) -> Result<(), HostError> {
    match read_bounded(marker, 40) {
        Ok(active)
            if digest
                .is_some_and(|digest| active == generation_marker_bytes(generation, digest)) =>
        {
            Ok(())
        }
        Ok(_) => Err(HostError::InactiveGeneration),
        Err(HostError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = marker.parent().ok_or(HostError::Configuration)?;
            // A removed marker must not reactivate an older generation while
            // a newer generation's state is still present on this device.
            for child in fs::read_dir(parent).map_err(HostError::Io)? {
                let child = child.map_err(HostError::Io)?;
                if child.file_type().map_err(HostError::Io)?.is_dir()
                    && child
                        .file_name()
                        .to_str()
                        .and_then(|name| name.parse::<u64>().ok())
                        .is_some_and(|value| value > generation)
                {
                    return Err(HostError::InactiveGeneration);
                }
            }
            if digest.is_some() && !allow_new_marker {
                Err(HostError::InactiveGeneration)
            } else {
                Ok(())
            }
        }
        Err(error) => Err(error),
    }
}

/// Publish the first verified transition atomically. Concurrent attempts
/// must agree with the already activated checkpoint and generation.
fn activate_generation(
    marker: &Path,
    generation: u64,
    digest: Option<[u8; 32]>,
) -> Result<(), HostError> {
    check_generation(marker, generation, digest, true)?;
    let Some(digest) = digest else { return Ok(()) };
    let parent = marker.parent().ok_or(HostError::Configuration)?;
    let name = marker
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(HostError::Configuration)?;
    match write_bundle_file(parent, name, &generation_marker_bytes(generation, digest)) {
        Ok(()) => {
            #[cfg(unix)]
            File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(HostError::Io)?;
            Ok(())
        }
        Err(HostError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            check_generation(marker, generation, Some(digest), false)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn open_host_store(
    state: &Path,
    completed: &BlobStore,
    roster: &Roster,
    configuration_directory: &Path,
    migration: Option<&MigrationConfig>,
    pruned_anchor: Option<(&RecoveryAnchorConfig, PeerId, &Path)>,
) -> Result<(Store, Option<[u8; 32]>), HostError> {
    let database = state.join("sync.db");
    let Some(migration) = migration else {
        let open_pruned = || -> Result<Store, HostError> {
            let (anchor, local_peer, forbidden_root) =
                pruned_anchor.ok_or(HostError::Configuration)?;
            let trusted_peer = hex::<32>(&anchor.peer)?;
            if trusted_peer == local_peer {
                return Err(HostError::Configuration);
            }
            let path = fs::canonicalize(configuration_directory.join(&anchor.file))
                .map_err(HostError::Io)?;
            if path.starts_with(fs::canonicalize(forbidden_root).map_err(HostError::Io)?) {
                return Err(HostError::Configuration);
            }
            let wire = read_bounded(&path, MAX_RECOVERY_ANCHOR_BYTES)?;
            Store::open_pruned_verified(&database, roster, local_peer, &wire)
                .map_err(HostError::Store)
        };
        let store = match Store::open(&database, roster.membership().clone()) {
            Ok(mut store) => {
                store.refresh().map_err(HostError::Store)?;
                let pruned_prefix_missing = store.stored_compaction_plan()
                    .map_err(HostError::Store)?.as_ref().is_some_and(|plan| {
                        plan.frontier.iter().any(|(peer, sequence)|
                            store.replica().clock().get(peer).copied().unwrap_or(0) < *sequence)
                    });
                if pruned_prefix_missing {
                    drop(store);
                    open_pruned()?
                } else {
                    store
                }
            }
            Err(error @ (StoreError::InvalidHistorySnapshot | StoreError::InvalidRecord)) => {
                if pruned_anchor.is_none() {
                    return Err(HostError::Store(error));
                }
                open_pruned()?
            }
            Err(error) => return Err(HostError::Store(error)),
        };
        return Ok((store, None));
    };
    let previous = read_sender_roster(&configuration_directory.join(&migration.previous_server))?;
    let material = read_bounded(
        &configuration_directory.join(&migration.administrator_public_key),
        32,
    )?;
    let admin = ed25519_dalek::VerifyingKey::from_bytes(
        material
            .as_slice()
            .try_into()
            .map_err(|_| HostError::Configuration)?,
    )
    .map_err(|_| HostError::Configuration)?;
    let bundle = configuration_directory.join(&migration.bundle);
    let source = BlobStore::open_existing(bundle.join("files")).map_err(HostError::Io)?;
    let wire = read_bounded(&bundle.join("transition.bin"), MAX_TRANSITION_BYTES as u64)?;
    let bytes = read_bounded(&bundle.join("checkpoint.bin"), MAX_CHECKPOINT_BYTES)?;
    let baseline = GenerationBaseline::load(&wire, &bytes, &admin, &previous, &source)
        .map_err(HostError::Baseline)?;
    if !baseline.matches_roster(roster) {
        return Err(HostError::Configuration);
    }
    baseline
        .checkpoint()
        .stage_contents(&source, completed)
        .map_err(HostError::CheckpointData)?;
    let digest = baseline.transition_digest();
    let store = Store::open_with_baseline(database, baseline).map_err(HostError::Store)?;
    Ok((store, Some(digest)))
}

/// Check an incoming generation bundle against trusted configuration and a
/// separately supplied administrative public key. No state is activated.
pub fn verify_generation_bundle(
    previous_configuration: &Path,
    next_configuration: &Path,
    administrator_public_key: &Path,
    bundle: &Path,
) -> Result<usize, HostError> {
    load_verified_generation_bundle(previous_configuration, next_configuration, administrator_public_key, bundle)
        .map(|(_, _, count)| count)
}

/// Switch one local sender to a verified next generation after all sender
/// sessions have stopped. The previous database, configuration and contents
/// remain intact. Retrying after a crash finishes the same signed transition.
/// Distribution to the other registered peers is a separate prerequisite for
/// a product-level membership change.
pub fn activate_verified_generation(
    previous_configuration: &Path,
    next_configuration: &Path,
    state_root: &Path,
) -> Result<(), HostError> {
    let state_root = fs::canonicalize(state_root).map_err(HostError::Io)?;
    let previous_configuration = fs::canonicalize(previous_configuration).map_err(HostError::Io)?;
    let next_configuration = fs::canonicalize(next_configuration).map_err(HostError::Io)?;
    let previous: SenderConfig = serde_json::from_slice(
        &read_bounded(&previous_configuration, MAX_CONFIG_BYTES)?
    ).map_err(|_| HostError::Configuration)?;
    let next: SenderConfig = serde_json::from_slice(
        &read_bounded(&next_configuration, MAX_CONFIG_BYTES)?
    ).map_err(|_| HostError::Configuration)?;
    if previous.share != next.share || previous.generation.checked_add(1) != Some(next.generation) {
        return Err(HostError::Configuration);
    }
    let next_directory = next_configuration.parent().ok_or(HostError::Configuration)?;
    let migration = next.migration.as_ref().ok_or(HostError::Configuration)?;
    let referenced_previous = fs::canonicalize(next_directory.join(&migration.previous_server))
        .map_err(HostError::Io)?;
    if referenced_previous != previous_configuration
        && read_bounded(&referenced_previous, MAX_CONFIG_BYTES)?
            != read_bounded(&previous_configuration, MAX_CONFIG_BYTES)? {
        return Err(HostError::Configuration);
    }
    let administrator_public = next_directory.join(&migration.administrator_public_key);
    let bundle = next_directory.join(&migration.bundle);
    let share_root = state_root.join(previous.share.to_ascii_lowercase());
    let session = OpenOptions::new().read(true).write(true).create(true)
        .truncate(false).open(share_root.join("rejoin-run.lock")).map_err(HostError::Io)?;
    session.try_lock().map_err(|_| HostError::RejoinIncomplete)?;
    if share_root.join("rejoin-switch.json").try_exists().map_err(HostError::Io)?
        || share_root.join("compaction-switch.json").try_exists().map_err(HostError::Io)? {
        return Err(HostError::RejoinIncomplete);
    }
    let (checkpoint, _, _) = load_verified_generation_bundle(
        &previous_configuration, &next_configuration, &administrator_public, &bundle)?;
    let marker = share_root.join("active-generation");
    let active = match read_bounded(&marker, 40) {
        Ok(bytes) => Some(bytes),
        Err(HostError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let transition_wire = read_bounded(&bundle.join("transition.bin"), MAX_TRANSITION_BYTES as u64)?;
    let expected_new_marker = generation_marker_bytes(next.generation, crate::sha256(&transition_wire));
    if active.as_deref() != Some(expected_new_marker.as_slice()) {
        let old_roster = read_sender_roster(&previous_configuration)?;
        let old_root = share_root.join(previous.generation.to_string());
        if !old_root.join("sync.db").is_file() { return Err(HostError::Configuration); }
        let old_contents = BlobStore::open_existing(old_root.join("files")).map_err(HostError::Io)?;
        let (mut old_store, old_digest) = open_host_store(&old_root, &old_contents, &old_roster,
            previous_configuration.parent().ok_or(HostError::Configuration)?,
            previous.migration.as_ref(), None)?;
        let old_marker = old_digest.map(|digest| generation_marker_bytes(previous.generation, digest));
        if active.as_deref() != old_marker.as_ref().map(|bytes| bytes.as_slice())
            || old_store.generation_checkpoint(std::time::SystemTime::now())
                .map_err(HostError::Store)? != checkpoint {
            return Err(HostError::InactiveGeneration);
        }
    }
    let new_roster = read_sender_roster(&next_configuration)?;
    let new_root = share_root.join(next.generation.to_string());
    fs::create_dir_all(&new_root).map_err(HostError::Io)?;
    let new_contents = BlobStore::open(new_root.join("files")).map_err(HostError::Io)?;
    let (_new_store, new_digest) = open_host_store(&new_root, &new_contents, &new_roster,
        next_directory, Some(migration), None)?;
    let new_digest = new_digest.ok_or(HostError::Configuration)?;
    let new_marker = generation_marker_bytes(next.generation, new_digest);
    if new_marker != expected_new_marker { return Err(HostError::Configuration); }
    if active.as_deref() == Some(new_marker.as_slice()) { return Ok(()); }
    replace_bundle_file(&marker, &new_marker)?;
    #[cfg(unix)]
    File::open(&share_root).and_then(|directory| directory.sync_all()).map_err(HostError::Io)?;
    Ok(())
}

/// Review an isolated archive using only the verified migration references in
/// the current sender configuration. The sender state need not be opened.
pub fn verify_isolated_archive_from_config(
    configuration: &Path,
    archive: &Path,
) -> Result<crate::isolation::IsolatedArchiveReport, HostError> {
    let config: SenderConfig =
        serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
            .map_err(|_| HostError::Configuration)?;
    let migration = config.migration.ok_or(HostError::Configuration)?;
    let directory = configuration.parent().ok_or(HostError::Configuration)?;
    crate::isolation::verify_isolated_archive(
        &directory.join(migration.previous_server),
        configuration,
        &directory.join(migration.administrator_public_key),
        &directory.join(migration.bundle),
        archive,
    )
}

pub(crate) fn load_verified_generation_bundle(
    previous_configuration: &Path,
    next_configuration: &Path,
    administrator_public_key: &Path,
    bundle: &Path,
) -> Result<(GenerationCheckpoint, Roster, usize), HostError> {
    let previous = read_sender_roster(previous_configuration)?;
    let next = read_sender_roster(next_configuration)?;
    let material = read_bounded(administrator_public_key, 32)?;
    let public_key = material
        .as_slice()
        .try_into()
        .map_err(|_| HostError::Configuration)?;
    let admin = ed25519_dalek::VerifyingKey::from_bytes(public_key)
        .map_err(|_| HostError::Configuration)?;
    let scope = previous.membership();
    if scope.members.contains(public_key) || next.membership().members.contains(public_key) {
        return Err(HostError::Configuration);
    }
    let wire = read_bounded(&bundle.join("transition.bin"), MAX_TRANSITION_BYTES as u64)?;
    let transition = GenerationTransition::verify(&wire, &admin, scope.share, scope.generation)
        .map_err(HostError::Transition)?;
    if next.membership().share != transition.share
        || next.membership().generation != transition.next
        || next.roles() != &transition.members
    {
        return Err(HostError::Configuration);
    }
    let bytes = read_bounded(&bundle.join("checkpoint.bin"), MAX_CHECKPOINT_BYTES)?;
    let checkpoint = transition
        .verify_checkpoint_with_authority(&bytes, &previous, &admin)
        .map_err(HostError::Transition)?;
    let blobs = BlobStore::open_existing(bundle.join("files")).map_err(HostError::Io)?;
    let count = checkpoint
        .verify_contents(&blobs)
        .map_err(HostError::CheckpointData)?;
    Ok((checkpoint, previous, count))
}

pub(crate) fn read_sender_roster(configuration: &Path) -> Result<Roster, HostError> {
    let config: SenderConfig =
        serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
            .map_err(|_| HostError::Configuration)?;
    build_roster(&config.share, config.generation, config.members)
}

/// A generation that contains receiver-owned subdirectories cannot be
/// replaced by a sender-only staging tree without losing those states.
fn ensure_sender_generation_exclusive(path: &Path) -> Result<(), HostError> {
    for entry in fs::read_dir(path).map_err(HostError::Io)? {
        let entry = entry.map_err(HostError::Io)?;
        let name = entry.file_name();
        let name = name.to_str().ok_or(HostError::Configuration)?;
        let kind = entry.file_type().map_err(HostError::Io)?;
        let allowed = match name {
            "files" | "witness" => kind.is_dir(),
            "sync.db" | "sync.db-wal" | "sync.db-shm" | "write.lock"
            | "recovery-review-required" | "compaction-ready.bin" => kind.is_file(),
            _ => false,
        };
        if !allowed {
            return Err(HostError::Configuration);
        }
    }
    Ok(())
}

fn sibling_path(path: &Path) -> Result<PathBuf, HostError> {
    Ok(fs::canonicalize(path.parent().ok_or(HostError::Configuration)?)
        .map_err(HostError::Io)?
        .join(path.file_name().ok_or(HostError::Configuration)?))
}

fn validate_compaction_switch(
    plan: &CompactionSwitch,
    configuration: &Path,
    state_root: &Path,
    share: &str,
    generation: u64,
) -> Result<(), HostError> {
    let state_name = generation.to_string();
    let backup_name = plan.old_state.file_name().and_then(|name| name.to_str())
        .ok_or(HostError::Configuration)?;
    let id = backup_name.strip_prefix(&format!("{state_name}.compaction-old-"))
        .ok_or(HostError::Configuration)?;
    if plan.version != 1 || id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
        || plan.configuration != fs::canonicalize(configuration).map_err(HostError::Io)?
        || plan.state_root != state_root
        || plan.state != state_root.join(share.to_ascii_lowercase()).join(&state_name)
        || fs::canonicalize(&plan.source).map_err(HostError::Io)? != plan.source
        || plan.source.starts_with(state_root) || state_root.starts_with(&plan.source)
        || plan.configuration.starts_with(&plan.source)
        || plan.prepared_state == plan.state || plan.prepared_state == plan.old_state
        || plan.old_state.parent() != plan.state.parent()
        || plan.prepared_state.parent() != plan.state.parent()
    {
        return Err(HostError::Configuration);
    }
    for path in [&plan.state, &plan.old_state, &plan.prepared_state] {
        if sibling_path(path)? != *path {
            return Err(HostError::Configuration);
        }
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(HostError::Configuration),
        }
    }
    Ok(())
}

fn verify_compaction_switch(
    plan: &CompactionSwitch,
    config: &SenderConfig,
) -> Result<(), HostError> {
    let old_present = plan.old_state.try_exists().map_err(HostError::Io)?;
    let state_present = plan.state.try_exists().map_err(HostError::Io)?;
    let prepared_present = plan.prepared_state.try_exists().map_err(HostError::Io)?;
    if (!old_present && !state_present)
        || (old_present && state_present && prepared_present)
        || (!prepared_present && !(old_present && state_present))
    {
        return Err(HostError::RejoinIncomplete);
    }
    let roster = read_sender_roster(&plan.configuration)?;
    let anchor = config.recovery_anchor.as_ref().ok_or(HostError::Configuration)?;
    let owner = hex::<32>(&anchor.peer)?;
    let anchor_path = fs::canonicalize(plan.configuration.parent()
        .ok_or(HostError::Configuration)?.join(&anchor.file)).map_err(HostError::Io)?;
    if anchor_path.starts_with(&plan.state_root) {
        return Err(HostError::Configuration);
    }
    let anchor_wire = read_bounded(&anchor_path, MAX_RECOVERY_ANCHOR_BYTES)?;
    let seed: [u8; 32] = read_bounded(
        &plan.configuration.parent().ok_or(HostError::Configuration)?.join(&config.event_key), 32,
    )?.try_into().map_err(|_| HostError::Configuration)?;
    let signer = PeerSigningKey::from_bytes(&seed);
    let local_peer = signer.verifying_key().to_bytes();
    let old_state = if old_present { &plan.old_state } else { &plan.state };
    ensure_sender_generation_exclusive(old_state)?;
    let mut old = Store::open(old_state.join("sync.db"), roster.membership().clone())
        .map_err(HostError::Store)?;
    let witness = plan.state.parent().ok_or(HostError::Configuration)?
        .join("witness").join(config.generation.to_string()).join("sender");
    old.enable_event_witness(&witness).map_err(HostError::Store)?;
    let old_blobs = BlobStore::open_existing(old_state.join("files")).map_err(HostError::Io)?;
    let sealed = compaction::verify_sealed_compaction_plan(&roster, &mut old, local_peer)
        .map_err(HostError::CompactionReadiness)?
        .ok_or(HostError::CompactionReadiness(
            compaction::CompactionReadinessError::MissingPlan,
        ))?;
    let ready = compaction::verify_compaction_readiness(
        &roster, &mut old, &signer, &plan.source,
        &old_blobs, &anchor_wire, owner,
    ).map_err(HostError::CompactionReadiness)?;
    if sealed.anchor_wire != anchor_wire || sealed.anchor_peer != owner
        || sealed.frontier != ready.frontier || sealed.checkpoint != ready.checkpoint
        || sealed.snapshot_digest != ready.snapshot_digest
    {
        return Err(HostError::RejoinIncomplete);
    }
    let next_state = if prepared_present { &plan.prepared_state } else { &plan.state };
    let mut next = Store::open_pruned_verified(
        next_state.join("sync.db"), &roster, local_peer, &anchor_wire,
    ).map_err(HostError::Store)?;
    next.enable_event_witness(next_state.join("witness"))
        .map_err(HostError::Store)?;
    next.verify_event_witness().map_err(HostError::Store)?;
    recovery::verify_anchor(&roster, &mut next, &anchor_wire, owner)
        .map_err(HostError::Recovery)?;
    if next.authenticated_compaction_plan() != Some(&sealed)
        || crate::replica::ReplicaSnapshot::capture(next.replica())
            != crate::replica::ReplicaSnapshot::capture(old.replica())
        || !crate::source_review::candidates(&plan.source, next.replica())
            .map_err(HostError::Io)?.is_empty()
        || fs::read(next_state.join("compaction-ready.bin")).map_err(HostError::Io)?
            != crate::sha256(&crate::store::encode(&sealed).map_err(HostError::Store)?)
    {
        return Err(HostError::RejoinIncomplete);
    }
    let cache = BlobStore::open_existing(next_state.join("files")).map_err(HostError::Io)?;
    for hash in next.retained_recovery_contents().map_err(HostError::Store)? {
        let file = cache.open_candidate(hash).map_err(HostError::Io)?;
        let length = file.metadata().map_err(HostError::Io)?.len();
        drop(file);
        cache.open_verified(Blob { hash, length }).map_err(HostError::Io)?;
    }
    Ok(())
}

fn validate_rejoin_switch(
    plan: &RejoinSwitch,
    configuration: &Path,
    state_root: &Path,
    share: &str,
    generation: u64,
) -> Result<(), HostError> {
    let share_root = plan.state.parent().ok_or(HostError::Configuration)?;
    let state_name = generation.to_string();
    let source_name = plan.source.file_name().and_then(|name| name.to_str())
        .ok_or(HostError::Configuration)?;
    let old_state_name = plan.old_state.file_name().and_then(|name| name.to_str())
        .ok_or(HostError::Configuration)?;
    let id = old_state_name.strip_prefix(&format!("{state_name}.rejoin-old-"))
        .ok_or(HostError::Configuration)?;
    if plan.version != 1 || id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
        || plan.configuration != fs::canonicalize(configuration).map_err(HostError::Io)?
        || plan.state_root != state_root
        || share_root != state_root.join(share.to_ascii_lowercase())
        || plan.state.file_name().and_then(|name| name.to_str()) != Some(state_name.as_str())
        || plan.old_source.file_name().and_then(|name| name.to_str())
            != Some(format!("{source_name}.rejoin-old-{id}").as_str())
        || plan.source.starts_with(state_root) || state_root.starts_with(&plan.source)
        || plan.configuration.starts_with(&plan.source)
        || plan.prepared_source == plan.source || plan.prepared_state == plan.state
        || plan.prepared_source == plan.old_source || plan.prepared_state == plan.old_state
        || plan.archive.starts_with(state_root) || plan.archive.starts_with(&plan.source)
        || plan.staged_db.starts_with(state_root) || plan.staged_db.starts_with(&plan.source)
        || plan.staged_files.starts_with(state_root) || plan.staged_files.starts_with(&plan.source)
    {
        return Err(HostError::Configuration);
    }
    for path in [&plan.source, &plan.old_source, &plan.prepared_source,
                 &plan.state, &plan.old_state, &plan.prepared_state] {
        if sibling_path(path)? != *path {
            return Err(HostError::Configuration);
        }
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(HostError::Configuration),
        }
    }
    if plan.source.parent() != plan.old_source.parent()
        || plan.source.parent() != plan.prepared_source.parent()
        || plan.state.parent() != plan.old_state.parent()
        || plan.state.parent() != plan.prepared_state.parent()
        || fs::canonicalize(&plan.archive).map_err(HostError::Io)? != plan.archive
        || fs::canonicalize(&plan.staged_db).map_err(HostError::Io)? != plan.staged_db
        || fs::canonicalize(&plan.staged_files).map_err(HostError::Io)? != plan.staged_files
    {
        return Err(HostError::Configuration);
    }
    Ok(())
}

fn run_rejoin_switch(plan: &RejoinSwitch, config: &SenderConfig) -> Result<(), HostError> {
    let next_source = plan.prepared_source.join("source");
    let old_source_present = plan.old_source.try_exists().map_err(HostError::Io)?;
    let source_present = plan.source.try_exists().map_err(HostError::Io)?;
    let next_source_present = next_source.try_exists().map_err(HostError::Io)?;
    let old_state_present = plan.old_state.try_exists().map_err(HostError::Io)?;
    let state_present = plan.state.try_exists().map_err(HostError::Io)?;
    let next_state_present = plan.prepared_state.try_exists().map_err(HostError::Io)?;
    if (!old_source_present && !source_present)
        || (!old_state_present && !state_present)
        || (old_source_present && source_present && next_source_present)
        || (old_state_present && state_present && next_state_present)
        || (!next_source_present && !(old_source_present && source_present))
        || (!next_state_present && !(old_state_present && state_present))
    {
        return Err(HostError::RejoinIncomplete);
    }
    let roster = read_sender_roster(&plan.configuration)?;
    let anchor = config.recovery_anchor.as_ref().ok_or(HostError::Configuration)?;
    let owner = hex::<32>(&anchor.peer)?;
    let anchor_path = fs::canonicalize(plan.configuration.parent()
        .ok_or(HostError::Configuration)?.join(&anchor.file)).map_err(HostError::Io)?;
    if anchor_path.starts_with(&plan.state_root) {
        return Err(HostError::Configuration);
    }
    let owner_anchor = read_bounded(&anchor_path, MAX_RECOVERY_ANCHOR_BYTES)?;
    let seed: [u8; 32] = read_bounded(
        &plan.configuration.parent().ok_or(HostError::Configuration)?.join(&config.event_key), 32,
    )?.try_into().map_err(|_| HostError::Configuration)?;
    let local_peer = PeerSigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let (old_report, _) = rejoin::verify_archive_for_owner(&roster, &plan.archive, owner)
        .map_err(HostError::RejoinArchive)?;
    let old_source = if plan.old_source.try_exists().map_err(HostError::Io)? {
        &plan.old_source
    } else { &plan.source };
    crate::source_review::verify_source_matches_full_archive(
        old_source, &plan.archive.join("source-all"),
    ).map_err(HostError::Io)?;
    let old_state = if plan.old_state.try_exists().map_err(HostError::Io)? {
        &plan.old_state
    } else { &plan.state };
    ensure_sender_generation_exclusive(old_state)?;
    let mut old_store = Store::open(old_state.join("sync.db"), roster.membership().clone())
        .map_err(HostError::Store)?;
    rejoin::verify_current_database_against_archive(&mut old_store, &old_report)
        .map_err(HostError::RejoinArchive)?;
    drop(old_store);
    let next_state = if plan.prepared_state.try_exists().map_err(HostError::Io)? {
        &plan.prepared_state
    } else if plan.old_state.try_exists().map_err(HostError::Io)? {
        &plan.state
    } else { return Err(HostError::RejoinIncomplete) };
    let mut staged = Store::open_pruned_verified(
        &plan.staged_db, &roster, local_peer, &owner_anchor,
    ).map_err(HostError::Store)?;
    let mut next = Store::open_pruned_verified(
        next_state.join("sync.db"), &roster, local_peer, &owner_anchor,
    ).map_err(HostError::Store)?;
    staged.refresh().map_err(HostError::Store)?;
    next.refresh().map_err(HostError::Store)?;
    recovery::verify_anchor(&roster, &mut next, &owner_anchor, owner)
        .map_err(HostError::Recovery)?;
    if staged.authenticated_compaction_plan() != next.authenticated_compaction_plan()
        || staged.event_order() != next.event_order()
        || crate::replica::ReplicaSnapshot::capture(staged.replica())
            != crate::replica::ReplicaSnapshot::capture(next.replica())
        || !next.pending_files().map_err(|_| HostError::RejoinIncomplete)?.is_empty()
    {
        return Err(HostError::RejoinIncomplete);
    }
    let cache = BlobStore::open_existing(next_state.join("files")).map_err(HostError::Io)?;
    for object in next.replica().objects() {
        let heads: Vec<_> = next.replica().heads(object).collect();
        if heads.len() != 1 { return Err(HostError::RejoinIncomplete) }
        if let Some(EntryKind::File(hash)) = heads[0].change.entry().map(|entry| &entry.kind) {
            let file = cache.open_candidate(*hash).map_err(HostError::Io)?;
            let length = file.metadata().map_err(HostError::Io)?.len();
            drop(file);
            cache.open_verified(Blob { hash: *hash, length }).map_err(HostError::Io)?;
        }
    }
    if next_source.try_exists().map_err(HostError::Io)? {
        crate::source_review::verify_source_matches_full_archive(
            &plan.staged_files.join("destination"), &plan.prepared_source,
        ).map_err(HostError::Io)?;
    } else if plan.old_source.try_exists().map_err(HostError::Io)?
        && plan.source.try_exists().map_err(HostError::Io)?
        && !crate::source_review::candidates(&plan.source, next.replica())
            .map_err(HostError::Io)?.is_empty()
    {
        return Err(HostError::RejoinIncomplete);
    } else if !plan.source.try_exists().map_err(HostError::Io)? {
        return Err(HostError::RejoinIncomplete);
    }
    drop(next);
    drop(staged);
    if !plan.old_source.try_exists().map_err(HostError::Io)? {
        fs::rename(&plan.source, &plan.old_source).map_err(HostError::Io)?;
    }
    if !plan.old_state.try_exists().map_err(HostError::Io)? {
        fs::rename(&plan.state, &plan.old_state).map_err(HostError::Io)?;
    }
    if !plan.source.try_exists().map_err(HostError::Io)? {
        fs::rename(&next_source, &plan.source).map_err(HostError::Io)?;
    }
    if !plan.state.try_exists().map_err(HostError::Io)? {
        fs::rename(&plan.prepared_state, &plan.state).map_err(HostError::Io)?;
    }
    // The same signed state and physical backups must survive the final move.
    if !plan.old_source.is_dir() || !plan.old_state.is_dir()
        || !plan.source.is_dir() || !plan.state.is_dir()
        || !crate::source_review::candidates(&plan.source,
            Store::open_pruned_verified(plan.state.join("sync.db"), &roster, local_peer,
                &owner_anchor).map_err(HostError::Store)?.replica())
            .map_err(HostError::Io)?.is_empty()
    {
        return Err(HostError::RejoinIncomplete);
    }
    Ok(())
}

fn validate_receiver_rejoin_switch(
    plan: &ReceiverRejoinSwitch,
    configuration: &Path,
    state_root: &Path,
    share: &str,
    generation: u64,
) -> Result<(), HostError> {
    let destination_name = plan.destination.file_name().and_then(|name| name.to_str())
        .ok_or(HostError::Configuration)?;
    let state_name = plan.state.file_name().and_then(|name| name.to_str())
        .ok_or(HostError::Configuration)?;
    let old_state_name = plan.old_state.file_name().and_then(|name| name.to_str())
        .ok_or(HostError::Configuration)?;
    let id = old_state_name.strip_prefix(&format!("{state_name}.rejoin-old-"))
        .ok_or(HostError::Configuration)?;
    let expected_state_name: String = crate::sha256(plan.destination.as_os_str().as_encoded_bytes())
        .iter().map(|byte| format!("{byte:02x}")).collect();
    if plan.version != 1 || id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
        || plan.configuration != fs::canonicalize(configuration).map_err(HostError::Io)?
        || plan.state_root != state_root
        || plan.state.parent().and_then(Path::parent)
            != Some(state_root.join(share.to_ascii_lowercase()).as_path())
        || plan.state.parent().and_then(Path::file_name).and_then(|name| name.to_str())
            != Some(generation.to_string().as_str())
        || state_name != expected_state_name
        || plan.old_destination.file_name().and_then(|name| name.to_str())
            != Some(format!("{destination_name}.rejoin-old-{id}").as_str())
        || plan.destination.starts_with(state_root) || state_root.starts_with(&plan.destination)
        || plan.configuration.starts_with(&plan.destination)
        || plan.prepared_destination == plan.destination
        || plan.prepared_destination == plan.old_destination
        || plan.prepared_state == plan.state || plan.prepared_state == plan.old_state
        || plan.archive.starts_with(state_root) || plan.archive.starts_with(&plan.destination)
        || plan.staged_db.starts_with(state_root) || plan.staged_db.starts_with(&plan.destination)
        || plan.staged_files.starts_with(state_root) || plan.staged_files.starts_with(&plan.destination)
    {
        return Err(HostError::Configuration);
    }
    for path in [&plan.destination, &plan.old_destination, &plan.prepared_destination,
                 &plan.state, &plan.old_state, &plan.prepared_state] {
        if sibling_path(path)? != *path { return Err(HostError::Configuration); }
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(HostError::Configuration),
        }
    }
    if plan.destination.parent() != plan.old_destination.parent()
        || plan.destination.parent() != plan.prepared_destination.parent()
        || plan.state.parent() != plan.old_state.parent()
        || plan.state.parent() != plan.prepared_state.parent()
        || fs::canonicalize(&plan.archive).map_err(HostError::Io)? != plan.archive
        || fs::canonicalize(&plan.staged_db).map_err(HostError::Io)? != plan.staged_db
        || fs::canonicalize(&plan.staged_files).map_err(HostError::Io)? != plan.staged_files
    {
        return Err(HostError::Configuration);
    }
    Ok(())
}

fn run_receiver_rejoin_switch(
    plan: &ReceiverRejoinSwitch,
    config: &Config,
) -> Result<(), HostError> {
    let next_destination = plan.prepared_destination.join("source");
    let old_destination_present = plan.old_destination.try_exists().map_err(HostError::Io)?;
    let destination_present = plan.destination.try_exists().map_err(HostError::Io)?;
    let next_destination_present = next_destination.try_exists().map_err(HostError::Io)?;
    let old_state_present = plan.old_state.try_exists().map_err(HostError::Io)?;
    let state_present = plan.state.try_exists().map_err(HostError::Io)?;
    let next_state_present = plan.prepared_state.try_exists().map_err(HostError::Io)?;
    if (!old_destination_present && !destination_present)
        || (!old_state_present && !state_present)
        || (old_destination_present && destination_present && next_destination_present)
        || (old_state_present && state_present && next_state_present)
        || (!next_destination_present && !(old_destination_present && destination_present))
        || (!next_state_present && !(old_state_present && state_present))
    {
        return Err(HostError::RejoinIncomplete);
    }
    let roster = build_roster(&config.share, config.generation, config.members.clone())?;
    let anchor = config.recovery_anchor.as_ref().ok_or(HostError::Configuration)?;
    let owner = hex::<32>(&anchor.peer)?;
    let directory = plan.configuration.parent().ok_or(HostError::Configuration)?;
    let anchor_path = fs::canonicalize(directory.join(&anchor.file)).map_err(HostError::Io)?;
    if anchor_path.starts_with(&plan.state_root)
        || anchor_path.starts_with(&plan.destination)
        || config.endpoints()?.first().and_then(|peer| peer.event_peer) != Some(owner)
    {
        return Err(HostError::Configuration);
    }
    let owner_anchor = read_bounded(&anchor_path, MAX_RECOVERY_ANCHOR_BYTES)?;
    let seed: [u8; 32] = read_bounded(
        &directory.join(config.event_key.as_ref().ok_or(HostError::Configuration)?), 32,
    )?.try_into().map_err(|_| HostError::Configuration)?;
    let self_peer = PeerSigningKey::from_bytes(&seed).verifying_key().to_bytes();
    if !roster.is_reader(&self_peer) || self_peer == owner {
        return Err(HostError::Configuration);
    }
    let (old_report, bundle) = rejoin::verify_archive_for_owner(&roster, &plan.archive, owner)
        .map_err(HostError::RejoinArchive)?;
    recovery::verify_compaction_hash_states(&roster, &bundle.plan.prefix_hash_states,
        &owner_anchor, owner, &bundle.plan.frontier).map_err(HostError::Recovery)?;
    let old_destination = if old_destination_present { &plan.old_destination }
        else { &plan.destination };
    crate::source_review::verify_source_matches_full_archive(
        old_destination, &plan.archive.join("source-all"),
    ).map_err(HostError::Io)?;
    let old_state = if old_state_present { &plan.old_state } else { &plan.state };
    let old_blobs = BlobStore::open_existing(old_state.join("files")).map_err(HostError::Io)?;
    let (mut old_store, digest) = open_host_store(old_state, &old_blobs, &roster,
        directory, config.migration.as_ref(),
        Some((anchor, self_peer, &plan.state_root)))?;
    check_generation(&plan.state_root.join(config.share.to_ascii_lowercase())
        .join("active-generation"), config.generation, digest, false)?;
    let witness = plan.state.parent().and_then(Path::parent)
        .ok_or(HostError::Configuration)?.join("witness")
        .join(config.generation.to_string())
        .join(plan.state.file_name().ok_or(HostError::Configuration)?);
    old_store.enable_event_witness(witness).map_err(HostError::Store)?;
    old_store.verify_event_witness().map_err(HostError::Store)?;
    rejoin::verify_current_database_against_archive(&mut old_store, &old_report)
        .map_err(HostError::RejoinArchive)?;
    drop(old_store);
    let next_state = if next_state_present { &plan.prepared_state }
        else if old_state_present { &plan.state }
        else { return Err(HostError::RejoinIncomplete) };
    let mut staged = Store::open_pruned_verified(
        &plan.staged_db, &roster, self_peer, &owner_anchor,
    ).map_err(HostError::Store)?;
    let mut next = Store::open_pruned_verified(
        next_state.join("sync.db"), &roster, self_peer, &owner_anchor,
    ).map_err(HostError::Store)?;
    staged.refresh().map_err(HostError::Store)?;
    next.refresh().map_err(HostError::Store)?;
    recovery::verify_anchor(&roster, &mut next, &owner_anchor, owner)
        .map_err(HostError::Recovery)?;
    if staged.authenticated_compaction_plan() != next.authenticated_compaction_plan()
        || staged.event_order() != next.event_order()
        || crate::replica::ReplicaSnapshot::capture(staged.replica())
            != crate::replica::ReplicaSnapshot::capture(next.replica())
        || !next.pending_files().map_err(|_| HostError::RejoinIncomplete)?.is_empty()
    {
        return Err(HostError::RejoinIncomplete);
    }
    let cache = BlobStore::open_existing(next_state.join("files")).map_err(HostError::Io)?;
    for object in next.replica().objects() {
        let heads: Vec<_> = next.replica().heads(object).collect();
        if heads.len() != 1 { return Err(HostError::RejoinIncomplete); }
        if let Some(EntryKind::File(hash)) = heads[0].change.entry().map(|entry| &entry.kind) {
            let file = cache.open_candidate(*hash).map_err(HostError::Io)?;
            let length = file.metadata().map_err(HostError::Io)?.len();
            drop(file);
            cache.open_verified(Blob { hash: *hash, length }).map_err(HostError::Io)?;
        }
    }
    if next_destination_present {
        crate::source_review::verify_source_matches_full_archive(
            &plan.staged_files.join("destination"), &plan.prepared_destination,
        ).map_err(HostError::Io)?;
    } else if old_destination_present && destination_present {
        if !crate::source_review::candidates(&plan.destination, next.replica())
            .map_err(HostError::Io)?.is_empty() {
            return Err(HostError::RejoinIncomplete);
        }
    } else {
        return Err(HostError::RejoinIncomplete);
    }
    drop(next);
    drop(staged);
    if !old_destination_present {
        fs::rename(&plan.destination, &plan.old_destination).map_err(HostError::Io)?;
    }
    if !old_state_present {
        fs::rename(&plan.state, &plan.old_state).map_err(HostError::Io)?;
    }
    if !plan.destination.try_exists().map_err(HostError::Io)? {
        fs::rename(&next_destination, &plan.destination).map_err(HostError::Io)?;
    }
    if !plan.state.try_exists().map_err(HostError::Io)? {
        fs::rename(&plan.prepared_state, &plan.state).map_err(HostError::Io)?;
    }
    if !plan.old_destination.is_dir() || !plan.old_state.is_dir()
        || !plan.destination.is_dir() || !plan.state.is_dir()
        || !crate::source_review::candidates(&plan.destination,
            Store::open_pruned_verified(plan.state.join("sync.db"), &roster, self_peer,
                &owner_anchor).map_err(HostError::Store)?.replica())
            .map_err(HostError::Io)?.is_empty()
    {
        return Err(HostError::RejoinIncomplete);
    }
    Ok(())
}

fn write_bundle_file(output: &Path, name: &str, bytes: &[u8]) -> Result<(), HostError> {
    let mut temporary = tempfile::NamedTempFile::new_in(output).map_err(HostError::Io)?;
    temporary.write_all(bytes).map_err(HostError::Io)?;
    temporary.as_file().sync_all().map_err(HostError::Io)?;
    temporary
        .persist_noclobber(output.join(name))
        .map_err(|error| HostError::Io(error.error))?;
    Ok(())
}

fn replace_bundle_file(path: &Path, bytes: &[u8]) -> Result<(), HostError> {
    let parent = path.parent().ok_or(HostError::Configuration)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(HostError::Io)?;
    temporary.write_all(bytes).map_err(HostError::Io)?;
    temporary.as_file().sync_all().map_err(HostError::Io)?;
    temporary.persist(path).map_err(|error| HostError::Io(error.error))?;
    Ok(())
}

#[repr(C)]
#[derive(Default, Debug, Eq, PartialEq)]
pub struct PullSummary {
    pub events_added: u64,
    pub files_published: u64,
    pub files_present: u64,
    pub files_blocked: u64,
}

#[repr(C)]
#[derive(Default, Debug, Eq, PartialEq)]
pub struct PullSummaryV2 {
    pub events_added: u64,
    pub files_published: u64,
    pub files_present: u64,
    pub files_blocked: u64,
    pub files_updated: u64,
    pub files_removed: u64,
}

#[repr(C)]
#[derive(Default, Debug, Eq, PartialEq)]
pub struct PullSummaryV3 {
    pub sync: PullSummaryV2,
    pub protected_files: u64,
    pub protected_bytes: u64,
    pub protected_missing: u64,
}

impl From<PullSummaryV3> for PullSummaryV2 {
    fn from(report: PullSummaryV3) -> Self {
        report.sync
    }
}

impl From<PullSummaryV3> for PullSummary {
    fn from(report: PullSummaryV3) -> Self {
        report.sync.into()
    }
}

impl From<PullSummaryV2> for PullSummary {
    fn from(report: PullSummaryV2) -> Self {
        Self {
            events_added: report.events_added,
            files_published: report.files_published,
            files_present: report.files_present,
            files_blocked: report.files_blocked,
        }
    }
}

/// Synchronous host entry point. Run off the UI thread. Config and credential
/// files must be chosen from a trusted local source.
pub fn pull_from_config(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
) -> Result<PullSummaryV2, HostError> {
    pull_detailed(configuration, state_root, destination).map(Into::into)
}

/// Recover a receiver that is behind its configured external anchor. Fetch
/// signed events and verified blobs into private state without publishing,
/// updating, or removing any destination file. A normal pull may materialize
/// the caught-up state after the anchor has been verified.
pub fn recover_receiver_from_anchor(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
) -> Result<usize, HostError> {
    recover_receiver_from_anchor_cancellable(configuration, state_root, destination, &|| false)
}

/// Inspect a receiver against a pinned peer's signed compact baseline. This
/// leaves the destination and active receiver state in place; callers must
/// keep both stable until a later backup and switch operation is complete.
pub fn preview_receiver_rejoin(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
) -> Result<compaction::RejoinPreview, HostError> {
    let (layout, mut store, bundle, owner) =
        receiver_rejoin_context(configuration, state_root, destination)?;
    compaction::preview_rejoin(
        &layout.roster, &mut store, &layout.destination, &bundle, owner,
        &bundle.plan.anchor_wire,
    ).map_err(HostError::RejoinReview)
}

/// Preserve a receiver's old database, completed bodies, witnesses and entire
/// physical destination before a future compact-baseline switch. The caller
/// must stop concurrent sync and destination edits for this operation.
pub fn archive_receiver_rejoin(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    output: &Path,
) -> Result<RejoinStateArchiveReport, HostError> {
    let (layout, mut store, bundle, owner) =
        receiver_rejoin_context(configuration, state_root, destination)?;
    rejoin::archive_old_state(
        &layout.roster, &mut store, &layout.destination, &layout.share_root,
        &layout.state.join("files"), output, &bundle, owner,
        &bundle.plan.anchor_wire,
    ).map_err(HostError::RejoinArchive)
}

/// Stage a receiver-owned compact database beside, not over, the active one.
/// The verified archive and signed external anchor bind the baseline. A later
/// operation must still verify current files before activating this database.
pub fn stage_receiver_rejoin_database(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    archive: &Path,
    output: &Path,
) -> Result<(), HostError> {
    let layout = local_receiver_layout(configuration, state_root, destination)?;
    let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
        .map_err(|_| HostError::Configuration)?;
    let anchor = config.recovery_anchor.as_ref().ok_or(HostError::Configuration)?;
    let owner = hex::<32>(&anchor.peer)?;
    if config.endpoints()?.first().and_then(|peer| peer.event_peer) != Some(owner) {
        return Err(HostError::Configuration);
    }
    let directory = configuration.parent().ok_or(HostError::Configuration)?;
    let anchor_path = fs::canonicalize(directory.join(&anchor.file)).map_err(HostError::Io)?;
    if anchor_path.starts_with(fs::canonicalize(state_root).map_err(HostError::Io)?)
        || anchor_path.starts_with(&layout.destination)
    {
        return Err(HostError::Configuration);
    }
    let owner_anchor = read_bounded(&anchor_path, MAX_RECOVERY_ANCHOR_BYTES)?;
    let key_path = config.event_key.as_ref().ok_or(HostError::Configuration)?;
    let seed: [u8; 32] = read_bounded(&directory.join(key_path), 32)?
        .try_into().map_err(|_| HostError::Configuration)?;
    let signer = PeerSigningKey::from_bytes(&seed);
    if !layout.roster.is_reader(signer.verifying_key().as_bytes())
        || owner == signer.verifying_key().to_bytes()
    {
        return Err(HostError::Configuration);
    }
    rejoin::stage_database_from_archive(
        &layout.roster, &signer, &layout.destination, state_root,
        archive, output, owner, &owner_anchor,
    ).map_err(HostError::RejoinArchive)
}

/// Fetch the compact baseline's current bodies into a separate resumable
/// receiver folder. This never writes the active destination or receiver DB.
pub fn fetch_receiver_rejoin_files(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    staged_db: &Path,
    output: &Path,
) -> Result<crate::sync::SyncReport, HostError> {
    let layout = local_receiver_layout(configuration, state_root, destination)?;
    let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
        .map_err(|_| HostError::Configuration)?;
    let anchor = config.recovery_anchor.as_ref().ok_or(HostError::Configuration)?;
    let owner = hex::<32>(&anchor.peer)?;
    let peer = config.endpoints()?.into_iter().next().ok_or(HostError::Configuration)?;
    if peer.event_peer != Some(owner) {
        return Err(HostError::Configuration);
    }
    let directory = configuration.parent().ok_or(HostError::Configuration)?;
    let anchor_path = fs::canonicalize(directory.join(&anchor.file)).map_err(HostError::Io)?;
    let state_root = fs::canonicalize(state_root).map_err(HostError::Io)?;
    if anchor_path.starts_with(&state_root) || anchor_path.starts_with(&layout.destination) {
        return Err(HostError::Configuration);
    }
    let owner_anchor = read_bounded(&anchor_path, MAX_RECOVERY_ANCHOR_BYTES)?;
    let seed: [u8; 32] = read_bounded(
        &directory.join(config.event_key.as_ref().ok_or(HostError::Configuration)?), 32,
    )?.try_into().map_err(|_| HostError::Configuration)?;
    let signer = PeerSigningKey::from_bytes(&seed);
    let self_peer = signer.verifying_key().to_bytes();
    if !layout.roster.is_reader(&self_peer) || self_peer == owner {
        return Err(HostError::Configuration);
    }
    let staged_db = fs::canonicalize(staged_db).map_err(HostError::Io)?;
    if staged_db.starts_with(&layout.destination) || staged_db.starts_with(&state_root) {
        return Err(HostError::Configuration);
    }
    let mut staged = Store::open_pruned_verified(
        &staged_db, &layout.roster, self_peer, &owner_anchor,
    ).map_err(HostError::Store)?;
    let plan = staged.authenticated_compaction_plan().ok_or(HostError::Configuration)?;
    if plan.anchor_peer != owner {
        return Err(HostError::Configuration);
    }
    let marker = crate::sha256(&crate::store::encode(plan).map_err(HostError::Store)?);
    let parent = fs::canonicalize(output.parent().ok_or(HostError::Configuration)?)
        .map_err(HostError::Io)?;
    let output = parent.join(output.file_name().ok_or(HostError::Configuration)?);
    if output.starts_with(&layout.destination) || output.starts_with(&state_root)
        || output == staged_db || output == parent
    {
        return Err(HostError::Configuration);
    }
    match fs::create_dir(&output) {
        Ok(()) => {
            let mut file = OpenOptions::new().write(true).create_new(true)
                .open(output.join("baseline.bind")).map_err(HostError::Io)?;
            file.write_all(&marker).map_err(HostError::Io)?;
            file.sync_all().map_err(HostError::Io)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if !fs::symlink_metadata(&output).map_err(HostError::Io)?.is_dir()
                || fs::read(output.join("baseline.bind")).map_err(HostError::Io)? != marker
            {
                return Err(HostError::Configuration);
            }
        }
        Err(error) => return Err(HostError::Io(error)),
    }
    let destination = output.join("destination");
    fs::create_dir_all(&destination).map_err(HostError::Io)?;
    let completed = BlobStore::open(output.join("files")).map_err(HostError::Io)?;
    let chunks = BlobStore::open(output.join("chunks")).map_err(HostError::Io)?;
    let active_completed = BlobStore::open_existing(layout.state.join("files")).map_err(HostError::Io)?;
    let (_, baseline_digest) = open_host_store(
        &layout.state, &active_completed, &layout.roster, directory,
        layout.migration.as_ref(), None,
    )?;
    check_generation(&layout.share_root.join("active-generation"), layout.generation, baseline_digest, false)?;
    let (roots, credentials) = read_credentials(
        configuration, &config.ca_der, &config.certificate_der, &config.private_key_der,
    )?;
    let client = Client::with_baseline(
        roots, credentials, layout.roster.membership().share,
        layout.roster.membership().generation, baseline_digest,
    ).map_err(HostError::Tls)?;
    let report = direct::pull_with_identity(
        &client, &peer, Duration::from_secs(15), &mut staged, &layout.roster,
        Destination { root: &destination, chunks: &chunks, completed: &completed }, &signer,
    ).map_err(HostError::Direct)?;
    if report.files.iter().any(|(_, result)| !matches!(
        result, FileResult::Published | FileResult::Present | FileResult::Updated
    )) || !crate::source_review::candidates(&destination, staged.replica())
        .map_err(HostError::Io)?.is_empty()
    {
        return Err(HostError::RejoinIncomplete);
    }
    Ok(report)
}

/// Recheck receiver backup, active files, signed compact database and staged
/// bodies before any future activation. Nothing is switched by this call.
pub fn verify_receiver_rejoin_ready(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    archive: &Path,
    staged_db: &Path,
    staged_files: &Path,
) -> Result<(usize, u64), HostError> {
    let layout = local_receiver_layout(configuration, state_root, destination)?;
    let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
        .map_err(|_| HostError::Configuration)?;
    let anchor = config.recovery_anchor.as_ref().ok_or(HostError::Configuration)?;
    let owner = hex::<32>(&anchor.peer)?;
    if config.endpoints()?.first().and_then(|peer| peer.event_peer) != Some(owner) {
        return Err(HostError::Configuration);
    }
    let directory = configuration.parent().ok_or(HostError::Configuration)?;
    let state_root = fs::canonicalize(state_root).map_err(HostError::Io)?;
    let anchor_path = fs::canonicalize(directory.join(&anchor.file)).map_err(HostError::Io)?;
    if anchor_path.starts_with(&state_root) || anchor_path.starts_with(&layout.destination) {
        return Err(HostError::Configuration);
    }
    let owner_anchor = read_bounded(&anchor_path, MAX_RECOVERY_ANCHOR_BYTES)?;
    let seed: [u8; 32] = read_bounded(
        &directory.join(config.event_key.as_ref().ok_or(HostError::Configuration)?), 32,
    )?.try_into().map_err(|_| HostError::Configuration)?;
    let signer = PeerSigningKey::from_bytes(&seed);
    let self_peer = signer.verifying_key().to_bytes();
    if !layout.roster.is_reader(&self_peer) || self_peer == owner {
        return Err(HostError::Configuration);
    }
    let archive = fs::canonicalize(archive).map_err(HostError::Io)?;
    let staged_db = fs::canonicalize(staged_db).map_err(HostError::Io)?;
    let staged_files = fs::canonicalize(staged_files).map_err(HostError::Io)?;
    if archive.starts_with(&state_root) || archive.starts_with(&layout.destination)
        || staged_db.starts_with(&state_root) || staged_db.starts_with(&layout.destination)
        || staged_db.starts_with(&archive)
        || staged_files.starts_with(&state_root) || staged_files.starts_with(&layout.destination)
        || staged_files.starts_with(&archive)
    {
        return Err(HostError::Configuration);
    }
    let completed = BlobStore::open_existing(layout.state.join("files")).map_err(HostError::Io)?;
    let (mut old, digest) = open_host_store(
        &layout.state, &completed, &layout.roster, directory,
        layout.migration.as_ref(), None,
    )?;
    check_generation(&layout.share_root.join("active-generation"), layout.generation, digest, false)?;
    old.enable_event_witness(&layout.witness).map_err(HostError::Store)?;
    match verify_receiver_anchor(configuration, &state_root, &layout.destination,
        &layout.roster, &mut old, Some(anchor), Some(self_peer)) {
        Ok(()) | Err(HostError::Recovery(RecoveryError::Behind(_))) => {}
        Err(error) => return Err(error),
    }
    let (old_report, bundle) = rejoin::verify_archive_for_owner(
        &layout.roster, &archive, owner,
    ).map_err(HostError::RejoinArchive)?;
    recovery::verify_compaction_hash_states(
        &layout.roster, &bundle.plan.prefix_hash_states, &owner_anchor,
        owner, &bundle.plan.frontier,
    ).map_err(HostError::Recovery)?;
    rejoin::verify_current_database_against_archive(&mut old, &old_report)
        .map_err(HostError::RejoinArchive)?;
    crate::source_review::verify_source_matches_full_archive(
        &layout.destination, &archive.join("source-all"),
    ).map_err(HostError::Io)?;
    let mut staged = Store::open_pruned_verified(
        &staged_db, &layout.roster, self_peer, &owner_anchor,
    ).map_err(HostError::Store)?;
    staged.refresh().map_err(HostError::Store)?;
    let plan = staged.authenticated_compaction_plan().ok_or(HostError::Configuration)?;
    if plan.anchor_peer != owner || plan.frontier != bundle.plan.frontier
        || plan.checkpoint != bundle.plan.checkpoint
        || plan.prefix_hash_states != bundle.plan.prefix_hash_states
        || plan.acknowledgements != bundle.plan.acknowledgements
        || fs::read(staged_files.join("baseline.bind")).map_err(HostError::Io)?
            != crate::sha256(&crate::store::encode(plan).map_err(HostError::Store)?)
        || !staged.pending_files().map_err(|_| HostError::RejoinIncomplete)?.is_empty()
    {
        return Err(HostError::RejoinIncomplete);
    }
    let destination = staged_files.join("destination");
    if !crate::source_review::candidates(&destination, staged.replica())
        .map_err(HostError::Io)?.is_empty()
    {
        return Err(HostError::RejoinIncomplete);
    }
    let completed = BlobStore::open_existing(staged_files.join("files"))
        .map_err(HostError::Io)?;
    let mut hashes = BTreeSet::new();
    for object in staged.replica().objects() {
        let heads: Vec<_> = staged.replica().heads(object).collect();
        if heads.len() != 1 {
            return Err(HostError::RejoinIncomplete);
        }
        if let Some(EntryKind::File(hash)) = heads[0].change.entry().map(|entry| &entry.kind) {
            hashes.insert(*hash);
        }
    }
    let mut total_bytes = 0_u64;
    for hash in &hashes {
        let file = completed.open_candidate(*hash).map_err(HostError::Io)?;
        let length = file.metadata().map_err(HostError::Io)?.len();
        drop(file);
        completed.open_verified(Blob { hash: *hash, length }).map_err(HostError::Io)?;
        total_bytes = total_bytes.checked_add(length).ok_or(HostError::Configuration)?;
    }
    Ok((hashes.len(), total_bytes))
}

/// Stage and verify a receiver's compact baseline without changing its live
/// database or destination. The file fetch may be retried in the same output
/// directory after an interrupted transfer. An existing staged database must
/// pass its signed-baseline verification before it can be reused.
pub fn stage_receiver_rejoin_ready(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    archive: &Path,
    staged_db: &Path,
    staged_files: &Path,
) -> Result<(usize, u64), HostError> {
    if !staged_db.try_exists().map_err(HostError::Io)? {
        stage_receiver_rejoin_database(configuration, state_root, destination, archive, staged_db)?;
    }
    fetch_receiver_rejoin_files(configuration, state_root, destination, staged_db, staged_files)?;
    verify_receiver_rejoin_ready(configuration, state_root, destination,
        archive, staged_db, staged_files)
}

/// Copy the verified compact tree beside the active receiver destination.
/// The original destination and receiver state remain in place.
pub fn prepare_receiver_rejoin_destination(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    archive: &Path,
    staged_db: &Path,
    staged_files: &Path,
    output: &Path,
) -> Result<usize, HostError> {
    verify_receiver_rejoin_ready(
        configuration, state_root, destination, archive, staged_db, staged_files,
    )?;
    let destination = fs::canonicalize(destination).map_err(HostError::Io)?;
    let parent = destination.parent().ok_or(HostError::Configuration)?;
    let output_parent = fs::canonicalize(
        output.parent().ok_or(HostError::Configuration)?,
    ).map_err(HostError::Io)?;
    if output_parent != parent {
        return Err(HostError::Configuration);
    }
    let output = output_parent.join(output.file_name().ok_or(HostError::Configuration)?);
    if output.try_exists().map_err(HostError::Io)? {
        return Err(HostError::Configuration);
    }
    let staged_destination = staged_files.join("destination");
    let report = crate::source_review::archive(
        &staged_destination, &crate::replica::Replica::default(), &output, None,
    ).map_err(HostError::Io)?;
    crate::source_review::verify_source_matches_full_archive(
        &staged_destination, &output,
    ).map_err(HostError::Io)?;
    verify_receiver_rejoin_ready(
        configuration, state_root, &destination, archive, staged_db, staged_files,
    )?;
    Ok(report.files.len())
}

/// Copy a receiver-owned compact database and its current bodies beside the
/// active per-destination state. This remains inert until a later switch.
pub fn prepare_receiver_rejoin_state(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    archive: &Path,
    staged_db: &Path,
    staged_files: &Path,
    output: &Path,
) -> Result<usize, HostError> {
    verify_receiver_rejoin_ready(
        configuration, state_root, destination, archive, staged_db, staged_files,
    )?;
    let layout = local_receiver_layout(configuration, state_root, destination)?;
    let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
        .map_err(|_| HostError::Configuration)?;
    let anchor = config.recovery_anchor.as_ref().ok_or(HostError::Configuration)?;
    let directory = configuration.parent().ok_or(HostError::Configuration)?;
    let owner_anchor = read_bounded(&directory.join(&anchor.file), MAX_RECOVERY_ANCHOR_BYTES)?;
    let seed: [u8; 32] = read_bounded(
        &directory.join(config.event_key.as_ref().ok_or(HostError::Configuration)?), 32,
    )?.try_into().map_err(|_| HostError::Configuration)?;
    let signer = PeerSigningKey::from_bytes(&seed);
    let self_peer = signer.verifying_key().to_bytes();
    if !layout.roster.is_reader(&self_peer) {
        return Err(HostError::Configuration);
    }
    let active = fs::canonicalize(&layout.state).map_err(HostError::Io)?;
    let parent = active.parent().ok_or(HostError::Configuration)?;
    let output_parent = fs::canonicalize(
        output.parent().ok_or(HostError::Configuration)?,
    ).map_err(HostError::Io)?;
    if output_parent != parent || output.try_exists().map_err(HostError::Io)? {
        return Err(HostError::Configuration);
    }
    let output = parent.join(output.file_name().ok_or(HostError::Configuration)?);
    let mut staged = Store::open_pruned_verified(
        staged_db, &layout.roster, self_peer, &owner_anchor,
    ).map_err(HostError::Store)?;
    staged.refresh().map_err(HostError::Store)?;
    let expected = crate::replica::ReplicaSnapshot::capture(staged.replica());
    fs::create_dir(&output).map_err(HostError::Io)?;
    staged.snapshot_database(&output.join("sync.db")).map_err(HostError::Store)?;
    let copied = BlobStore::open(output.join("files")).map_err(HostError::Io)?;
    let original = BlobStore::open_existing(staged_files.join("files"))
        .map_err(HostError::Io)?;
    let mut hashes = BTreeSet::new();
    for object in staged.replica().objects() {
        let heads: Vec<_> = staged.replica().heads(object).collect();
        if heads.len() != 1 {
            return Err(HostError::RejoinIncomplete);
        }
        if let Some(EntryKind::File(hash)) = heads[0].change.entry().map(|entry| &entry.kind) {
            hashes.insert(*hash);
        }
    }
    for hash in &hashes {
        let candidate = original.open_candidate(*hash).map_err(HostError::Io)?;
        let length = candidate.metadata().map_err(HostError::Io)?.len();
        drop(candidate);
        copied.put(Blob { hash: *hash, length },
            original.open_verified(Blob { hash: *hash, length }).map_err(HostError::Io)?,
        ).map_err(HostError::Io)?;
    }
    let mut check = Store::open_pruned_verified(
        output.join("sync.db"), &layout.roster, self_peer, &owner_anchor,
    ).map_err(HostError::Store)?;
    check.refresh().map_err(HostError::Store)?;
    if crate::replica::ReplicaSnapshot::capture(check.replica()) != expected
        || !check.pending_files().map_err(|_| HostError::RejoinIncomplete)?.is_empty()
    {
        return Err(HostError::RejoinIncomplete);
    }
    for hash in &hashes {
        let candidate = copied.open_candidate(*hash).map_err(HostError::Io)?;
        let length = candidate.metadata().map_err(HostError::Io)?.len();
        drop(candidate);
        copied.open_verified(Blob { hash: *hash, length }).map_err(HostError::Io)?;
    }
    verify_receiver_rejoin_ready(
        configuration, state_root, destination, archive, staged_db, staged_files,
    )?;
    Ok(hashes.len())
}

/// Verify both inert replacement directories against the signed staged
/// receiver state and archived destination. No rename is attempted.
pub fn verify_receiver_rejoin_switch_ready(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    archive: &Path,
    staged_db: &Path,
    staged_files: &Path,
    prepared_destination: &Path,
    prepared_state: &Path,
) -> Result<usize, HostError> {
    verify_receiver_rejoin_ready(
        configuration, state_root, destination, archive, staged_db, staged_files,
    )?;
    let layout = local_receiver_layout(configuration, state_root, destination)?;
    let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
        .map_err(|_| HostError::Configuration)?;
    let anchor = config.recovery_anchor.as_ref().ok_or(HostError::Configuration)?;
    let directory = configuration.parent().ok_or(HostError::Configuration)?;
    let owner_anchor = read_bounded(&directory.join(&anchor.file), MAX_RECOVERY_ANCHOR_BYTES)?;
    let owner = hex::<32>(&anchor.peer)?;
    let seed: [u8; 32] = read_bounded(
        &directory.join(config.event_key.as_ref().ok_or(HostError::Configuration)?), 32,
    )?.try_into().map_err(|_| HostError::Configuration)?;
    let signer = PeerSigningKey::from_bytes(&seed);
    let self_peer = signer.verifying_key().to_bytes();
    if !layout.roster.is_reader(&self_peer) || self_peer == owner {
        return Err(HostError::Configuration);
    }
    let destination = fs::canonicalize(destination).map_err(HostError::Io)?;
    let prepared_destination = fs::canonicalize(prepared_destination).map_err(HostError::Io)?;
    let active_state = fs::canonicalize(&layout.state).map_err(HostError::Io)?;
    let prepared_state = fs::canonicalize(prepared_state).map_err(HostError::Io)?;
    if prepared_destination.parent() != destination.parent()
        || prepared_state.parent() != active_state.parent()
        || prepared_destination == destination || prepared_state == active_state
    {
        return Err(HostError::Configuration);
    }
    crate::source_review::verify_source_matches_full_archive(
        &staged_files.join("destination"), &prepared_destination,
    ).map_err(HostError::Io)?;
    let mut staged = Store::open_pruned_verified(
        staged_db, &layout.roster, self_peer, &owner_anchor,
    ).map_err(HostError::Store)?;
    let mut prepared = Store::open_pruned_verified(
        prepared_state.join("sync.db"), &layout.roster, self_peer, &owner_anchor,
    ).map_err(HostError::Store)?;
    staged.refresh().map_err(HostError::Store)?;
    prepared.refresh().map_err(HostError::Store)?;
    recovery::verify_anchor(&layout.roster, &mut prepared, &owner_anchor, owner)
        .map_err(HostError::Recovery)?;
    if prepared.authenticated_compaction_plan() != staged.authenticated_compaction_plan()
        || prepared.event_order() != staged.event_order()
        || crate::replica::ReplicaSnapshot::capture(prepared.replica())
            != crate::replica::ReplicaSnapshot::capture(staged.replica())
        || !prepared.pending_files().map_err(|_| HostError::RejoinIncomplete)?.is_empty()
    {
        return Err(HostError::RejoinIncomplete);
    }
    let cache = BlobStore::open_existing(prepared_state.join("files"))
        .map_err(HostError::Io)?;
    let mut hashes = BTreeSet::new();
    for object in prepared.replica().objects() {
        let heads: Vec<_> = prepared.replica().heads(object).collect();
        if heads.len() != 1 {
            return Err(HostError::RejoinIncomplete);
        }
        if let Some(EntryKind::File(hash)) = heads[0].change.entry().map(|entry| &entry.kind) {
            hashes.insert(*hash);
        }
    }
    for hash in &hashes {
        let file = cache.open_candidate(*hash).map_err(HostError::Io)?;
        let length = file.metadata().map_err(HostError::Io)?.len();
        drop(file);
        cache.open_verified(Blob { hash: *hash, length }).map_err(HostError::Io)?;
    }
    Ok(hashes.len())
}

/// Build both inert replacement directories under unique sibling names and
/// verify them before a receiver switch. A failed preparation never changes
/// the active destination or state; partial new directories are retained for
/// inspection and a later attempt uses fresh names.
pub fn prepare_receiver_rejoin_switch(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    archive: &Path,
    staged_db: &Path,
    staged_files: &Path,
) -> Result<(PathBuf, PathBuf), HostError> {
    verify_receiver_rejoin_ready(configuration, state_root, destination,
        archive, staged_db, staged_files)?;
    let layout = local_receiver_layout(configuration, state_root, destination)?;
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce)
        .map_err(|error| HostError::Io(std::io::Error::other(error.to_string())))?;
    let id: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
    let destination_name = layout.destination.file_name().and_then(|name| name.to_str())
        .ok_or(HostError::Configuration)?;
    let state_name = layout.state.file_name().and_then(|name| name.to_str())
        .ok_or(HostError::Configuration)?;
    let prepared_destination = layout.destination.with_file_name(
        format!("{destination_name}.rejoin-prepared-{id}"));
    let prepared_state = layout.state.with_file_name(
        format!("{state_name}.rejoin-prepared-{id}"));
    prepare_receiver_rejoin_destination(configuration, state_root, destination,
        archive, staged_db, staged_files, &prepared_destination)?;
    prepare_receiver_rejoin_state(configuration, state_root, destination,
        archive, staged_db, staged_files, &prepared_state)?;
    verify_receiver_rejoin_switch_ready(configuration, state_root, destination,
        archive, staged_db, staged_files, &prepared_destination, &prepared_state)?;
    Ok((prepared_destination, prepared_state))
}

/// Replace a receiver's destination and state only after their signed staged
/// versions and a full old-state archive have been verified. Both old trees
/// remain under unique sibling names. A durable marker blocks normal work
/// until a failed or interrupted switch has been resumed.
pub fn activate_receiver_rejoin_switch(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    archive: &Path,
    staged_db: &Path,
    staged_files: &Path,
    prepared_destination: &Path,
    prepared_state: &Path,
) -> Result<(PathBuf, PathBuf), HostError> {
    verify_receiver_rejoin_switch_ready(configuration, state_root, destination,
        archive, staged_db, staged_files, prepared_destination, prepared_state)?;
    let state_root = fs::canonicalize(state_root).map_err(HostError::Io)?;
    let layout = local_receiver_layout(configuration, &state_root, destination)?;
    let sender_session = OpenOptions::new().read(true).write(true).create(true)
        .truncate(false).open(layout.share_root.join("rejoin-run.lock"))
        .map_err(HostError::Io)?;
    sender_session.try_lock().map_err(|_| HostError::RejoinIncomplete)?;
    let receiver_session = lock_receiver_session(&layout.share_root)?;
    verify_receiver_rejoin_switch_ready(configuration, &state_root, destination,
        archive, staged_db, staged_files, prepared_destination, prepared_state)?;
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce)
        .map_err(|error| HostError::Io(std::io::Error::other(error.to_string())))?;
    let id: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
    let destination_name = layout.destination.file_name().and_then(|name| name.to_str())
        .ok_or(HostError::Configuration)?;
    let state_name = layout.state.file_name().and_then(|name| name.to_str())
        .ok_or(HostError::Configuration)?;
    let old_destination = layout.destination.with_file_name(
        format!("{destination_name}.rejoin-old-{id}"));
    let old_state = layout.state.with_file_name(format!("{state_name}.rejoin-old-{id}"));
    if old_destination.try_exists().map_err(HostError::Io)?
        || old_state.try_exists().map_err(HostError::Io)? {
        return Err(HostError::Configuration);
    }
    let plan = ReceiverRejoinSwitch {
        version: 1,
        configuration: fs::canonicalize(configuration).map_err(HostError::Io)?,
        state_root,
        destination: layout.destination,
        old_destination,
        prepared_destination: fs::canonicalize(prepared_destination).map_err(HostError::Io)?,
        state: layout.state,
        old_state,
        prepared_state: fs::canonicalize(prepared_state).map_err(HostError::Io)?,
        archive: fs::canonicalize(archive).map_err(HostError::Io)?,
        staged_db: fs::canonicalize(staged_db).map_err(HostError::Io)?,
        staged_files: fs::canonicalize(staged_files).map_err(HostError::Io)?,
    };
    let marker = layout.share_root.join("receiver-rejoin-switch.json");
    let bytes = serde_json::to_vec_pretty(&plan).map_err(|_| HostError::Configuration)?;
    write_bundle_file(&layout.share_root, "receiver-rejoin-switch.json", &bytes)?;
    drop(receiver_session);
    drop(sender_session);
    debug_assert!(marker.is_file());
    resume_receiver_rejoin_switch(configuration, &plan.state_root)
}

/// Resume the exact saved receiver switch. Do not remove its marker or old
/// trees by hand after an error; failed verification leaves them in place.
pub fn resume_receiver_rejoin_switch(
    configuration: &Path,
    state_root: &Path,
) -> Result<(PathBuf, PathBuf), HostError> {
    let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
        .map_err(|_| HostError::Configuration)?;
    let state_root = fs::canonicalize(state_root).map_err(HostError::Io)?;
    let share_root = state_root.join(config.share.to_ascii_lowercase());
    let marker = share_root.join("receiver-rejoin-switch.json");
    let plan: ReceiverRejoinSwitch = serde_json::from_slice(&read_bounded(&marker, 32 * 1024)?)
        .map_err(|_| HostError::Configuration)?;
    validate_receiver_rejoin_switch(&plan, configuration, &state_root,
        &config.share, config.generation)?;
    let sender_session = OpenOptions::new().read(true).write(true).create(false)
        .open(share_root.join("rejoin-run.lock")).map_err(HostError::Io)?;
    sender_session.try_lock().map_err(|_| HostError::RejoinIncomplete)?;
    let _receiver_session = lock_receiver_session_raw(&share_root)?;
    run_receiver_rejoin_switch(&plan, &config)?;
    fs::remove_file(&marker).map_err(HostError::Io)?;
    Ok((plan.old_destination, plan.old_state))
}

fn receiver_rejoin_context(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
) -> Result<(LocalReceiverLayout, Store, compaction::RejoinBundle, PeerId), HostError> {
    let layout = local_receiver_layout(configuration, state_root, destination)?;
    if !layout.state.join("sync.db").is_file() {
        return Err(HostError::Configuration);
    }
    let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
        .map_err(|_| HostError::Configuration)?;
    let anchor = config.recovery_anchor.as_ref().ok_or(HostError::Configuration)?;
    let peer = config.endpoints()?.into_iter().next().ok_or(HostError::Configuration)?;
    let owner = hex::<32>(&anchor.peer)?;
    if peer.event_peer != Some(owner) || layout.own_peer == Some(owner) {
        return Err(HostError::Configuration);
    }
    let directory = configuration.parent().ok_or(HostError::Configuration)?;
    let anchor_path = fs::canonicalize(directory.join(&anchor.file)).map_err(HostError::Io)?;
    if anchor_path.starts_with(fs::canonicalize(state_root).map_err(HostError::Io)?)
        || anchor_path.starts_with(&layout.destination)
    {
        return Err(HostError::Configuration);
    }
    let anchor_wire = read_bounded(&anchor_path, MAX_RECOVERY_ANCHOR_BYTES)?;
    let key_path = config.event_key.as_ref().ok_or(HostError::Configuration)?;
    let seed: [u8; 32] = read_bounded(&directory.join(key_path), 32)?
        .try_into().map_err(|_| HostError::Configuration)?;
    let signer = PeerSigningKey::from_bytes(&seed);
    if !layout.roster.is_reader(signer.verifying_key().as_bytes())
        || layout.own_peer != Some(signer.verifying_key().to_bytes())
    {
        return Err(HostError::Configuration);
    }
    let completed = BlobStore::open_existing(layout.state.join("files")).map_err(HostError::Io)?;
    let (mut store, baseline_digest) = open_host_store(
        &layout.state, &completed, &layout.roster, directory,
        layout.migration.as_ref(), None,
    )?;
    check_generation(&layout.share_root.join("active-generation"), layout.generation, baseline_digest, false)?;
    store.enable_event_witness(&layout.witness).map_err(HostError::Store)?;
    match verify_receiver_anchor(configuration, state_root, &layout.destination,
        &layout.roster, &mut store, Some(anchor), layout.own_peer) {
        Ok(()) | Err(HostError::Recovery(RecoveryError::Behind(_))) => {}
        Err(error) => return Err(error),
    }
    let (roots, credentials) = read_credentials(
        configuration, &config.ca_der, &config.certificate_der, &config.private_key_der,
    )?;
    let client = Client::with_baseline(
        roots, credentials, layout.roster.membership().share,
        layout.roster.membership().generation, baseline_digest,
    ).map_err(HostError::Tls)?;
    let bundle = direct::fetch_rejoin_bundle(
        &client, &peer, Duration::from_secs(15), &layout.roster, owner,
        &anchor_wire, &signer,
    ).map_err(HostError::Direct)?;
    Ok((layout, store, bundle, owner))
}

/// Register a receiver's first external anchor from its pinned primary peer.
/// The receiver must already hold the signed history covered by that anchor.
pub fn register_receiver_recovery_anchor(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    output: &Path,
) -> Result<(), HostError> {
    let original = read_bounded(configuration, MAX_CONFIG_BYTES)?;
    let config: Config = serde_json::from_slice(&original)
        .map_err(|_| HostError::Configuration)?;
    if config.recovery_anchor.is_some() {
        return Err(HostError::Configuration);
    }
    let peer = config.endpoints()?.into_iter().next().ok_or(HostError::Configuration)?;
    let trusted_peer = peer.event_peer.ok_or(HostError::Configuration)?;
    let roster = build_roster(&config.share, config.generation, config.members)?;
    let directory = configuration.parent().ok_or(HostError::Configuration)?;
    let event_key = config.event_key.as_ref().ok_or(HostError::Configuration)?;
    let seed: [u8; 32] = read_bounded(&directory.join(event_key), 32)?
        .try_into().map_err(|_| HostError::Configuration)?;
    let reader = PeerSigningKey::from_bytes(&seed);
    if !roster.is_reader(reader.verifying_key().as_bytes())
        || reader.verifying_key().to_bytes() == trusted_peer
    {
        return Err(HostError::Configuration);
    }
    let destination = destination.canonicalize().map_err(HostError::Io)?;
    if !destination.is_dir() {
        return Err(HostError::Configuration);
    }
    let output_parent = output.parent().ok_or(HostError::Configuration)?
        .canonicalize().map_err(HostError::Io)?;
    let output_name = output.file_name().and_then(|name| name.to_str())
        .ok_or(HostError::Configuration)?;
    fs::create_dir_all(state_root).map_err(HostError::Io)?;
    if output_parent.starts_with(state_root.canonicalize().map_err(HostError::Io)?)
        || output_parent.starts_with(&destination)
    {
        return Err(HostError::Configuration);
    }
    let destination_id: String = crate::sha256(destination.as_os_str().as_encoded_bytes())
        .iter().map(|byte| format!("{byte:02x}")).collect();
    let share_root = state_root.join(config.share.to_ascii_lowercase());
    let root = share_root.join(config.generation.to_string()).join(&destination_id);
    let witness = share_root.join("witness").join(config.generation.to_string()).join(&destination_id);
    fs::create_dir_all(&root).map_err(HostError::Io)?;
    let completed = BlobStore::open(root.join("files")).map_err(HostError::Io)?;
    let (mut store, baseline_digest) = open_host_store(
        &root, &completed, &roster, directory, config.migration.as_ref(),
        None,
    )?;
    check_generation(&share_root.join("active-generation"), config.generation, baseline_digest, false)?;
    store.enable_event_witness(witness).map_err(HostError::Store)?;
    let (roots, credentials) = read_credentials(
        configuration, &config.ca_der, &config.certificate_der, &config.private_key_der,
    )?;
    let client = Client::with_baseline(
        roots, credentials, roster.membership().share,
        roster.membership().generation, baseline_digest,
    ).map_err(HostError::Tls)?;
    let wire = direct::fetch_recovery_anchor(
        &client, &peer, Duration::from_secs(15), &roster, trusted_peer, &reader,
    ).map_err(HostError::Direct)?;
    recovery::verify_anchor(&roster, &mut store, &wire, trusted_peer)
        .map_err(HostError::Recovery)?;
    if read_bounded(configuration, MAX_CONFIG_BYTES)? != original {
        return Err(HostError::Configuration);
    }
    let output_path = output_parent.join(output_name);
    let mut updated: serde_json::Value = serde_json::from_slice(&original)
        .map_err(|_| HostError::Configuration)?;
    updated.as_object_mut().ok_or(HostError::Configuration)?.insert(
        "recovery_anchor".into(),
        serde_json::json!({"file": output_path.to_str().ok_or(HostError::Configuration)?,
                           "peer": trusted_peer.iter().map(|byte| format!("{byte:02x}")).collect::<String>()}),
    );
    let updated = serde_json::to_vec_pretty(&updated).map_err(|_| HostError::Configuration)?;
    if updated.len() as u64 > MAX_CONFIG_BYTES {
        return Err(HostError::Configuration);
    }
    write_bundle_file(&output_parent, output_name, &wire)?;
    replace_bundle_file(configuration, &updated)
}

/// Advance a receiver's configured anchor after importing the peer's newer
/// signed history into its private cache. The destination is left untouched.
pub fn refresh_receiver_recovery_anchor(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
) -> Result<usize, HostError> {
    let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
        .map_err(|_| HostError::Configuration)?;
    let _receiver_session = lock_receiver_session(
        &state_root.join(config.share.to_ascii_lowercase()))?;
    refresh_receiver_recovery_anchor_cancellable(configuration, state_root, destination, &|| false)
}

fn refresh_receiver_recovery_anchor_cancellable(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    cancelled: &dyn Fn() -> bool,
) -> Result<usize, HostError> {
    if cancelled() {
        return Err(HostError::Direct(DirectError::Cancelled));
    }
    let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
        .map_err(|_| HostError::Configuration)?;
    let anchor = config.recovery_anchor.as_ref().ok_or(HostError::Configuration)?;
    let trusted_peer = hex::<32>(&anchor.peer)?;
    let peer = config.endpoints()?.into_iter().next().ok_or(HostError::Configuration)?;
    if peer.event_peer != Some(trusted_peer) {
        return Err(HostError::Configuration);
    }
    let roster = build_roster(&config.share, config.generation, config.members)?;
    let directory = configuration.parent().ok_or(HostError::Configuration)?;
    let event_key = config.event_key.as_ref().ok_or(HostError::Configuration)?;
    let seed: [u8; 32] = read_bounded(&directory.join(event_key), 32)?
        .try_into().map_err(|_| HostError::Configuration)?;
    let reader = PeerSigningKey::from_bytes(&seed);
    if !roster.is_reader(reader.verifying_key().as_bytes())
        || reader.verifying_key().to_bytes() == trusted_peer
    {
        return Err(HostError::Configuration);
    }
    let destination = destination.canonicalize().map_err(HostError::Io)?;
    if !destination.is_dir() {
        return Err(HostError::Configuration);
    }
    fs::create_dir_all(state_root).map_err(HostError::Io)?;
    let path = directory.join(&anchor.file).canonicalize().map_err(HostError::Io)?;
    if path.starts_with(state_root.canonicalize().map_err(HostError::Io)?)
        || path.starts_with(&destination)
    {
        return Err(HostError::Configuration);
    }
    let previous = read_bounded(&path, MAX_RECOVERY_ANCHOR_BYTES)?;
    let destination_id: String = crate::sha256(destination.as_os_str().as_encoded_bytes())
        .iter().map(|byte| format!("{byte:02x}")).collect();
    let share_root = state_root.join(config.share.to_ascii_lowercase());
    let root = share_root.join(config.generation.to_string()).join(&destination_id);
    let witness = share_root.join("witness").join(config.generation.to_string()).join(&destination_id);
    fs::create_dir_all(&root).map_err(HostError::Io)?;
    let chunks = BlobStore::open(root.join("chunks")).map_err(HostError::Io)?;
    let completed = BlobStore::open(root.join("files")).map_err(HostError::Io)?;
    let (mut store, baseline_digest) = open_host_store(
        &root, &completed, &roster, directory, config.migration.as_ref(),
        Some((anchor, reader.verifying_key().to_bytes(), state_root)),
    )?;
    check_generation(&share_root.join("active-generation"), config.generation, baseline_digest, false)?;
    store.enable_event_witness(witness).map_err(HostError::Store)?;
    recovery::verify_anchor(&roster, &mut store, &previous, trusted_peer)
        .map_err(HostError::Recovery)?;
    let (roots, credentials) = read_credentials(
        configuration, &config.ca_der, &config.certificate_der, &config.private_key_der,
    )?;
    let client = Client::with_baseline(
        roots, credentials, roster.membership().share,
        roster.membership().generation, baseline_digest,
    ).map_err(HostError::Tls)?;
    let candidate = direct::fetch_recovery_anchor(
        &client, &peer, Duration::from_secs(15), &roster, trusted_peer, &reader,
    ).map_err(HostError::Direct)?;
    let added = direct::pull_serving_cache_cancellable(
        &client, &peer, Duration::from_secs(15), &mut store, &roster,
        &reader, &chunks, &completed, cancelled,
    ).map_err(HostError::Direct)?;
    if cancelled() {
        return Err(HostError::Direct(DirectError::Cancelled));
    }
    recovery::verify_anchor_advance(&roster, &mut store, &previous, &candidate, trusted_peer)
        .map_err(HostError::Recovery)?;
    replace_bundle_file(&path, &candidate)?;
    Ok(added)
}

pub fn recover_receiver_from_anchor_cancellable(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    cancelled: &dyn Fn() -> bool,
) -> Result<usize, HostError> {
    if cancelled() {
        return Err(HostError::Direct(DirectError::Cancelled));
    }
    let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
        .map_err(|_| HostError::Configuration)?;
    let _receiver_session = lock_receiver_session(
        &state_root.join(config.share.to_ascii_lowercase()))?;
    let anchor = config.recovery_anchor.as_ref().ok_or(HostError::Configuration)?;
    let peers = config.endpoints()?;
    let roster = build_roster(&config.share, config.generation, config.members)?;
    let directory = configuration.parent().ok_or(HostError::Configuration)?;
    let event_key = config.event_key.as_ref().ok_or(HostError::Configuration)?;
    let seed: [u8; 32] = read_bounded(&directory.join(event_key), 32)?
        .try_into().map_err(|_| HostError::Configuration)?;
    let reader = PeerSigningKey::from_bytes(&seed);
    if !roster.is_reader(reader.verifying_key().as_bytes()) {
        return Err(HostError::Configuration);
    }
    let (roots, credentials) = read_credentials(
        configuration, &config.ca_der, &config.certificate_der, &config.private_key_der,
    )?;
    let destination = destination.canonicalize().map_err(HostError::Io)?;
    if !destination.is_dir() {
        return Err(HostError::Configuration);
    }
    let destination_id: String = crate::sha256(destination.as_os_str().as_encoded_bytes())
        .iter().map(|byte| format!("{byte:02x}")).collect();
    let share_root = state_root.join(config.share.to_ascii_lowercase());
    let root = share_root.join(config.generation.to_string()).join(&destination_id);
    let witness = share_root.join("witness").join(config.generation.to_string()).join(&destination_id);
    fs::create_dir_all(&root).map_err(HostError::Io)?;
    let chunks = BlobStore::open(root.join("chunks")).map_err(HostError::Io)?;
    let completed = BlobStore::open(root.join("files")).map_err(HostError::Io)?;
    let (mut store, baseline_digest) = open_host_store(
        &root, &completed, &roster, directory, config.migration.as_ref(),
        Some((anchor, reader.verifying_key().to_bytes(), state_root)),
    )?;
    check_generation(&share_root.join("active-generation"), config.generation, baseline_digest, false)?;
    store.enable_event_witness(witness).map_err(HostError::Store)?;
    match verify_receiver_anchor(configuration, state_root, &destination, &roster, &mut store,
        Some(anchor), Some(reader.verifying_key().to_bytes())) {
        Ok(()) => return Ok(0),
        Err(HostError::Recovery(RecoveryError::Behind(_))) => {}
        Err(error) => return Err(error),
    }
    let client = Client::with_baseline(
        roots, credentials, roster.membership().share,
        roster.membership().generation, baseline_digest,
    ).map_err(HostError::Tls)?;
    let mut added: usize = 0;
    let mut first_error = None;
    let mut succeeded = false;
    for peer in &peers {
        match direct::pull_serving_cache_cancellable(
            &client, peer, Duration::from_secs(15), &mut store, &roster,
            &reader, &chunks, &completed, cancelled,
        ) {
            Ok(count) => {
                succeeded = true;
                added = added.saturating_add(count);
            }
            Err(DirectError::Cancelled) => return Err(HostError::Direct(DirectError::Cancelled)),
            Err(error) => { first_error.get_or_insert(error); }
        }
    }
    if !succeeded {
        return Err(HostError::Direct(first_error.expect("at least one configured peer")));
    }
    verify_receiver_anchor(configuration, state_root, &destination, &roster, &mut store,
        Some(anchor), Some(reader.verifying_key().to_bytes()))?;
    activate_generation(&share_root.join("active-generation"), config.generation, baseline_digest)?;
    Ok(added)
}

pub fn pull_detailed(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
) -> Result<PullSummaryV3, HostError> {
    pull_with_originals(configuration, state_root, destination, &|| false)
        .map(|(summary, _)| summary)
}

/// Refresh a pinned external recovery point before resuming local iOS file
/// operations. A failed or stale signature stops those operations early.
pub fn preflight_receiver_anchor_cancellable(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), HostError> {
    if cancelled() {
        return Err(HostError::Direct(DirectError::Cancelled));
    }
    let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
        .map_err(|_| HostError::Configuration)?;
    let _receiver_session = lock_receiver_session(
        &state_root.join(config.share.to_ascii_lowercase()))?;
    preflight_receiver_anchor_inner(configuration, state_root, destination, cancelled, &config)
}

fn preflight_receiver_anchor_inner(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    cancelled: &dyn Fn() -> bool,
    config: &Config,
) -> Result<(), HostError> {
    let peers = config.endpoints()?;
    if let Some(anchor) = config.recovery_anchor.as_ref() {
        let trusted = hex::<32>(&anchor.peer)?;
        if config.event_key.is_some() && peers[0].event_peer == Some(trusted) {
            match refresh_receiver_recovery_anchor_cancellable(
                configuration, state_root, destination, cancelled,
            ) {
                Ok(_) => {}
                Err(HostError::Direct(DirectError::Cancelled)) =>
                    return Err(HostError::Direct(DirectError::Cancelled)),
                Err(HostError::Direct(_)) if peers.len() > 1 => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(())
}

pub(crate) fn pull_with_originals(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    cancelled: &dyn Fn() -> bool,
) -> Result<(PullSummaryV3, crate::archive::SyncDetails), HostError> {
    pull_with_originals_progress(configuration, state_root, destination, cancelled,
        &|_, _| {})
}

pub(crate) fn pull_with_originals_progress(
    configuration: &Path,
    state_root: &Path,
    destination: &Path,
    cancelled: &dyn Fn() -> bool,
    progress: &dyn Fn(u64, u64),
) -> Result<(PullSummaryV3, crate::archive::SyncDetails), HostError> {
    if cancelled() {
        return Err(HostError::Direct(DirectError::Cancelled));
    }
    let config: Config = serde_json::from_slice(&read_bounded(configuration, MAX_CONFIG_BYTES)?)
        .map_err(|_| HostError::Configuration)?;
    let _receiver_session = lock_receiver_session(
        &state_root.join(config.share.to_ascii_lowercase()))?;
    let auto_anchor = if config.recovery_anchor.is_none() {
        config.auto_recovery_anchor.clone()
    } else {
        None
    };
    if auto_anchor.is_some() && config.event_key.is_none() {
        return Err(HostError::Configuration);
    }
    let peers = config.endpoints()?;
    preflight_receiver_anchor_inner(configuration, state_root, destination, cancelled, &config)?;
    let roster = build_roster(&config.share, config.generation, config.members)?;
    let reader = config
        .event_key
        .map(|name| {
            let directory = configuration.parent().ok_or(HostError::Configuration)?;
            let material = read_bounded(&directory.join(name), 32)?;
            let seed = material
                .as_slice()
                .try_into()
                .map_err(|_| HostError::Configuration)?;
            let key = PeerSigningKey::from_bytes(seed);
            if !roster.is_reader(key.verifying_key().as_bytes()) {
                return Err(HostError::Configuration);
            }
            Ok(key)
        })
        .transpose()?;
    let (roots, credentials) = read_credentials(
        configuration,
        &config.ca_der,
        &config.certificate_der,
        &config.private_key_der,
    )?;
    if !destination.is_dir() {
        return Err(HostError::Configuration);
    }
    let destination = destination.canonicalize().map_err(HostError::Io)?;
    let destination_id = crate::sha256(destination.as_os_str().as_encoded_bytes());
    let destination_id: String = destination_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let share_root = state_root.join(config.share.to_ascii_lowercase());
    let witness = share_root.join("witness").join(config.generation.to_string()).join(&destination_id);
    let state_root = share_root
        .join(config.generation.to_string())
        .join(&destination_id);
    fs::create_dir_all(&state_root).map_err(HostError::Io)?;
    let chunks = BlobStore::open(state_root.join("chunks")).map_err(HostError::Io)?;
    let completed = BlobStore::open(state_root.join("files")).map_err(HostError::Io)?;
    let configuration_directory = configuration.parent().ok_or(HostError::Configuration)?;
    let pruned_anchor = match (config.recovery_anchor.as_ref(), reader.as_ref()) {
        (Some(anchor), Some(key)) => Some((anchor, key.verifying_key().to_bytes(),
            share_root.parent().ok_or(HostError::Configuration)?)),
        _ => None,
    };
    let (mut store, baseline_digest) = open_host_store(
        &state_root,
        &completed,
        &roster,
        configuration_directory,
        config.migration.as_ref(),
        pruned_anchor,
    )?;
    store.enable_event_witness(witness).map_err(HostError::Store)?;
    verify_receiver_anchor(configuration, share_root.parent().ok_or(HostError::Configuration)?, &destination,
        &roster, &mut store,
        config.recovery_anchor.as_ref(),
        reader.as_ref().map(|key| key.verifying_key().to_bytes()))?;
    let client = Client::with_baseline(
        roots,
        credentials,
        roster.membership().share,
        roster.membership().generation,
        baseline_digest,
    )
    .map_err(HostError::Tls)?;
    activate_generation(
        &share_root.join("active-generation"),
        config.generation,
        baseline_digest,
    )?;

    store
        .prune_archives(std::time::SystemTime::now())
        .map_err(HostError::Store)?;
    let mut summary = PullSummaryV2::default();
    let mut files = BTreeMap::new();
    let mut first_error = None;
    let mut succeeded = false;
    for peer in &peers {
        let active = RefCell::new(None);
        let report = direct::pull_with_reader_progress_observed(
            &client,
            peer,
            Duration::from_secs(15),
            &mut store,
            &roster,
            Destination {
                root: &destination,
                chunks: &chunks,
                completed: &completed,
            },
            reader.as_ref(),
            cancelled,
            progress,
            &|| {
                if let Some(id) = peer.event_peer {
                    *active.borrow_mut() = peer_status::begin(configuration, id).ok();
                }
            },
        );
        drop(active);
        if let Some(id) = peer.event_peer {
            let _ = peer_status::finish(configuration, id, report.is_ok());
            let _ = peer_status::finish_pull(configuration, id, report.is_ok());
        }
        match report {
            Ok(report) => {
                succeeded = true;
                summary.events_added = summary
                    .events_added
                    .saturating_add(report.events_added as u64);
                for (object, result) in report.files {
                    if result == FileResult::Present
                        && matches!(
                            files.get(&object),
                            Some(FileResult::Published | FileResult::Updated)
                        )
                    {
                        continue;
                    }
                    files.insert(object, result);
                }
            }
            Err(DirectError::Cancelled) => return Err(HostError::Direct(DirectError::Cancelled)),
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    if !succeeded {
        return Err(HostError::Direct(
            first_error.expect("at least one configured peer"),
        ));
    }
    for result in files.into_values() {
        match result {
            FileResult::Published => summary.files_published += 1,
            FileResult::Present => summary.files_present += 1,
            FileResult::Removed => summary.files_removed += 1,
            FileResult::Updated => summary.files_updated += 1,
            _ => summary.files_blocked += 1,
        }
    }
    let (protected, details) = receiver_details(&mut store, &completed)?;
    drop(store);
    if let Some(output) = auto_anchor {
        let output = configuration_directory.join(output);
        register_receiver_recovery_anchor(
            configuration,
            share_root.parent().ok_or(HostError::Configuration)?,
            &destination,
            &output,
        )?;
    }
    Ok((
        PullSummaryV3 {
            sync: summary,
            protected_files: protected.files,
            protected_bytes: protected.bytes,
            protected_missing: protected.missing,
        },
        details,
    ))
}

fn receiver_details(store: &mut Store, completed: &BlobStore)
    -> Result<(crate::archive::ProtectedStorage, crate::archive::SyncDetails), HostError> {
    store.refresh().map_err(HostError::Store)?;
    let originals = store.protected_originals(completed).map_err(HostError::Io)?;
    let protected = crate::archive::ProtectedStorage::from_originals(&originals);
    let conflicts = store.file_conflicts(completed).map_err(HostError::Io)?;
    let history = store.archives(std::time::SystemTime::now()).map_err(HostError::Store)?;
    let (history_bytes, history_missing) =
        crate::archive::history_storage(&history, completed).map_err(HostError::Io)?;
    Ok((protected, crate::archive::SyncDetails {
        originals, conflicts, history, history_bytes, history_missing,
    }))
}

fn build_roster(
    share: &str,
    generation: u64,
    members: BTreeMap<String, ConfigRole>,
) -> Result<Roster, HostError> {
    if members.is_empty() || members.len() > MAX_MEMBERS || generation == 0 {
        return Err(HostError::Configuration);
    }
    let mut roles = BTreeMap::<PeerId, Role>::new();
    for (peer, role) in members {
        let peer = hex(&peer)?;
        let role = match role {
            ConfigRole::Reader => Role::Reader,
            ConfigRole::Writer => Role::Writer,
        };
        if roles.insert(peer, role).is_some() {
            return Err(HostError::Configuration);
        }
    }
    Ok(Roster::new(hex(share)?, generation, roles))
}

fn read_credentials(
    configuration: &Path,
    ca_path: &Path,
    certificate_path: &Path,
    key_path: &Path,
) -> Result<(RootCertStore, Credentials), HostError> {
    let directory = configuration.parent().ok_or(HostError::Configuration)?;
    let read = |path: &Path| read_bounded(&directory.join(path), MAX_CREDENTIAL_BYTES);
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(read(ca_path)?))
        .map_err(|_| HostError::Configuration)?;
    let credentials = Credentials {
        chain: vec![CertificateDer::from(read(certificate_path)?)],
        key: PrivateKeyDer::try_from(read(key_path)?).map_err(|_| HostError::Configuration)?,
    };
    Ok((roots, credentials))
}

fn hex<const N: usize>(value: &str) -> Result<[u8; N], HostError> {
    let bytes = value.as_bytes();
    if bytes.len() != N * 2 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(HostError::Configuration);
    }
    let mut decoded = [0; N];
    for (index, out) in decoded.iter_mut().enumerate() {
        *out = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| HostError::Configuration)?;
    }
    Ok(decoded)
}

fn read_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, HostError> {
    let file = File::open(path).map_err(HostError::Io)?;
    if !file.metadata().map_err(HostError::Io)?.is_file() {
        return Err(HostError::Configuration);
    }
    let mut bytes = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(HostError::Io)?;
    if bytes.len() as u64 > max_bytes {
        return Err(HostError::Configuration);
    }
    Ok(bytes)
}
