//! Create a private first-device share without pre-generating other devices.
//! Admission and invitation delivery are separate steps.

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::SigningKey;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, CertificateSigningRequestParams, Issuer,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::{Duration, OffsetDateTime};
use unicode_normalization::UnicodeNormalization;
use rustls::pki_types::{CertificateDer, CertificateSigningRequestDer};

use crate::{auth::Role, blob::BlobStore, host::{self, Sender}, peer_status,
    invite::{Admission, Invitation, JoinRequest}};

pub const DEFAULT_SIGNAL_URL: &str =
    "wss://p2p-file-sync-signaling.daizusan0221.workers.dev/signal";

fn synchronization_room(share: [u8; 16], authority: [u8; 32]) -> String {
    let mut material = b"p2p-file-sync/sync-room/v1\0".to_vec();
    material.extend_from_slice(&share);
    material.extend_from_slice(&authority);
    hex(&crate::sha256(&material)[..16])
}

/// A key is only displayed after its issuance record is durable. The record
/// contains no bearer invite ID and is kept inside the private share folder.
#[derive(Debug, Serialize)]
pub struct IssuedInvitation {
    pub key: String,
    pub room: String,
    pub expires_at: u64,
    pub role: Role,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct StartedJoin {
    pub share: String,
    pub peer: String,
    pub authority: String,
    pub manager_peer: String,
    pub invitation_generation: u64,
    pub room: String,
    pub signal_url: String,
    pub manager_certificate_pin: String,
    pub role: Role,
    pub display_name: String,
    pub draft_directory: PathBuf,
}

/// Generate all joining-device private keys locally. The signed request is
/// stored beside them for retry; no secret key material goes into the request.
pub fn begin_join(key_text: &str, display_name: &str, output: &Path) -> Result<StartedJoin> {
    let now = u64::try_from(OffsetDateTime::now_utc().unix_timestamp())?;
    let (invitation, invitation_wire) = Invitation::parse_key(key_text, now)
        .map_err(|error| anyhow::anyhow!("invalid shared key: {error:?}"))?;
    let display_name: String = display_name.nfc().collect();
    if display_name.is_empty() || display_name.chars().count() > 64
        || display_name.chars().any(char::is_control) {
        bail!("invalid device display name");
    }
    let parent = fs::canonicalize(output.parent().context("draft has no parent")?)?;
    let output = parent.join(output.file_name().context("draft has no name")?);
    if output.try_exists()? { bail!("join draft already exists"); }
    let mut event_seed = [0; 32];
    getrandom::fill(&mut event_seed).map_err(|error| anyhow::anyhow!("random device: {error}"))?;
    let signer = SigningKey::from_bytes(&event_seed);
    let peer = signer.verifying_key().to_bytes();
    let tls_key = KeyPair::generate()?;
    let csr = CertificateParams::new(vec!["p2p-sync.local".into()])?
        .serialize_request(&tls_key)?;
    let request = JoinRequest { invitation_wire, device: peer,
        csr_der: csr.der().as_ref().to_vec(), display_name: display_name.clone() };
    let request_wire = request.sign(&signer)
        .map_err(|error| anyhow::anyhow!("could not sign join request: {error:?}"))?;
    let staged = tempfile::Builder::new().prefix(".p2psync-join-").tempdir_in(&parent)?;
    write_new(&staged.path().join("event-key.bin"), &event_seed)?;
    write_new(&staged.path().join("private-key.der"), &tls_key.serialize_der())?;
    write_new(&staged.path().join("join-request.bin"), &request_wire)?;
    let result = StartedJoin { share: hex(&invitation.share), peer: hex(&peer),
        authority: hex(&invitation.authority), manager_peer: hex(&invitation.manager_peer),
        invitation_generation: invitation.generation,
        room: invitation.signaling_room(), signal_url: invitation.signal_url,
        manager_certificate_pin: hex(&invitation.manager_certificate_pin),
        role: invitation.role, display_name, draft_directory: output.clone() };
    write_new(&staged.path().join("join.json"), &serde_json::to_vec_pretty(&result)?)?;
    fs::rename(staged.path(), &output)?;
    Ok(result)
}

pub struct IssuedDeviceCertificate {
    pub der: Vec<u8>,
    pub pin: String,
    pub expires_at: u64,
}

/// The joining device keeps its TLS key. Only its signed CSR crosses to the
/// manager, which constrains all certificate privileges before signing.
/// The registrar must verify the invitation, device proof and unconsumed
/// invitation record before calling this privileged local operation.
pub fn sign_join_csr(configuration: &Path, csr_der: &[u8])
    -> Result<IssuedDeviceCertificate>
{
    if csr_der.is_empty() || csr_der.len() > 4096 { bail!("invalid CSR size"); }
    let root = configuration.parent().context("server configuration has no parent")?;
    let ca_der = fs::read(root.join("ca.der"))?;
    let ca_key = KeyPair::try_from(fs::read(root.join("ca-key.der"))?)?;
    let (rest, parsed_ca) = x509_parser::parse_x509_certificate(&ca_der)
        .map_err(|_| anyhow::anyhow!("invalid share CA certificate"))?;
    if !rest.is_empty() || !parsed_ca.is_ca()
        || parsed_ca.public_key().subject_public_key.data.as_ref() != ca_key.public_key_raw()
    { bail!("share CA key does not match a valid CA certificate"); }
    let ca_expiry = parsed_ca.validity().not_after.to_datetime();
    let ca = Issuer::from_ca_cert_der(&CertificateDer::from(ca_der), ca_key)?;
    let mut request = CertificateSigningRequestParams::from_der(
        &CertificateSigningRequestDer::from(csr_der))?;
    let now = OffsetDateTime::now_utc();
    request.params.not_before = now - Duration::minutes(5);
    request.params.not_after = (now + Duration::days(365)).min(ca_expiry);
    if request.params.not_after <= now + Duration::days(1) {
        bail!("share CA certificate needs renewal");
    }
    request.params.is_ca = IsCa::NoCa;
    request.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    request.params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth,
    ];
    request.params.subject_alt_names =
        CertificateParams::new(vec!["p2p-sync.local".into()])?.subject_alt_names;
    let der = request.signed_by(&ca)?.der().to_vec();
    let pin = hex(&crate::sha256(&der));
    let expires_at = u64::try_from(request.params.not_after.unix_timestamp())?;
    Ok(IssuedDeviceCertificate { der, pin, expires_at })
}

#[derive(Deserialize, Serialize)]
struct InvitationRecord {
    share: String,
    generation: u64,
    role: Role,
    expires_at: u64,
    key_digest: String,
}

/// A durable, idempotent preparation. The joining device keeps its own keys;
/// the manager must still stage and activate a signed next generation.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PreparedRegistration {
    pub device: String,
    pub request_digest: String,
    #[serde(default)]
    pub display_name: String,
    pub certificate_der: String,
    pub certificate_pin: String,
    pub admission_wire: String,
}

#[derive(Debug, Serialize)]
pub struct StagedJoinGeneration {
    pub configuration: PathBuf,
    pub generation: u64,
    pub device: String,
    pub checkpoint_files: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct GenerationReceipt {
    room: String,
    generation: u64,
    transition_digest: String,
    configuration_digest: String,
    peer: String,
}

#[derive(Debug, Serialize)]
pub struct JoinReadiness {
    pub generation: u64,
    pub received: Vec<String>,
    pub missing: Vec<String>,
    pub existing: Vec<String>,
    pub ready: bool,
}

fn join_delivery_requirements(configuration: &Path, state_root: &Path, room: &str)
    -> Result<(GenerationReceipt, Vec<String>, String)>
{
    let package = export_join_package(configuration, state_root, room)?;
    let manifest: JoinPackageManifest = serde_json::from_slice(
        &read_limited(&package.join("package.json"), 4096)?)?;
    let roster = host::read_sender_roster(configuration)
        .map_err(|error| anyhow::anyhow!("invalid active roster: {error:?}"))?;
    let root = configuration.parent().context("missing manager share directory")?;
    let metadata: serde_json::Value = serde_json::from_slice(&read_limited(&root.join("share.json"), 4096)?)?;
    let manager = parse_hex::<32>(metadata["peer"].as_str().context("missing manager peer")?)?;
    if !roster.membership().members.contains(&manager)
        || roster.membership().members.contains(&parse_hex::<32>(&manifest.device)?)
        || roster.membership().generation.checked_add(1) != Some(manifest.generation) {
        bail!("join delivery does not add one new device");
    }
    let mut required: Vec<String> = roster.membership().members.iter()
        .filter(|peer| **peer != manager).map(|peer| hex(peer)).collect();
    required.push(manifest.device.clone());
    required.sort();
    let mut configuration_material = b"p2p-file-sync/join-delivery-config/v1\0".to_vec();
    for (name, limit) in [("next-server.json", 256 * 1024),
        ("registration.json", 16 * 1024), ("package.json", 4096)] {
        let bytes = read_limited(&package.join(name), limit)?;
        configuration_material.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        configuration_material.extend_from_slice(&bytes);
    }
    let receipt = GenerationReceipt { room: room.to_owned(), generation: manifest.generation,
        transition_digest: hex(&crate::sha256(&read_limited(
            &package.join("migration/transition.bin"), 48 * 1024)?)),
        configuration_digest: hex(&crate::sha256(&configuration_material)),
        peer: String::new() };
    Ok((receipt, required, manifest.device))
}

/// Record one verified delivery acknowledgement in the manager's private
/// share directory. No generation switch or source mutation occurs here.
pub fn record_join_delivery_receipt(
    configuration: &Path, state_root: &Path, room: &str, peer: &str,
) -> Result<()> {
    let (mut receipt, required, _) = join_delivery_requirements(configuration, state_root, room)?;
    if !required.iter().any(|member| member == peer) {
        bail!("peer is not required for this generation delivery");
    }
    receipt.peer = peer.to_owned();
    let root = configuration.parent().context("missing manager share directory")?;
    let directory = root.join("join-receipts").join(room);
    fs::create_dir_all(&directory)?;
    let path = directory.join(format!("{peer}.json"));
    let mut staged = tempfile::NamedTempFile::new_in(&directory)?;
    staged.write_all(&serde_json::to_vec(&receipt)?)?;
    staged.as_file().sync_all()?;
    match staged.persist_noclobber(&path) {
        Ok(_) => {
            #[cfg(unix)]
            fs::File::open(&directory)?.sync_all()?;
        }
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            let existing: GenerationReceipt = serde_json::from_slice(&read_limited(&path, 4096)?)?;
            if existing != receipt { bail!("join receipt belongs to another generation"); }
        }
        Err(error) => return Err(error.error.into()),
    }
    Ok(())
}

/// Return the peers that still need a verified package receipt. A changed
/// source checkpoint makes this fail instead of approving a stale transition.
pub fn join_readiness(configuration: &Path, state_root: &Path, room: &str)
    -> Result<JoinReadiness>
{
    let (template, required, new_peer) = join_delivery_requirements(configuration, state_root, room)?;
    let root = configuration.parent().context("missing manager share directory")?;
    let existing = required.iter().filter(|peer| *peer != &new_peer).cloned().collect();
    let mut received = Vec::new();
    let mut missing = Vec::new();
    for peer in required {
        let path = root.join("join-receipts").join(room).join(format!("{peer}.json"));
        match read_limited(&path, 4096) {
            Ok(bytes) => {
                let record: GenerationReceipt = serde_json::from_slice(&bytes)?;
                if record != (GenerationReceipt { peer: peer.clone(), ..template.clone() }) {
                    bail!("join receipt does not match the staged transition");
                }
                received.push(peer);
            }
            Err(error) if error.downcast_ref::<io::Error>()
                .is_some_and(|io| io.kind() == io::ErrorKind::NotFound) => missing.push(peer),
            Err(error) => return Err(error),
        }
    }
    Ok(JoinReadiness { generation: template.generation,
        ready: missing.is_empty(), received, missing, existing })
}

/// Activate only after every old peer and the new device acknowledged the
/// same verified package. The caller must stop all local sender sessions.
pub fn activate_ready_join_generation(
    configuration: &Path, state_root: &Path, room: &str,
) -> Result<PathBuf> {
    if let Some(active) = recover_activated_join_generation(configuration, state_root, room)? {
        return Ok(active);
    }
    let readiness = join_readiness(configuration, state_root, room)?;
    if !readiness.ready { bail!("join generation is still waiting for peers"); }
    let staged = stage_join_generation(configuration, state_root, room)?;
    host::activate_verified_generation(configuration, &staged.configuration, state_root)
        .map_err(|error| anyhow::anyhow!("activate join generation: {error:?}"))?;
    Ok(staged.configuration)
}

/// Recover the outcome of an interrupted activation response without opening
/// or creating a new active marker. The signed staged transition, receipt
/// room and already-written active marker must all identify the same change.
fn recover_activated_join_generation(configuration: &Path, state_root: &Path, room: &str)
    -> Result<Option<PathBuf>>
{
    if room.len() != 32 || !room.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid invitation room");
    }
    let current: serde_json::Value = serde_json::from_slice(&read_limited(configuration, 256 * 1024)?)?;
    let share = current["share"].as_str().context("missing share ID")?;
    let generation = current["generation"].as_u64().context("missing old generation")?
        .checked_add(1).context("generation overflow")?;
    let root = configuration.parent().context("missing manager directory")?;
    let base = if root.file_name().is_some_and(|name| name.to_string_lossy().parse::<u64>().is_ok())
        && root.parent().and_then(Path::file_name).is_some_and(|name| name == "generations") {
        root.parent().and_then(Path::parent).context("missing share root")?
    } else { root };
    let staged = base.join("generations").join(generation.to_string());
    let manifest_path = staged.join("stage-join.json");
    if !manifest_path.is_file() { return Ok(None); }
    let manifest: StagedJoinManifest = serde_json::from_slice(&read_limited(&manifest_path, 4096)?)?;
    if manifest.room != room || manifest.generation != generation {
        bail!("staged join differs from the requested invitation");
    }
    let transition = read_limited(&staged.join("migration/transition.bin"), 48 * 1024)?;
    let mut expected = [0; 40];
    expected[..8].copy_from_slice(&generation.to_be_bytes());
    expected[8..].copy_from_slice(&crate::sha256(&transition));
    let marker = state_root.join(share.to_ascii_lowercase()).join("active-generation");
    let active = match read_limited(&marker, 40) {
        Ok(active) => active,
        Err(error) if error.downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::NotFound) => return Ok(None),
        Err(error) => return Err(error),
    };
    if active != expected { return Ok(None); }
    let next = staged.join("server.json");
    host::verify_generation_bundle(configuration, &next,
        &staged.join("authority-public.bin"), &staged.join("migration"))
        .map_err(|error| anyhow::anyhow!("invalid activated join: {error:?}"))?;
    drop(Sender::open(&next, state_root)
        .map_err(|error| anyhow::anyhow!("could not reopen active join: {error:?}"))?);
    Ok(Some(next))
}

/// Activation preflight. A changed old generation must never be replaced by
/// the earlier staged checkpoint, even when its signed bundle is internally
/// valid. Opening the current sender may run its normal archive maintenance.
pub fn staged_join_is_current(configuration: &Path, state_root: &Path, room: &str) -> Result<bool> {
    if room.len() != 32 || !room.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid invitation room");
    }
    let root = configuration.parent().context("server configuration has no parent")?;
    let current: serde_json::Value = serde_json::from_slice(&read_limited(configuration, 256 * 1024)?)?;
    let next_generation = current["generation"].as_u64().context("invalid share generation")?
        .checked_add(1).context("generation overflow")?;
    let base = if root.file_name().is_some_and(|name| name.to_string_lossy().parse::<u64>().is_ok())
        && root.parent().and_then(Path::file_name).is_some_and(|name| name == "generations") {
        root.parent().and_then(Path::parent).context("missing share root")?
    } else { root };
    let staged = base.join("generations").join(next_generation.to_string());
    let manifest: StagedJoinManifest = serde_json::from_slice(
        &read_limited(&staged.join("stage-join.json"), 4096)?)?;
    if manifest.room != room || manifest.generation != next_generation {
        bail!("wrong staged invitation room or generation");
    }
    let metadata: serde_json::Value = serde_json::from_slice(
        &read_limited(&root.join("share.json"), 4096)?)?;
    let authority = parse_hex::<32>(metadata["authority"].as_str().context("missing authority")?)?;
    let prepared: PreparedRegistration = serde_json::from_slice(&read_limited(
        &root.join("invitations").join(format!("{room}.prepared.json")), 16 * 1024)?)?;
    if read_limited(&staged.join("previous-server.json"), 256 * 1024)?
            != read_limited(configuration, 256 * 1024)?
        || read_limited(&staged.join("authority-public.bin"), 32)? != authority
        || manifest.device != prepared.device || manifest.request_digest != prepared.request_digest {
        bail!("staged join does not match active share and registration");
    }
    host::verify_generation_bundle(&staged.join("previous-server.json"),
        &staged.join("server.json"), &staged.join("authority-public.bin"),
        &staged.join("migration"))
        .map_err(|error| anyhow::anyhow!("invalid staged join generation: {error:?}"))?;
    let mut sender = Sender::open(configuration, state_root)
        .map_err(|error| anyhow::anyhow!("open current generation: {error:?}"))?;
    sender.staged_generation_is_current(&staged.join("migration").join("checkpoint.bin"))
        .map_err(|error| anyhow::anyhow!("compare current generation: {error:?}"))
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct JoinPackageManifest {
    pub share: String,
    pub generation: u64,
    pub device: String,
    pub manager_peer: String,
    pub manager_certificate_pin: String,
    pub signal_url: String,
    pub sync_room: String,
}

#[derive(Debug, Serialize)]
pub struct VerifiedJoinPackage {
    pub share: String,
    pub device: String,
    pub generation: u64,
    pub role: Role,
    pub checkpoint_files: usize,
}

/// Verify that an already registered peer can move to the manager's staged
/// join generation. Opening the current sender may perform normal maintenance,
/// but this never activates the proposed generation.
#[derive(Debug, Serialize)]
pub struct VerifiedExistingPeerTransition {
    pub generation: u64,
    pub new_peer: String,
    pub role: Role,
    pub checkpoint_files: usize,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
struct RevocationPackageManifest {
    share: String,
    generation: u64,
    removed_peer: String,
    manager_peer: String,
    manager_certificate_pin: String,
    signal_url: String,
    sync_room: String,
}

#[derive(Debug, Serialize)]
pub struct VerifiedPeerRevocation {
    pub generation: u64,
    pub removed_peer: String,
    pub checkpoint_files: usize,
}

pub(crate) fn verify_peer_package_generation(configuration: &Path, state_root: &Path,
    package: &Path) -> Result<u64> {
    if package.join("revocation.json").try_exists()? {
        if package.join("registration.json").try_exists()? {
            bail!("ambiguous peer package operation");
        }
        Ok(verify_existing_peer_revocation(configuration, state_root, package)?.generation)
    } else {
        Ok(verify_existing_peer_transition(configuration, state_root, package)?.generation)
    }
}

/// Accept a removal only if the signed next roster excludes exactly one
/// different device and preserves every remaining role and TLS identity.
pub fn verify_existing_peer_revocation(configuration: &Path, state_root: &Path,
    package: &Path) -> Result<VerifiedPeerRevocation> {
    if package.join("registration.json").try_exists()? {
        bail!("ambiguous peer package operation");
    }
    let root = configuration.parent().context("missing peer share directory")?;
    let current: serde_json::Value = serde_json::from_slice(&read_limited(configuration, 256 * 1024)?)?;
    let direct: serde_json::Value = serde_json::from_slice(&read_limited(&root.join("direct.json"), 256 * 1024)?)?;
    let rtc: serde_json::Value = serde_json::from_slice(&read_limited(&root.join("rtc.json"), 4096)?)?;
    let metadata: serde_json::Value = serde_json::from_slice(&read_limited(&root.join("share.json"), 4096)?)?;
    let manifest: RevocationPackageManifest = serde_json::from_slice(
        &read_limited(&package.join("package.json"), 4096)?)?;
    let revocation: StagedRevocationManifest = serde_json::from_slice(
        &read_limited(&package.join("revocation.json"), 4096)?)?;
    let next: serde_json::Value = serde_json::from_slice(
        &read_limited(&package.join("next-server.json"), 256 * 1024)?)?;
    let own = metadata["peer"].as_str().context("missing local peer")?;
    let manager = direct["event_peer"].as_str().context("missing trusted manager")?;
    let manager_pin = direct["server_pin"].as_str().context("missing manager pin")?;
    let share = current["share"].as_str().context("missing share")?;
    let generation = current["generation"].as_u64().context("missing generation")?;
    let next_generation = generation.checked_add(1).context("generation overflow")?;
    let authority = parse_hex::<32>(metadata["authority"].as_str().context("missing authority")?)?;
    let own_seed: [u8; 32] = read_limited(&root.join("event-key.bin"), 32)?
        .try_into().map_err(|_| anyhow::anyhow!("invalid local event key"))?;
    let removed = parse_hex::<32>(&manifest.removed_peer)?;
    if own == manager || own == manifest.removed_peer || manager == manifest.removed_peer
        || manifest.removed_peer != hex(&removed)
        || manifest.share != share || manifest.generation != next_generation
        || manifest.manager_peer != manager || manifest.manager_certificate_pin != manager_pin
        || revocation.removed_peer != manifest.removed_peer || revocation.generation != next_generation
        || next["share"] != share || next["generation"] != next_generation
        || direct["share"] != share || direct["generation"] != generation
        || direct["members"] != current["members"]
        || rtc["signal_url"] != manifest.signal_url || rtc["room"] != manifest.sync_room
        || metadata["share"] != share
        || SigningKey::from_bytes(&own_seed).verifying_key().to_bytes() != parse_hex::<32>(own)?
        || crate::sha256(&read_limited(&root.join("certificate.der"), 64 * 1024)?)
            != parse_hex::<32>(metadata["certificate_pin"].as_str()
                .context("missing local certificate pin")?)?
        || read_limited(&package.join("authority-public.bin"), 32)?.as_slice() != authority
        || crate::sha256(&read_limited(&package.join("manager-certificate.der"), 64 * 1024)?)
            != parse_hex::<32>(manager_pin)?
        || read_limited(&package.join("ca.der"), 64 * 1024)?
            != read_limited(&root.join("ca.der"), 64 * 1024)?
    { bail!("revocation differs from trusted peer settings"); }
    let old_members = current["members"].as_object().context("invalid old roster")?;
    let new_members = next["members"].as_object().context("invalid next roster")?;
    let old_identities = current["client_identities"].as_object().context("missing peer identities")?;
    let new_identities = next["client_identities"].as_object().context("missing next identities")?;
    let pins = next["client_pins"].as_array().context("missing next certificate pins")?;
    let pin_set: std::collections::BTreeSet<_> = pins.iter().filter_map(|pin| pin.as_str()).collect();
    if old_members.len() != new_members.len() + 1 || !old_members.contains_key(&manifest.removed_peer)
        || new_members.contains_key(&manifest.removed_peer)
        || !new_members.contains_key(own) || !new_members.contains_key(manager)
        || new_identities.len() + 1 != new_members.len()
        || new_identities.contains_key(manager) || new_identities.contains_key(&manifest.removed_peer)
        || pin_set.len() != pins.len() || pin_set.len() != new_identities.len()
        || new_identities.values().any(|pin| !pin.as_str().is_some_and(|pin| pin_set.contains(pin))) {
        bail!("revocation changes unrelated membership");
    }
    for (peer, role) in new_members {
        if old_members.get(peer) != Some(role) { bail!("revocation changed a retained role"); }
        if peer == manager { continue; }
        let old_pin = if peer == own { metadata["certificate_pin"].as_str() }
            else { old_identities.get(peer).and_then(|pin| pin.as_str()) };
        if old_pin.is_none() || new_identities.get(peer).and_then(|pin| pin.as_str()) != old_pin {
            bail!("revocation changed a retained certificate pin");
        }
    }
    if old_identities.get(manager).and_then(|pin| pin.as_str()) != Some(manager_pin) {
        bail!("local manager binding is inconsistent");
    }
    let count = host::verify_generation_bundle(configuration, &package.join("next-server.json"),
        &package.join("authority-public.bin"), &package.join("migration"))
        .map_err(|error| anyhow::anyhow!("invalid signed revocation: {error:?}"))?;
    let mut sender = Sender::open(configuration, state_root)
        .map_err(|error| anyhow::anyhow!("open current peer: {error:?}"))?;
    if !sender.staged_generation_is_current(&package.join("migration/checkpoint.bin"))
        .map_err(|error| anyhow::anyhow!("compare current peer: {error:?}"))? {
        bail!("peer changed after revocation checkpoint");
    }
    Ok(VerifiedPeerRevocation { generation: next_generation,
        removed_peer: manifest.removed_peer, checkpoint_files: count })
}

pub fn verify_existing_peer_transition(
    configuration: &Path, state_root: &Path, package: &Path,
) -> Result<VerifiedExistingPeerTransition> {
    let root = configuration.parent().context("missing peer share directory")?;
    let current: serde_json::Value = serde_json::from_slice(&read_limited(configuration, 256 * 1024)?)?;
    let direct: serde_json::Value = serde_json::from_slice(&read_limited(&root.join("direct.json"), 256 * 1024)?)?;
    let rtc: serde_json::Value = serde_json::from_slice(&read_limited(&root.join("rtc.json"), 4096)?)?;
    let metadata: serde_json::Value = serde_json::from_slice(&read_limited(&root.join("share.json"), 4096)?)?;
    let manifest: JoinPackageManifest = serde_json::from_slice(&read_limited(&package.join("package.json"), 4096)?)?;
    let next: serde_json::Value = serde_json::from_slice(&read_limited(&package.join("next-server.json"), 256 * 1024)?)?;
    let prepared: PreparedRegistration = serde_json::from_slice(&read_limited(&package.join("registration.json"), 16 * 1024)?)?;
    let own = metadata["peer"].as_str().context("missing local peer")?;
    let manager = direct["event_peer"].as_str().context("missing trusted manager")?;
    let manager_pin = direct["server_pin"].as_str().context("missing trusted manager pin")?;
    let share = current["share"].as_str().context("missing share")?;
    let generation = current["generation"].as_u64().context("missing generation")?;
    let next_generation = generation.checked_add(1).context("generation overflow")?;
    let authority = parse_hex::<32>(metadata["authority"].as_str().context("missing authority")?)?;
    let own_seed: [u8; 32] = read_limited(&root.join("event-key.bin"), 32)?
        .try_into().map_err(|_| anyhow::anyhow!("invalid local event key"))?;
    if own == manager || manifest.share != share || manifest.generation != next_generation
        || manifest.manager_peer != manager || manifest.manager_certificate_pin != manager_pin
        || next["share"] != share || next["generation"] != next_generation
        || direct["share"] != share || direct["generation"] != generation
        || rtc["signal_url"] != manifest.signal_url || rtc["room"] != manifest.sync_room
        || metadata["share"] != share || prepared.device != manifest.device
        || SigningKey::from_bytes(&own_seed).verifying_key().to_bytes() != parse_hex::<32>(own)?
        || crate::sha256(&read_limited(&root.join("certificate.der"), 64 * 1024)?)
            != parse_hex::<32>(metadata["certificate_pin"].as_str()
                .context("missing local certificate pin")?)?
        || read_limited(&package.join("authority-public.bin"), 32)?.as_slice() != authority
        || crate::sha256(&read_limited(&package.join("manager-certificate.der"), 64 * 1024)?)
            != parse_hex::<32>(manager_pin)?
        || read_limited(&package.join("ca.der"), 64 * 1024)?
            != read_limited(&root.join("ca.der"), 64 * 1024)?
    { bail!("join transition differs from trusted peer settings"); }
    let old_members = current["members"].as_object().context("invalid old roster")?;
    let new_members = next["members"].as_object().context("invalid next roster")?;
    let old_identities = current["client_identities"].as_object().context("missing peer identities")?;
    let new_identities = next["client_identities"].as_object().context("missing next identities")?;
    let pins = next["client_pins"].as_array().context("missing next certificate pins")?;
    let pin_set: std::collections::BTreeSet<_> = pins.iter().filter_map(|pin| pin.as_str()).collect();
    if old_members.len() + 1 != new_members.len() || new_identities.len() + 1 != new_members.len()
        || pin_set.len() != pins.len() || pin_set.len() != new_identities.len()
        || new_identities.values().any(|pin| !pin.as_str().is_some_and(|pin| pin_set.contains(pin)))
        || old_members.get(own).is_none() || old_members.contains_key(&prepared.device)
        || new_identities.get(&prepared.device).and_then(|pin| pin.as_str())
            != Some(prepared.certificate_pin.as_str())
        || new_identities.contains_key(manager)
    { bail!("join transition changes existing membership"); }
    for (peer, role) in old_members {
        if new_members.get(peer) != Some(role) { bail!("join transition changes an existing role"); }
        if peer == manager { continue; }
        let old_pin = if peer == own { metadata["certificate_pin"].as_str() }
            else { old_identities.get(peer).and_then(|pin| pin.as_str()) };
        if old_pin.is_none() || new_identities.get(peer).and_then(|pin| pin.as_str()) != old_pin {
            bail!("join transition changes an existing certificate pin");
        }
    }
    if old_identities.get(manager).and_then(|pin| pin.as_str()) != Some(manager_pin)
        || direct["members"] != current["members"] {
        bail!("local manager binding is inconsistent");
    }
    let role = match new_members.get(&prepared.device).and_then(|value| value.as_str()) {
        Some("reader") => Role::Reader,
        Some("writer") => Role::Writer,
        _ => bail!("missing admitted role"),
    };
    let admission = Admission::verify(&URL_SAFE_NO_PAD.decode(&prepared.admission_wire)?,
        authority, parse_hex::<16>(share)?, next_generation,
        parse_hex::<32>(&prepared.device)?, parse_hex::<32>(&prepared.certificate_pin)?,
        u64::try_from(OffsetDateTime::now_utc().unix_timestamp())?)
        .map_err(|error| anyhow::anyhow!("invalid admission: {error:?}"))?;
    if admission.invitation.role != role || admission.invitation.manager_peer != parse_hex::<32>(manager)?
        || admission.invitation.manager_certificate_pin != parse_hex::<32>(manager_pin)?
        || admission.invitation.signal_url != manifest.signal_url {
        bail!("admission differs from new member");
    }
    let count = host::verify_generation_bundle(configuration, &package.join("next-server.json"),
        &package.join("authority-public.bin"), &package.join("migration"))
        .map_err(|error| anyhow::anyhow!("invalid signed migration: {error:?}"))?;
    let mut sender = Sender::open(configuration, state_root)
        .map_err(|error| anyhow::anyhow!("open current peer: {error:?}"))?;
    if !sender.staged_generation_is_current(&package.join("migration/checkpoint.bin"))
        .map_err(|error| anyhow::anyhow!("compare current peer: {error:?}"))? {
        bail!("peer changed after the join checkpoint was staged");
    }
    Ok(VerifiedExistingPeerTransition { generation: next_generation,
        new_peer: prepared.device, role, checkpoint_files: count })
}

#[derive(Debug, Serialize)]
pub struct StagedExistingPeerTransition {
    pub server_configuration: PathBuf,
    pub direct_configuration: PathBuf,
    pub generation: u64,
}

/// Build an existing peer's own next-generation settings from a verified
/// manager package. Private device keys and the current configuration stay in
/// place; activation requires a separate coordinated switch.
pub fn stage_existing_peer_transition(
    configuration: &Path, state_root: &Path, package: &Path,
) -> Result<StagedExistingPeerTransition> {
    let manager_bytes = read_limited(&package.join("next-server.json"), 256 * 1024)?;
    let verified_generation = verify_peer_package_generation(configuration, state_root, package)?;
    if read_limited(&package.join("next-server.json"), 256 * 1024)? != manager_bytes {
        bail!("join package changed during verification");
    }
    let current_root = configuration.parent().context("missing peer share directory")?;
    let base = if current_root.file_name().is_some_and(|name| name.to_string_lossy().parse::<u64>().is_ok())
        && current_root.parent().and_then(Path::file_name).is_some_and(|name| name == "generations") {
        current_root.parent().and_then(Path::parent).context("missing peer share root")?
    } else { current_root };
    let generations = base.join("generations");
    fs::create_dir_all(&generations)?;
    let lock = OpenOptions::new().read(true).write(true).create(true)
        .truncate(false).open(base.join(".generation-stage.lock"))?;
    lock.lock()?;
    let output = generations.join(verified_generation.to_string());
    let old_bytes = read_limited(configuration, 256 * 1024)?;
    let mut server: serde_json::Value = serde_json::from_slice(&old_bytes)?;
    let mut direct: serde_json::Value = serde_json::from_slice(&read_limited(&current_root.join("direct.json"), 256 * 1024)?)?;
    let metadata: serde_json::Value = serde_json::from_slice(&read_limited(&current_root.join("share.json"), 4096)?)?;
    let manager: serde_json::Value = serde_json::from_slice(&manager_bytes)?;
    let own = metadata["peer"].as_str().context("missing local peer")?;
    let manager_peer = direct["event_peer"].as_str().context("missing manager peer")?;
    let manager_pin = direct["server_pin"].as_str().context("missing manager pin")?;
    let mut identities = manager["client_identities"].as_object()
        .context("missing next identities")?.clone();
    identities.remove(own);
    identities.insert(manager_peer.to_owned(), manager_pin.into());
    let pins: Vec<_> = identities.values().cloned().collect();
    let migration = json!({
        "previous_server": "previous-server.json",
        "administrator_public_key": "authority-public.bin",
        "bundle": "migration",
    });
    server["generation"] = verified_generation.into();
    server["members"] = manager["members"].clone();
    server["member_names"] = manager["member_names"].clone();
    server["client_identities"] = identities.into();
    server["client_pins"] = pins.into();
    server["migration"] = migration.clone();
    direct["generation"] = verified_generation.into();
    direct["members"] = manager["members"].clone();
    direct["member_names"] = manager["member_names"].clone();
    direct["migration"] = migration;
    let server_bytes = serde_json::to_vec_pretty(&server)?;
    let direct_bytes = serde_json::to_vec_pretty(&direct)?;
    let retained_files = ["ca.der", "certificate.der", "private-key.der", "event-key.bin",
        "share.json", "rtc.json"];
    if output.try_exists()? {
        if read_limited(&output.join("previous-server.json"), 256 * 1024)? != old_bytes
            || read_limited(&output.join("server.json"), 256 * 1024)? != server_bytes
            || read_limited(&output.join("direct.json"), 256 * 1024)? != direct_bytes
            || read_limited(&output.join("migration/transition.bin"), 48 * 1024)?
                != read_limited(&package.join("migration/transition.bin"), 48 * 1024)? {
            bail!("existing generation stage differs from the verified transition");
        }
        for name in retained_files {
            if read_limited(&output.join(name), 256 * 1024)?
                != read_limited(&current_root.join(name), 256 * 1024)? {
                bail!("existing generation stage changed private peer files");
            }
        }
        host::verify_generation_bundle(&output.join("previous-server.json"),
            &output.join("server.json"), &output.join("authority-public.bin"),
            &output.join("migration"))
            .map_err(|error| anyhow::anyhow!("invalid existing peer stage: {error:?}"))?;
        return Ok(StagedExistingPeerTransition { server_configuration: output.join("server.json"),
            direct_configuration: output.join("direct.json"), generation: verified_generation });
    }
    let temporary = tempfile::Builder::new().prefix(".p2psync-peer-generation-")
        .tempdir_in(&generations)?;
    let target = temporary.path();
    for name in retained_files {
        copy_limited(&current_root.join(name), &target.join(name), 256 * 1024)?;
    }
    write_new(&target.join("previous-server.json"), &old_bytes)?;
    write_new(&target.join("server.json"), &server_bytes)?;
    write_new(&target.join("direct.json"), &direct_bytes)?;
    copy_limited(&package.join("authority-public.bin"), &target.join("authority-public.bin"), 32)?;
    let migration_root = target.join("migration");
    fs::create_dir(&migration_root)?;
    for name in ["checkpoint.bin", "transition.bin"] {
        let limit = if name == "checkpoint.bin" { 128 * 1024 * 1024 } else { 48 * 1024 };
        copy_limited(&package.join("migration").join(name), &migration_root.join(name), limit)?;
    }
    let (checkpoint, _, _) = host::load_verified_generation_bundle(
        &target.join("previous-server.json"), &target.join("server.json"),
        &target.join("authority-public.bin"), &package.join("migration"))
        .map_err(|error| anyhow::anyhow!("invalid existing peer transition: {error:?}"))?;
    let source = BlobStore::open_existing(package.join("migration/files"))?;
    let destination = BlobStore::open(migration_root.join("files"))?;
    checkpoint.stage_contents(&source, &destination)
        .map_err(|error| anyhow::anyhow!("copy existing peer contents: {error:?}"))?;
    host::verify_generation_bundle(&target.join("previous-server.json"),
        &target.join("server.json"), &target.join("authority-public.bin"), &migration_root)
        .map_err(|error| anyhow::anyhow!("invalid prepared peer generation: {error:?}"))?;
    fs::rename(target, &output)?;
    Ok(StagedExistingPeerTransition { server_configuration: output.join("server.json"),
        direct_configuration: output.join("direct.json"), generation: verified_generation })
}

#[derive(Debug, Serialize)]
pub struct JoinedShare {
    pub share: String,
    pub peer: String,
    pub role: Role,
    pub generation: u64,
    pub direct_configuration: PathBuf,
    pub server_configuration: PathBuf,
}

#[derive(Debug, Serialize)]
pub struct PeerList {
    pub share: String,
    pub generation: u64,
    pub peers: Vec<PeerEntry>,
}

#[derive(Debug, Serialize)]
pub struct PeerEntry {
    pub peer: String,
    pub display_name: String,
    pub label: String,
    pub role: Role,
    pub local: bool,
    pub connected: Option<bool>,
    pub last_sync: Option<peer_status::LastSync>,
    pub last_pull: Option<peer_status::LastSync>,
}

#[derive(Debug, Deserialize, Serialize)]
struct LocalPeerNames {
    version: u8,
    names: BTreeMap<String, String>,
}

impl Default for LocalPeerNames {
    fn default() -> Self { Self { version: 1, names: BTreeMap::new() } }
}

fn private_share_root(configuration: &Path) -> Result<&Path> {
    let root = configuration.parent().context("missing share directory")?;
    if root.file_name().is_some_and(|name| name.to_string_lossy().parse::<u64>().is_ok())
        && root.parent().and_then(Path::file_name).is_some_and(|name| name == "generations") {
        return root.parent().and_then(Path::parent).context("missing share root");
    }
    Ok(root)
}

fn read_local_peer_names(root: &Path) -> Result<LocalPeerNames> {
    let path = root.join("peer-names.json");
    if !path.try_exists()? { return Ok(LocalPeerNames::default()); }
    let names: LocalPeerNames = serde_json::from_slice(&read_limited(&path, 512 * 1024)?)?;
    if names.version != 1 || names.names.len() > 1024 || names.names.iter().any(|(id, name)| {
        parse_hex::<32>(id).is_err() || name.is_empty() || name.chars().count() > 64
            || name.chars().any(char::is_control) || name.nfc().ne(name.chars())
    }) { bail!("invalid local peer names"); }
    Ok(names)
}

/// Change only this device's presentation name for a registered peer. Signed
/// membership, peer identity, credentials and other devices are untouched.
/// An empty name clears the local override.
pub fn set_local_peer_name(configuration: &Path, peer_id: &str, name: &str) -> Result<()> {
    let roster = host::read_sender_roster(configuration)
        .map_err(|error| anyhow::anyhow!("invalid peer roster: {error:?}"))?;
    let metadata: serde_json::Value = serde_json::from_slice(
        &read_limited(&configuration.parent().context("missing share directory")?
            .join("share.json"), 4096)?)?;
    if metadata["share"].as_str() != Some(hex(&roster.membership().share).as_str()) {
        bail!("share metadata mismatch");
    }
    let peer = parse_hex::<32>(peer_id)?;
    if !roster.membership().members.contains(&peer) { bail!("peer is not registered"); }
    let name: String = name.nfc().collect();
    if !name.is_empty() && (name.trim().is_empty() || name.chars().count() > 64
        || name.chars().any(char::is_control)) { bail!("invalid display name"); }
    let root = private_share_root(configuration)?;
    let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .open(root.join(".peer-names.lock"))?;
    lock.lock()?;
    let mut names = read_local_peer_names(root)?;
    let id = hex(&peer);
    if name.is_empty() { names.names.remove(&id); }
    else { names.names.insert(id, name); }
    let bytes = serde_json::to_vec_pretty(&names)?;
    let mut temporary = tempfile::NamedTempFile::new_in(root)?;
    temporary.write_all(&bytes)?;
    temporary.as_file().sync_all()?;
    temporary.persist(root.join("peer-names.json"))?;
    Ok(())
}

/// Read the current generation's roster for either GUI. The supplied path is
/// the private server.json of this device; names are presentation metadata.
pub fn list_peers(configuration: &Path) -> Result<PeerList> {
    let roster = host::read_sender_roster(configuration)
        .map_err(|error| anyhow::anyhow!("invalid peer roster: {error:?}"))?;
    let root = configuration.parent().context("missing share directory")?;
    let metadata: serde_json::Value = serde_json::from_slice(
        &read_limited(&root.join("share.json"), 4096)?)?;
    let config: serde_json::Value = serde_json::from_slice(
        &read_limited(configuration, 256 * 1024)?)?;
    let local = metadata["peer"].as_str().context("missing local peer")?;
    if metadata["share"] != config["share"]
        || !roster.membership().members.contains(&parse_hex::<32>(local)?) {
        bail!("local peer metadata differs from roster");
    }
    let names = config["member_names"].as_object();
    let aliases = read_local_peer_names(private_share_root(configuration)?)?;
    let own_name = metadata["display_name"].as_str().context("missing local name")?;
    let mut entries = Vec::new();
    for (peer, role) in roster.roles() {
        let id = hex(peer);
        let name = if let Some(alias) = aliases.names.get(&id) { Some(alias.as_str()) }
            else if id == local { Some(own_name) }
            else { names.and_then(|entries| entries.get(&id)).and_then(|value| value.as_str()) };
        let name = name.filter(|name| !name.is_empty() && name.chars().count() <= 64
            && !name.chars().any(char::is_control)
            && name.nfc().eq(name.chars())).unwrap_or("");
        entries.push((id, name.to_owned(), *role));
    }
    let mut peers = Vec::new();
    for (id, name, role) in &entries {
        let duplicate = !name.is_empty() && entries.iter().any(|(other_id, other_name, _)| {
            other_id != id && other_name == name
        });
        let label = if name.is_empty() { id[..12].to_owned() }
            else if duplicate { format!("{name} ({})", &id[..12]) }
            else { name.to_owned() };
        let observation = if id == local { peer_status::Observation {
            connected: None, last_sync: None, last_pull: None,
        } } else { peer_status::observe(configuration, parse_hex::<32>(id)?) };
        peers.push(PeerEntry { peer: id.clone(), display_name: name.to_owned(),
            label, role: *role, local: id == local,
            connected: observation.connected, last_sync: observation.last_sync,
            last_pull: observation.last_pull });
    }
    Ok(PeerList { share: hex(&roster.membership().share),
        generation: roster.membership().generation, peers })
}

fn available_loopback_addresses() -> Result<(SocketAddr, SocketAddr)> {
    let bridge = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let own = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addresses = (bridge.local_addr()?, own.local_addr()?);
    drop((bridge, own));
    Ok(addresses)
}

fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = OpenOptions::new().read(true).open(path)?;
    if !file.metadata()?.is_file() { bail!("expected a regular package file"); }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit { bail!("package file exceeds size limit"); }
    Ok(bytes)
}

fn copy_limited(source: &Path, destination: &Path, limit: u64) -> Result<()> {
    let input = OpenOptions::new().read(true).open(source)?;
    if !input.metadata()?.is_file() { bail!("expected a regular package file"); }
    let mut output = OpenOptions::new().write(true).create_new(true).open(destination)?;
    let copied = io::copy(&mut input.take(limit + 1), &mut output)?;
    if copied > limit { bail!("package file exceeds size limit"); }
    output.sync_all()?;
    Ok(())
}

/// Assemble the joining device's own configuration from an authenticated,
/// verified package. The previous draft and any active share are preserved.
pub fn accept_join_package(draft: &Path, package: &Path, output: &Path) -> Result<JoinedShare> {
    let parent = fs::canonicalize(output.parent().context("joined share has no parent")?)?;
    let output = parent.join(output.file_name().context("joined share has no name")?);
    if output.try_exists()? { return reopen_accepted_join(draft, package, &output); }
    let temporary = tempfile::Builder::new().prefix(".p2psync-joined-").tempdir_in(&parent)?;
    let target = temporary.path();
    for name in ["ca.der", "manager-certificate.der", "previous-server.json",
        "next-server.json", "authority-public.bin", "registration.json", "package.json"] {
        copy_limited(&package.join(name), &target.join(name), 256 * 1024)?;
    }
    let migration = target.join("migration");
    fs::create_dir(&migration)?;
    for name in ["checkpoint.bin", "transition.bin"] {
        let limit = if name == "checkpoint.bin" { 128 * 1024 * 1024 } else { 48 * 1024 };
        copy_limited(&package.join("migration").join(name), &migration.join(name), limit)?;
    }
    let (checkpoint, _, _) = host::load_verified_generation_bundle(
        &target.join("previous-server.json"), &target.join("next-server.json"),
        &target.join("authority-public.bin"), &package.join("migration"))
        .map_err(|error| anyhow::anyhow!("verify received migration: {error:?}"))?;
    let source = BlobStore::open_existing(package.join("migration").join("files"))?;
    let destination = BlobStore::open(migration.join("files"))?;
    checkpoint.stage_contents(&source, &destination)
        .map_err(|error| anyhow::anyhow!("copy verified received contents: {error:?}"))?;
    let verified = verify_join_package(draft, target)?;
    let started: StartedJoin = serde_json::from_slice(&read_limited(&draft.join("join.json"), 4096)?)?;
    let manifest: JoinPackageManifest = serde_json::from_slice(
        &read_limited(&target.join("package.json"), 4096)?)?;
    let prepared: PreparedRegistration = serde_json::from_slice(
        &read_limited(&target.join("registration.json"), 16 * 1024)?)?;
    let next: serde_json::Value = serde_json::from_slice(
        &read_limited(&target.join("next-server.json"), 256 * 1024)?)?;
    write_new(&target.join("certificate.der"), &URL_SAFE_NO_PAD.decode(&prepared.certificate_der)?)?;
    for name in ["event-key.bin", "private-key.der", "join-request.bin"] {
        copy_limited(&draft.join(name), &target.join(name), 64 * 1024)?;
    }
    let (bridge_address, own_address) = available_loopback_addresses()?;
    let migration_ref = json!({
        "previous_server": "previous-server.json",
        "administrator_public_key": "authority-public.bin",
        "bundle": "migration",
    });
    let direct = json!({
        "share": verified.share, "generation": verified.generation,
        "members": next["members"],
        "member_names": next["member_names"],
        "address": bridge_address.to_string(), "server_name": "p2p-sync.local",
        "server_pin": manifest.manager_certificate_pin,
        "event_peer": manifest.manager_peer,
        "ca_der": "ca.der", "certificate_der": "certificate.der",
        "private_key_der": "private-key.der", "event_key": "event-key.bin",
        "migration": migration_ref,
    });
    write_new(&target.join("direct.json"), &serde_json::to_vec_pretty(&direct)?)?;
    let mut identities = next["client_identities"].as_object()
        .context("missing client identities")?.clone();
    identities.remove(&verified.device);
    identities.insert(started.manager_peer.clone(), started.manager_certificate_pin.clone().into());
    let pins: Vec<_> = identities.values().cloned().collect();
    let server = json!({
        "share": verified.share, "generation": verified.generation,
        "members": next["members"], "bind": own_address.to_string(),
        "member_names": next["member_names"],
        "client_pins": pins, "client_identities": identities,
        "ca_der": "ca.der", "certificate_der": "certificate.der",
        "private_key_der": "private-key.der", "event_key": "event-key.bin",
        "migration": migration_ref,
    });
    write_new(&target.join("server.json"), &serde_json::to_vec_pretty(&server)?)?;
    let rtc = json!({
        "signal_url": started.signal_url, "room": manifest.sync_room,
        "local_tcp": bridge_address.to_string(), "mode": "listen",
    });
    write_new(&target.join("rtc.json"), &serde_json::to_vec_pretty(&rtc)?)?;
    let metadata = json!({
        "version": 1, "share": verified.share, "peer": verified.device,
        "authority": started.authority, "display_name": started.display_name,
        "certificate_pin": prepared.certificate_pin,
    });
    write_new(&target.join("share.json"), &serde_json::to_vec_pretty(&metadata)?)?;
    fs::rename(target, &output)?;
    Ok(JoinedShare { share: verified.share, peer: verified.device,
        role: verified.role, generation: verified.generation,
        direct_configuration: output.join("direct.json"),
        server_configuration: output.join("server.json") })
}

/// Resume after acceptance was persisted but activation was not confirmed.
/// Check the signed package again and bind the private output to the same
/// draft, package, role and generation before returning its paths.
fn reopen_accepted_join(draft: &Path, package: &Path, output: &Path) -> Result<JoinedShare> {
    let verified = verify_join_package(draft, output)?;
    let incoming = verify_join_package(draft, package)?;
    if verified.share != incoming.share || verified.device != incoming.device
        || verified.generation != incoming.generation || verified.role != incoming.role
        || read_limited(&output.join("package.json"), 4096)?
            != read_limited(&package.join("package.json"), 4096)?
        || read_limited(&output.join("migration/transition.bin"), 48 * 1024)?
            != read_limited(&package.join("migration/transition.bin"), 48 * 1024)? {
        bail!("accepted join differs from received package");
    }
    for name in ["event-key.bin", "private-key.der", "join-request.bin"] {
        if read_limited(&output.join(name), 64 * 1024)? != read_limited(&draft.join(name), 64 * 1024)? {
            bail!("accepted join differs from local draft");
        }
    }
    let started: StartedJoin = serde_json::from_slice(&read_limited(&draft.join("join.json"), 4096)?)?;
    let prepared: PreparedRegistration = serde_json::from_slice(
        &read_limited(&output.join("registration.json"), 16 * 1024)?)?;
    let server: serde_json::Value = serde_json::from_slice(
        &read_limited(&output.join("server.json"), 256 * 1024)?)?;
    let direct: serde_json::Value = serde_json::from_slice(
        &read_limited(&output.join("direct.json"), 256 * 1024)?)?;
    let rtc: serde_json::Value = serde_json::from_slice(
        &read_limited(&output.join("rtc.json"), 4096)?)?;
    let next: serde_json::Value = serde_json::from_slice(
        &read_limited(&output.join("next-server.json"), 256 * 1024)?)?;
    let manifest: JoinPackageManifest = serde_json::from_slice(
        &read_limited(&output.join("package.json"), 4096)?)?;
    if server["share"] != verified.share || direct["share"] != verified.share
        || server["generation"] != verified.generation
        || direct["generation"] != verified.generation
        || server["members"] != next["members"] || direct["members"] != next["members"]
        || server["member_names"] != next["member_names"]
        || direct["member_names"] != next["member_names"]
        || direct["server_pin"] != started.manager_certificate_pin
        || direct["event_peer"] != started.manager_peer
        || rtc["signal_url"] != started.signal_url || rtc["room"] != manifest.sync_room
        || read_limited(&output.join("certificate.der"), 64 * 1024)?
            != URL_SAFE_NO_PAD.decode(&prepared.certificate_der)? {
        bail!("accepted join configuration differs from signed package");
    }
    Ok(JoinedShare { share: verified.share, peer: verified.device,
        role: verified.role, generation: verified.generation,
        direct_configuration: output.join("direct.json"),
        server_configuration: output.join("server.json") })
}

/// Verify all authority, device, TLS and migration bindings before a joining
/// device changes any active configuration or local synchronization state.
pub fn verify_join_package(draft: &Path, package: &Path) -> Result<VerifiedJoinPackage> {
    let started: StartedJoin = serde_json::from_slice(&read_limited(&draft.join("join.json"), 4096)?)?;
    let authority = parse_hex::<32>(&started.authority)?;
    let share = parse_hex::<16>(&started.share)?;
    let request_wire = read_limited(&draft.join("join-request.bin"), 8192)?;
    let (request, invitation) = JoinRequest::verify(&request_wire, authority, share,
        started.invitation_generation, 0)
        .map_err(|error| anyhow::anyhow!("invalid local join request: {error:?}"))?;
    let local_seed: [u8; 32] = read_limited(&draft.join("event-key.bin"), 32)?.try_into()
        .map_err(|_| anyhow::anyhow!("invalid local event key"))?;
    if SigningKey::from_bytes(&local_seed).verifying_key().to_bytes() != request.device
        || started.peer != hex(&request.device) || started.manager_peer != hex(&invitation.manager_peer)
        || started.manager_certificate_pin != hex(&invitation.manager_certificate_pin)
        || started.signal_url != invitation.signal_url || started.room != invitation.signaling_room()
        || started.role != invitation.role || started.share != hex(&invitation.share)
    { bail!("join draft does not match signed invitation"); }
    let manifest: JoinPackageManifest = serde_json::from_slice(
        &read_limited(&package.join("package.json"), 4096)?)?;
    let expected_generation = invitation.generation.checked_add(1).context("generation overflow")?;
    if manifest.share != started.share || manifest.device != started.peer
        || manifest.generation != expected_generation
        || manifest.manager_peer != started.manager_peer
        || manifest.manager_certificate_pin != started.manager_certificate_pin
        || manifest.signal_url != started.signal_url
        || manifest.sync_room != synchronization_room(invitation.share, invitation.authority)
        || read_limited(&package.join("authority-public.bin"), 32)? != authority
    { bail!("join package does not match invitation"); }
    let prepared: PreparedRegistration = serde_json::from_slice(
        &read_limited(&package.join("registration.json"), 16 * 1024)?)?;
    let certificate_der = URL_SAFE_NO_PAD.decode(&prepared.certificate_der)?;
    let certificate_pin = parse_hex::<32>(&prepared.certificate_pin)?;
    if prepared.device != started.peer
        || prepared.request_digest != hex(&crate::sha256(&request_wire))
        || (!prepared.display_name.is_empty() && prepared.display_name != request.display_name)
        || crate::sha256(&certificate_der) != certificate_pin
    { bail!("registration does not match local request"); }
    let now = u64::try_from(OffsetDateTime::now_utc().unix_timestamp())?;
    let admission = Admission::verify(&URL_SAFE_NO_PAD.decode(&prepared.admission_wire)?,
        authority, share, expected_generation, request.device, certificate_pin, now)
        .map_err(|error| anyhow::anyhow!("invalid admission: {error:?}"))?;
    if admission.invitation != invitation { bail!("admission uses a different invitation"); }
    let ca_der = read_limited(&package.join("ca.der"), 64 * 1024)?;
    let manager_der = read_limited(&package.join("manager-certificate.der"), 64 * 1024)?;
    if crate::sha256(&manager_der) != invitation.manager_certificate_pin {
        bail!("manager certificate pin mismatch");
    }
    let (ca_rest, ca) = x509_parser::parse_x509_certificate(&ca_der)
        .map_err(|_| anyhow::anyhow!("invalid CA certificate"))?;
    let (manager_rest, manager) = x509_parser::parse_x509_certificate(&manager_der)
        .map_err(|_| anyhow::anyhow!("invalid manager certificate"))?;
    let (device_rest, device) = x509_parser::parse_x509_certificate(&certificate_der)
        .map_err(|_| anyhow::anyhow!("invalid device certificate"))?;
    let now_time = OffsetDateTime::now_utc();
    if !ca_rest.is_empty() || !manager_rest.is_empty() || !device_rest.is_empty()
        || !ca.is_ca() || manager.is_ca() || device.is_ca()
        || ca.verify_signature(None).is_err()
        || manager.verify_signature(Some(ca.public_key())).is_err()
        || device.verify_signature(Some(ca.public_key())).is_err()
        || [&ca, &manager, &device].iter().any(|certificate| {
            certificate.validity().not_before.to_datetime() > now_time
                || certificate.validity().not_after.to_datetime() <= now_time
        })
        || admission.expires_at > u64::try_from(device.validity().not_after.timestamp())?
    { bail!("certificate chain or validity is invalid"); }
    let local_tls_key = KeyPair::try_from(read_limited(&draft.join("private-key.der"), 64 * 1024)?)?;
    if local_tls_key.public_key_raw() != device.public_key().subject_public_key.data.as_ref() {
        bail!("device certificate does not match local TLS key");
    }
    let next: serde_json::Value = serde_json::from_slice(
        &read_limited(&package.join("next-server.json"), 256 * 1024)?)?;
    let expected_role = match invitation.role { Role::Reader => "reader", Role::Writer => "writer" };
    if next["share"] != started.share || next["generation"] != expected_generation
        || next["members"][&started.peer] != expected_role
        || next["members"][&started.manager_peer] != "writer"
        || next["client_identities"][&started.peer] != prepared.certificate_pin
    { bail!("next-generation roster does not match admission"); }
    let count = host::verify_generation_bundle(&package.join("previous-server.json"),
        &package.join("next-server.json"), &package.join("authority-public.bin"),
        &package.join("migration"))
        .map_err(|error| anyhow::anyhow!("invalid signed migration: {error:?}"))?;
    Ok(VerifiedJoinPackage { share: started.share, device: started.peer,
        generation: expected_generation, role: invitation.role, checkpoint_files: count })
}

/// Export only the public registration material and signed migration bundle.
/// The result remains in the manager's private storage until transported over
/// an authenticated channel; private signing and TLS keys are never copied.
pub fn export_join_package(configuration: &Path, state_root: &Path, room: &str)
    -> Result<PathBuf>
{
    let staged = stage_join_generation(configuration, state_root, room)?;
    if !staged_join_is_current(configuration, state_root, room)? {
        bail!("share changed after the join checkpoint was staged");
    }
    let current_root = configuration.parent().context("server configuration has no parent")?;
    let next_root = staged.configuration.parent().context("staged configuration has no parent")?;
    let package_root = current_root.join("join-packages");
    fs::create_dir_all(&package_root)?;
    let output = package_root.join(room);
    let metadata: serde_json::Value = serde_json::from_slice(&fs::read(current_root.join("share.json"))?)?;
    let rtc: serde_json::Value = serde_json::from_slice(&fs::read(current_root.join("rtc.json"))?)?;
    let registration = fs::read(current_root.join("invitations")
        .join(format!("{room}.prepared.json")))?;
    let prepared: PreparedRegistration = serde_json::from_slice(&registration)?;
    if prepared.device != staged.device { bail!("staged device mismatch"); }
    let manifest = JoinPackageManifest {
        share: metadata["share"].as_str().context("missing share ID")?.to_owned(),
        generation: staged.generation,
        device: staged.device,
        manager_peer: metadata["peer"].as_str().context("missing manager peer")?.to_owned(),
        manager_certificate_pin: metadata["certificate_pin"].as_str()
            .context("missing manager certificate pin")?.to_owned(),
        signal_url: rtc["signal_url"].as_str().context("missing signaling URL")?.to_owned(),
        sync_room: rtc["room"].as_str().context("missing sync room")?.to_owned(),
    };
    if output.try_exists()? {
        let existing: JoinPackageManifest = serde_json::from_slice(
            &read_limited(&output.join("package.json"), 4096)?)?;
        if existing != manifest ||
            read_limited(&output.join("registration.json"), 16 * 1024)? != registration {
            bail!("existing join package belongs to another registration");
        }
        host::verify_generation_bundle(&output.join("previous-server.json"),
            &output.join("next-server.json"), &output.join("authority-public.bin"),
            &output.join("migration"))
            .map_err(|error| anyhow::anyhow!("verify existing join package: {error:?}"))?;
        return Ok(output);
    }
    let temporary = tempfile::Builder::new().prefix(".p2psync-package-")
        .tempdir_in(&package_root)?;
    let target = temporary.path();
    let migration = target.join("migration");
    fs::create_dir(&migration)?;
    for (from, to) in [
        (current_root.join("ca.der"), "ca.der"),
        (current_root.join("certificate.der"), "manager-certificate.der"),
        (next_root.join("previous-server.json"), "previous-server.json"),
        (next_root.join("server.json"), "next-server.json"),
        (next_root.join("authority-public.bin"), "authority-public.bin"),
        (next_root.join("migration").join("checkpoint.bin"), "migration/checkpoint.bin"),
        (next_root.join("migration").join("transition.bin"), "migration/transition.bin"),
    ] {
        write_new(&target.join(to), &fs::read(from)?)?;
    }
    write_new(&target.join("registration.json"), &registration)?;
    write_new(&target.join("package.json"), &serde_json::to_vec_pretty(&manifest)?)?;
    let (checkpoint, _, _) = host::load_verified_generation_bundle(
        &next_root.join("previous-server.json"), &staged.configuration,
        &next_root.join("authority-public.bin"), &next_root.join("migration"))
        .map_err(|error| anyhow::anyhow!("verify source migration: {error:?}"))?;
    let source = BlobStore::open_existing(next_root.join("migration").join("files"))?;
    let destination = BlobStore::open(migration.join("files"))?;
    checkpoint.stage_contents(&source, &destination)
        .map_err(|error| anyhow::anyhow!("copy verified migration contents: {error:?}"))?;
    host::verify_generation_bundle(&target.join("previous-server.json"),
        &target.join("next-server.json"), &target.join("authority-public.bin"),
        &migration).map_err(|error| anyhow::anyhow!("verify exported package: {error:?}"))?;
    fs::rename(target, &output)?;
    Ok(output)
}

#[derive(Deserialize, Serialize)]
struct StagedJoinManifest {
    room: String,
    request_digest: String,
    device: String,
    generation: u64,
}

/// Stage a signed generation that adds the prepared device. This does not
/// activate the next generation or alter source files; opening the current
/// sender can perform its normal state maintenance.
pub fn stage_join_generation(configuration: &Path, state_root: &Path, room: &str)
    -> Result<StagedJoinGeneration>
{
    if room.len() != 32 || !room.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid invitation room");
    }
    let root = configuration.parent().context("server configuration has no parent")?;
    let base = if root.file_name().is_some_and(|name| name.to_string_lossy().parse::<u64>().is_ok())
        && root.parent().and_then(Path::file_name).is_some_and(|name| name == "generations") {
        root.parent().and_then(Path::parent).context("missing share root")?
    } else { root };
    let generations = base.join("generations");
    fs::create_dir_all(&generations)?;
    let lock = OpenOptions::new().read(true).write(true).create(true)
        .truncate(false).open(base.join(".generation-stage.lock"))?;
    lock.lock()?;
    let old_bytes = fs::read(configuration)?;
    let mut next: serde_json::Value = serde_json::from_slice(&old_bytes)?;
    let generation = next["generation"].as_u64().context("invalid share generation")?
        .checked_add(1).context("generation overflow")?;
    let output = generations.join(generation.to_string());
    let prepared: PreparedRegistration = serde_json::from_slice(
        &fs::read(root.join("invitations").join(format!("{room}.prepared.json")))?)?;
    let record: InvitationRecord = serde_json::from_slice(
        &fs::read(root.join("invitations").join(format!("{room}.json")))?)?;
    let share_text = next["share"].as_str().context("missing share ID")?.to_owned();
    let metadata: serde_json::Value = serde_json::from_slice(&fs::read(root.join("share.json"))?)?;
    if metadata["share"].as_str() != Some(&share_text) { bail!("share metadata mismatch"); }
    let share = parse_hex::<16>(&share_text)?;
    let authority = parse_hex::<32>(metadata["authority"].as_str().context("missing authority")?)?;
    let device = parse_hex::<32>(&prepared.device)?;
    let pin = parse_hex::<32>(&prepared.certificate_pin)?;
    let admission = Admission::verify(&URL_SAFE_NO_PAD.decode(&prepared.admission_wire)?,
        authority, share, generation, device, pin,
        u64::try_from(OffsetDateTime::now_utc().unix_timestamp())?)
        .map_err(|error| anyhow::anyhow!("invalid prepared admission: {error:?}"))?;
    let authority_seed: [u8; 32] = fs::read(root.join("authority-key.bin"))?.try_into()
        .map_err(|_| anyhow::anyhow!("invalid authority key"))?;
    let authority_key = SigningKey::from_bytes(&authority_seed);
    if authority_key.verifying_key().to_bytes() != authority { bail!("authority key mismatch"); }
    let original_key = admission.invitation.sign_key(&authority_key)
        .map_err(|error| anyhow::anyhow!("invalid registered invitation: {error:?}"))?;
    if record.share != share_text || record.generation != generation - 1
        || record.role != admission.invitation.role
        || admission.invitation.manager_peer != parse_hex::<32>(metadata["peer"].as_str()
            .context("missing manager peer")?)?
        || admission.invitation.manager_certificate_pin != parse_hex::<32>(
            metadata["certificate_pin"].as_str().context("missing manager pin")?)?
        || record.expires_at != admission.invitation.expires_at
        || admission.invitation.signaling_room() != room
        || record.key_digest != hex(&crate::sha256(original_key.as_bytes()))
        || prepared.certificate_pin != hex(&crate::sha256(&URL_SAFE_NO_PAD.decode(&prepared.certificate_der)?))
    { bail!("prepared registration does not match share"); }
    if output.try_exists()? {
        let manifest: StagedJoinManifest = serde_json::from_slice(
            &fs::read(output.join("stage-join.json"))?)?;
        let staged_config: serde_json::Value = serde_json::from_slice(
            &fs::read(output.join("server.json"))?)?;
        if manifest.room != room || manifest.request_digest != prepared.request_digest
            || manifest.device != prepared.device || manifest.generation != generation
            || staged_config["generation"] != generation
            || staged_config["members"][&prepared.device] != match record.role {
                Role::Reader => "reader", Role::Writer => "writer",
            }
            || staged_config["client_identities"][&prepared.device] != prepared.certificate_pin
        { bail!("next generation belongs to another registration"); }
        let count = host::verify_generation_bundle(&output.join("previous-server.json"),
            &output.join("server.json"), &output.join("authority-public.bin"),
            &output.join("migration"))
            .map_err(|error| anyhow::anyhow!("verify staged generation: {error:?}"))?;
        return Ok(StagedJoinGeneration { configuration: output.join("server.json"),
            generation, device: prepared.device, checkpoint_files: count });
    }
    let members = next["members"].as_object_mut().context("invalid member roster")?;
    if members.contains_key(&prepared.device) || members.len() >= 1024 {
        bail!("device already registered or member limit reached");
    }
    members.insert(prepared.device.clone(), match record.role {
        Role::Reader => "reader", Role::Writer => "writer",
    }.into());
    let names = next.as_object_mut().context("invalid next configuration")?
        .entry("member_names").or_insert_with(|| json!({}));
    let names = names.as_object_mut().context("invalid member names")?;
    let manager_peer = metadata["peer"].as_str().context("missing manager peer")?;
    let manager_name = metadata["display_name"].as_str().context("missing manager name")?;
    names.entry(manager_peer).or_insert_with(|| manager_name.into());
    if !prepared.display_name.is_empty() {
        names.insert(prepared.device.clone(), prepared.display_name.clone().into());
    }
    let pins = next["client_pins"].as_array_mut().context("invalid client pins")?;
    if pins.iter().any(|existing| existing.as_str() == Some(prepared.certificate_pin.as_str())) {
        bail!("certificate already registered");
    }
    pins.push(prepared.certificate_pin.clone().into());
    let identities = next["client_identities"].as_object_mut().context("invalid client identities")?;
    if identities.contains_key(&prepared.device) { bail!("device already registered"); }
    identities.insert(prepared.device.clone(), prepared.certificate_pin.clone().into());
    next["generation"] = generation.into();
    next["migration"] = json!({
        "previous_server": "previous-server.json",
        "administrator_public_key": "authority-public.bin",
        "bundle": "migration",
    });
    let stage = tempfile::Builder::new().prefix(".p2psync-generation-")
        .tempdir_in(&generations)?;
    let staged = stage.path();
    for name in ["ca.der", "ca-key.der", "certificate.der", "private-key.der",
        "event-key.bin", "authority-key.bin", "share.json", "rtc.json"] {
        write_new(&staged.join(name), &fs::read(root.join(name))?)?;
    }
    write_new(&staged.join("previous-server.json"), &old_bytes)?;
    write_new(&staged.join("authority-public.bin"), &authority)?;
    write_new(&staged.join("stage-join.json"), &serde_json::to_vec(
        &StagedJoinManifest { room: room.to_owned(), request_digest: prepared.request_digest.clone(),
            device: prepared.device.clone(), generation })?)?;
    let next_configuration = staged.join("server.json");
    write_new(&next_configuration, &serde_json::to_vec_pretty(&next)?)?;
    let mut sender = Sender::open(configuration, state_root)
        .map_err(|error| anyhow::anyhow!("open current generation: {error:?}"))?;
    let count = sender.prepare_generation(&next_configuration,
        &root.join("authority-key.bin"), &staged.join("migration"))
        .map_err(|error| anyhow::anyhow!("prepare next generation: {error:?}"))?;
    drop(sender);
    host::verify_generation_bundle(&staged.join("previous-server.json"),
        &next_configuration, &staged.join("authority-public.bin"),
        &staged.join("migration"))
        .map_err(|error| anyhow::anyhow!("verify next generation: {error:?}"))?;
    fs::rename(staged, &output)?;
    Ok(StagedJoinGeneration { configuration: output.join("server.json"),
        generation, device: prepared.device, checkpoint_files: count })
}

#[derive(Debug, Deserialize, Serialize)]
struct StagedRevocationManifest {
    removed_peer: String,
    generation: u64,
}

#[derive(Debug, Serialize)]
pub struct StagedPeerRevocation {
    pub configuration: PathBuf,
    pub generation: u64,
    pub removed_peer: String,
    pub checkpoint_files: usize,
}

/// Prepare a signed generation without one registered peer. This only creates
/// private staged files; the active generation remains unchanged until the
/// remaining peers have received and verified the same transition.
pub fn stage_peer_revocation(configuration: &Path, state_root: &Path, removed_peer: &str)
    -> Result<StagedPeerRevocation>
{
    let removed = parse_hex::<32>(removed_peer)?;
    let removed_peer = hex(&removed);
    let root = configuration.parent().context("server configuration has no parent")?;
    let base = if root.file_name().is_some_and(|name| name.to_string_lossy().parse::<u64>().is_ok())
        && root.parent().and_then(Path::file_name).is_some_and(|name| name == "generations") {
        root.parent().and_then(Path::parent).context("missing share root")?
    } else { root };
    let generations = base.join("generations");
    fs::create_dir_all(&generations)?;
    let lock = OpenOptions::new().read(true).write(true).create(true)
        .truncate(false).open(base.join(".generation-stage.lock"))?;
    lock.lock()?;
    let old_bytes = read_limited(configuration, 256 * 1024)?;
    let mut next: serde_json::Value = serde_json::from_slice(&old_bytes)?;
    let metadata: serde_json::Value = serde_json::from_slice(&read_limited(&root.join("share.json"), 4096)?)?;
    let manager = metadata["peer"].as_str().context("missing local peer")?;
    if removed_peer == manager { bail!("manager cannot remove itself"); }
    if next["share"] != metadata["share"] { bail!("share metadata mismatch"); }
    let generation = next["generation"].as_u64().context("invalid share generation")?
        .checked_add(1).context("generation overflow")?;
    let members = next["members"].as_object_mut().context("invalid member roster")?;
    if members.remove(&removed_peer).is_none() { bail!("peer is not registered"); }
    let identities = next["client_identities"].as_object_mut()
        .context("invalid client identities")?;
    let pin = identities.remove(&removed_peer).context("missing peer certificate pin")?;
    let pin = pin.as_str().context("invalid peer certificate pin")?;
    let pins = next["client_pins"].as_array_mut().context("invalid client pins")?;
    let before = pins.len();
    pins.retain(|entry| entry.as_str() != Some(pin));
    if before - pins.len() != 1 { bail!("peer certificate pin is not unique"); }
    if let Some(names) = next["member_names"].as_object_mut() {
        names.remove(&removed_peer);
    }
    next["generation"] = generation.into();
    next["migration"] = json!({
        "previous_server": "previous-server.json",
        "administrator_public_key": "authority-public.bin",
        "bundle": "migration",
    });
    let next_bytes = serde_json::to_vec_pretty(&next)?;
    let authority_seed: [u8; 32] = fs::read(root.join("authority-key.bin"))?.try_into()
        .map_err(|_| anyhow::anyhow!("invalid authority key"))?;
    let authority = SigningKey::from_bytes(&authority_seed).verifying_key().to_bytes();
    if metadata["authority"].as_str() != Some(hex(&authority).as_str()) {
        bail!("authority key mismatch");
    }
    let output = generations.join(generation.to_string());
    if output.try_exists()? {
        let manifest: StagedRevocationManifest = serde_json::from_slice(
            &read_limited(&output.join("stage-revoke.json"), 4096)?)?;
        if manifest.removed_peer != removed_peer || manifest.generation != generation
            || read_limited(&output.join("previous-server.json"), 256 * 1024)? != old_bytes
            || read_limited(&output.join("server.json"), 256 * 1024)? != next_bytes {
            bail!("next generation belongs to a different change");
        }
        let count = host::verify_generation_bundle(&output.join("previous-server.json"),
            &output.join("server.json"), &output.join("authority-public.bin"),
            &output.join("migration"))
            .map_err(|error| anyhow::anyhow!("invalid staged revocation: {error:?}"))?;
        let mut sender = Sender::open(configuration, state_root)
            .map_err(|error| anyhow::anyhow!("open current generation: {error:?}"))?;
        if !sender.staged_generation_is_current(&output.join("migration/checkpoint.bin"))
            .map_err(|error| anyhow::anyhow!("check current generation: {error:?}"))? {
            bail!("current generation changed after revocation staging");
        }
        return Ok(StagedPeerRevocation { configuration: output.join("server.json"),
            generation, removed_peer, checkpoint_files: count });
    }
    let stage = tempfile::Builder::new().prefix(".p2psync-revocation-")
        .tempdir_in(&generations)?;
    let staged = stage.path();
    for name in ["ca.der", "ca-key.der", "certificate.der", "private-key.der",
        "event-key.bin", "authority-key.bin", "share.json", "rtc.json"] {
        write_new(&staged.join(name), &fs::read(root.join(name))?)?;
    }
    write_new(&staged.join("previous-server.json"), &old_bytes)?;
    write_new(&staged.join("authority-public.bin"), &authority)?;
    write_new(&staged.join("stage-revoke.json"), &serde_json::to_vec(
        &StagedRevocationManifest { removed_peer: removed_peer.clone(), generation })?)?;
    let next_configuration = staged.join("server.json");
    write_new(&next_configuration, &next_bytes)?;
    let mut sender = Sender::open(configuration, state_root)
        .map_err(|error| anyhow::anyhow!("open current generation: {error:?}"))?;
    let count = sender.prepare_generation(&next_configuration,
        &root.join("authority-key.bin"), &staged.join("migration"))
        .map_err(|error| anyhow::anyhow!("prepare revoked generation: {error:?}"))?;
    drop(sender);
    host::verify_generation_bundle(&staged.join("previous-server.json"),
        &next_configuration, &staged.join("authority-public.bin"),
        &staged.join("migration"))
        .map_err(|error| anyhow::anyhow!("verify revoked generation: {error:?}"))?;
    fs::rename(staged, &output)?;
    Ok(StagedPeerRevocation { configuration: output.join("server.json"),
        generation, removed_peer, checkpoint_files: count })
}

/// Export the staged removal for delivery only to retained peers. No private
/// signing key or removed peer's new credentials are included.
pub fn export_revocation_package(configuration: &Path, state_root: &Path,
    removed_peer: &str) -> Result<PathBuf> {
    let staged = stage_peer_revocation(configuration, state_root, removed_peer)?;
    let current_root = configuration.parent().context("missing manager share directory")?;
    let next_root = staged.configuration.parent().context("missing staged directory")?;
    let metadata: serde_json::Value = serde_json::from_slice(
        &read_limited(&current_root.join("share.json"), 4096)?)?;
    let rtc: serde_json::Value = serde_json::from_slice(
        &read_limited(&current_root.join("rtc.json"), 4096)?)?;
    let manifest = RevocationPackageManifest {
        share: metadata["share"].as_str().context("missing share ID")?.to_owned(),
        generation: staged.generation,
        removed_peer: staged.removed_peer.clone(),
        manager_peer: metadata["peer"].as_str().context("missing manager peer")?.to_owned(),
        manager_certificate_pin: metadata["certificate_pin"].as_str()
            .context("missing manager certificate pin")?.to_owned(),
        signal_url: rtc["signal_url"].as_str().context("missing signal URL")?.to_owned(),
        sync_room: rtc["room"].as_str().context("missing sync room")?.to_owned(),
    };
    let revocation = read_limited(&next_root.join("stage-revoke.json"), 4096)?;
    let package_root = current_root.join("revocation-packages");
    fs::create_dir_all(&package_root)?;
    let output = package_root.join(&staged.removed_peer);
    if output.try_exists()? {
        let existing: RevocationPackageManifest = serde_json::from_slice(
            &read_limited(&output.join("package.json"), 4096)?)?;
        if existing != manifest
            || read_limited(&output.join("revocation.json"), 4096)? != revocation
            || read_limited(&output.join("next-server.json"), 256 * 1024)?
                != read_limited(&staged.configuration, 256 * 1024)?
            || read_limited(&output.join("migration/transition.bin"), 48 * 1024)?
                != read_limited(&next_root.join("migration/transition.bin"), 48 * 1024)? {
            bail!("saved revocation package differs from the staged change");
        }
        host::verify_generation_bundle(&output.join("previous-server.json"),
            &output.join("next-server.json"), &output.join("authority-public.bin"),
            &output.join("migration"))
            .map_err(|error| anyhow::anyhow!("invalid saved revocation package: {error:?}"))?;
        return Ok(output);
    }
    let temporary = tempfile::Builder::new().prefix(".p2psync-revocation-package-")
        .tempdir_in(&package_root)?;
    let target = temporary.path();
    let migration = target.join("migration");
    fs::create_dir(&migration)?;
    for (from, to) in [
        (current_root.join("ca.der"), "ca.der"),
        (current_root.join("certificate.der"), "manager-certificate.der"),
        (next_root.join("previous-server.json"), "previous-server.json"),
        (next_root.join("server.json"), "next-server.json"),
        (next_root.join("authority-public.bin"), "authority-public.bin"),
        (next_root.join("migration/checkpoint.bin"), "migration/checkpoint.bin"),
        (next_root.join("migration/transition.bin"), "migration/transition.bin"),
    ] {
        write_new(&target.join(to), &fs::read(from)?)?;
    }
    write_new(&target.join("package.json"), &serde_json::to_vec_pretty(&manifest)?)?;
    write_new(&target.join("revocation.json"), &revocation)?;
    let (checkpoint, _, _) = host::load_verified_generation_bundle(
        &next_root.join("previous-server.json"), &staged.configuration,
        &next_root.join("authority-public.bin"), &next_root.join("migration"))
        .map_err(|error| anyhow::anyhow!("invalid source revocation: {error:?}"))?;
    let source = BlobStore::open_existing(next_root.join("migration/files"))?;
    let destination = BlobStore::open(migration.join("files"))?;
    checkpoint.stage_contents(&source, &destination)
        .map_err(|error| anyhow::anyhow!("copy revocation contents: {error:?}"))?;
    host::verify_generation_bundle(&target.join("previous-server.json"),
        &target.join("next-server.json"), &target.join("authority-public.bin"),
        &migration).map_err(|error| anyhow::anyhow!("invalid exported revocation: {error:?}"))?;
    fs::rename(target, &output)?;
    Ok(output)
}

fn revocation_delivery_requirements(configuration: &Path, state_root: &Path,
    removed_peer: &str) -> Result<(GenerationReceipt, Vec<String>)> {
    let package = export_revocation_package(configuration, state_root, removed_peer)?;
    let manifest: RevocationPackageManifest = serde_json::from_slice(
        &read_limited(&package.join("package.json"), 4096)?)?;
    let roster = host::read_sender_roster(configuration)
        .map_err(|error| anyhow::anyhow!("invalid active roster: {error:?}"))?;
    let root = configuration.parent().context("missing manager share directory")?;
    let metadata: serde_json::Value = serde_json::from_slice(
        &read_limited(&root.join("share.json"), 4096)?)?;
    let manager = parse_hex::<32>(metadata["peer"].as_str().context("missing manager peer")?)?;
    let removed = parse_hex::<32>(&manifest.removed_peer)?;
    if !roster.membership().members.contains(&manager)
        || !roster.membership().members.contains(&removed)
        || manager == removed
        || roster.membership().generation.checked_add(1) != Some(manifest.generation) {
        bail!("invalid revocation delivery roster");
    }
    let mut required: Vec<_> = roster.membership().members.iter()
        .filter(|peer| **peer != manager && **peer != removed)
        .map(|peer| hex(peer)).collect();
    required.sort();
    let mut material = b"p2p-file-sync/revocation-delivery-config/v1\0".to_vec();
    for (name, limit) in [("next-server.json", 256 * 1024),
        ("revocation.json", 4096), ("package.json", 4096)] {
        let bytes = read_limited(&package.join(name), limit)?;
        material.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        material.extend_from_slice(&bytes);
    }
    let receipt = GenerationReceipt {
        room: manifest.removed_peer,
        generation: manifest.generation,
        transition_digest: hex(&crate::sha256(&read_limited(
            &package.join("migration/transition.bin"), 48 * 1024)?)),
        configuration_digest: hex(&crate::sha256(&material)),
        peer: String::new(),
    };
    Ok((receipt, required))
}

pub fn record_revocation_delivery_receipt(configuration: &Path, state_root: &Path,
    removed_peer: &str, peer: &str) -> Result<()> {
    let (mut receipt, required) = revocation_delivery_requirements(
        configuration, state_root, removed_peer)?;
    if !required.iter().any(|member| member == peer) {
        bail!("peer is not retained by this revocation");
    }
    receipt.peer = peer.to_owned();
    let root = configuration.parent().context("missing manager directory")?;
    let directory = root.join("revocation-receipts").join(&receipt.room);
    fs::create_dir_all(&directory)?;
    let path = directory.join(format!("{peer}.json"));
    let mut staged = tempfile::NamedTempFile::new_in(&directory)?;
    staged.write_all(&serde_json::to_vec(&receipt)?)?;
    staged.as_file().sync_all()?;
    match staged.persist_noclobber(&path) {
        Ok(_) => {
            #[cfg(unix)]
            fs::File::open(&directory)?.sync_all()?;
        }
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            let existing: GenerationReceipt = serde_json::from_slice(
                &read_limited(&path, 4096)?)?;
            if existing != receipt { bail!("revocation receipt belongs to another change"); }
        }
        Err(error) => return Err(error.error.into()),
    }
    Ok(())
}

pub fn revocation_readiness(configuration: &Path, state_root: &Path,
    removed_peer: &str) -> Result<JoinReadiness> {
    let (template, required) = revocation_delivery_requirements(
        configuration, state_root, removed_peer)?;
    let root = configuration.parent().context("missing manager directory")?;
    let mut received = Vec::new();
    let mut missing = Vec::new();
    for peer in &required {
        let path = root.join("revocation-receipts").join(&template.room)
            .join(format!("{peer}.json"));
        match read_limited(&path, 4096) {
            Ok(bytes) => {
                let record: GenerationReceipt = serde_json::from_slice(&bytes)?;
                if record != (GenerationReceipt { peer: peer.clone(), ..template.clone() }) {
                    bail!("revocation receipt does not match the staged change");
                }
                received.push(peer.clone());
            }
            Err(error) if error.downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::NotFound) =>
                    missing.push(peer.clone()),
            Err(error) => return Err(error),
        }
    }
    Ok(JoinReadiness { generation: template.generation,
        ready: missing.is_empty(), received, missing, existing: required })
}

/// Switch only after every retained remote device has staged the exact signed
/// removal. The caller stops local sender sessions before this operation.
pub fn activate_ready_peer_revocation(configuration: &Path, state_root: &Path,
    removed_peer: &str) -> Result<PathBuf> {
    if let Some(active) = recover_activated_peer_revocation(
        configuration, state_root, removed_peer)? {
        return Ok(active);
    }
    let readiness = revocation_readiness(configuration, state_root, removed_peer)?;
    if !readiness.ready { bail!("revocation is still waiting for retained peers"); }
    let staged = stage_peer_revocation(configuration, state_root, removed_peer)?;
    host::activate_verified_generation(configuration, &staged.configuration, state_root)
        .map_err(|error| anyhow::anyhow!("activate peer revocation: {error:?}"))?;
    Ok(staged.configuration)
}

fn recover_activated_peer_revocation(configuration: &Path, state_root: &Path,
    removed_peer: &str) -> Result<Option<PathBuf>> {
    let removed_peer = hex(&parse_hex::<32>(removed_peer)?);
    let current: serde_json::Value = serde_json::from_slice(
        &read_limited(configuration, 256 * 1024)?)?;
    let share = current["share"].as_str().context("missing share ID")?;
    let generation = current["generation"].as_u64().context("missing old generation")?
        .checked_add(1).context("generation overflow")?;
    let root = configuration.parent().context("missing manager directory")?;
    let base = if root.file_name().is_some_and(|name| name.to_string_lossy().parse::<u64>().is_ok())
        && root.parent().and_then(Path::file_name).is_some_and(|name| name == "generations") {
        root.parent().and_then(Path::parent).context("missing share root")?
    } else { root };
    let staged = base.join("generations").join(generation.to_string());
    let manifest_path = staged.join("stage-revoke.json");
    if !manifest_path.is_file() { return Ok(None); }
    let manifest: StagedRevocationManifest = serde_json::from_slice(
        &read_limited(&manifest_path, 4096)?)?;
    if manifest.removed_peer != removed_peer || manifest.generation != generation {
        bail!("staged revocation differs from requested peer");
    }
    let transition = read_limited(&staged.join("migration/transition.bin"), 48 * 1024)?;
    let mut expected = [0; 40];
    expected[..8].copy_from_slice(&generation.to_be_bytes());
    expected[8..].copy_from_slice(&crate::sha256(&transition));
    let marker = state_root.join(share.to_ascii_lowercase()).join("active-generation");
    let active = match read_limited(&marker, 40) {
        Ok(active) => active,
        Err(error) if error.downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::NotFound) => return Ok(None),
        Err(error) => return Err(error),
    };
    if active != expected { return Ok(None); }
    let next = staged.join("server.json");
    let next_config: serde_json::Value = serde_json::from_slice(&read_limited(&next, 256 * 1024)?)?;
    if !next_config["members"][&removed_peer].is_null() {
        bail!("activated revocation retains removed peer");
    }
    host::verify_generation_bundle(configuration, &next,
        &staged.join("authority-public.bin"), &staged.join("migration"))
        .map_err(|error| anyhow::anyhow!("invalid activated revocation: {error:?}"))?;
    drop(Sender::open(&next, state_root)
        .map_err(|error| anyhow::anyhow!("could not reopen active revocation: {error:?}"))?);
    Ok(Some(next))
}

pub fn prepare_registration(configuration: &Path, request_wire: &[u8])
    -> Result<PreparedRegistration>
{
    let now = u64::try_from(OffsetDateTime::now_utc().unix_timestamp())?;
    prepare_registration_at(configuration, request_wire, now)
}

/// Check the signed request's room before reserving an invitation for it.
/// The room is transport routing, not an authentication decision by itself.
pub fn invitation_room_for_request(configuration: &Path, request_wire: &[u8]) -> Result<String> {
    let root = configuration.parent().context("server configuration has no parent")?;
    let server: serde_json::Value = serde_json::from_slice(&read_limited(configuration, 256 * 1024)?)?;
    let metadata: serde_json::Value = serde_json::from_slice(&read_limited(&root.join("share.json"), 4096)?)?;
    let share = parse_hex::<16>(server["share"].as_str().context("missing share ID")?)?;
    let authority = parse_hex::<32>(metadata["authority"].as_str().context("missing authority")?)?;
    let generation = server["generation"].as_u64().context("missing generation")?;
    let (_, invitation) = JoinRequest::verify(request_wire, authority, share, generation, 0)
        .map_err(|error| anyhow::anyhow!("invalid join request: {error:?}"))?;
    Ok(invitation.signaling_room())
}

fn prepare_registration_at(configuration: &Path, request_wire: &[u8], now: u64)
    -> Result<PreparedRegistration>
{
    let root = configuration.parent().context("server configuration has no parent")?;
    let server: serde_json::Value = serde_json::from_slice(&fs::read(configuration)?)?;
    let metadata: serde_json::Value = serde_json::from_slice(&fs::read(root.join("share.json"))?)?;
    let share_text = server["share"].as_str().context("missing share ID")?;
    if metadata["share"].as_str() != Some(share_text) { bail!("share metadata mismatch"); }
    let share = parse_hex::<16>(share_text)?;
    let generation = server["generation"].as_u64().filter(|value| *value > 0)
        .context("invalid share generation")?;
    let admitted_generation = generation.checked_add(1).context("generation overflow")?;
    let authority = parse_hex::<32>(metadata["authority"].as_str().context("missing authority")?)?;
    let (request, invitation) = JoinRequest::verify(request_wire, authority, share, generation, 0)
        .map_err(|error| anyhow::anyhow!("invalid join request: {error:?}"))?;
    let room = invitation.signaling_room();
    let directory = root.join("invitations");
    let lock = OpenOptions::new().read(true).write(true).create(true)
        .truncate(false).open(directory.join(".registration.lock"))?;
    lock.lock()?;
    let record: InvitationRecord = serde_json::from_slice(
        &fs::read(directory.join(format!("{room}.json")))?)?;
    let key_text = format!("P2PSYNC1-{}", URL_SAFE_NO_PAD.encode(&request.invitation_wire));
    if record.share != share_text || record.generation != generation
        || record.role != invitation.role || record.expires_at != invitation.expires_at
        || record.key_digest != hex(&crate::sha256(key_text.as_bytes()))
    { bail!("invitation record does not match request"); }
    let request_digest = hex(&crate::sha256(request_wire));
    let prepared_path = directory.join(format!("{room}.prepared.json"));
    if prepared_path.try_exists()? {
        let prepared: PreparedRegistration = serde_json::from_slice(&fs::read(prepared_path)?)?;
        if prepared.device != hex(&request.device)
            || prepared.request_digest != request_digest
            || (!prepared.display_name.is_empty() && prepared.display_name != request.display_name)
            || prepared.certificate_pin != hex(&crate::sha256(
                &URL_SAFE_NO_PAD.decode(&prepared.certificate_der)?))
        { bail!("invitation already prepared for another request"); }
        Admission::verify(&URL_SAFE_NO_PAD.decode(&prepared.admission_wire)?,
            authority, share, admitted_generation, request.device,
            parse_hex::<32>(&prepared.certificate_pin)?, now)
            .map_err(|error| anyhow::anyhow!("invalid prepared admission: {error:?}"))?;
        return Ok(prepared);
    }
    if invitation.expires_at <= now { bail!("invitation expired before registration"); }
    let certificate = sign_join_csr(configuration, &request.csr_der)?;
    let seed: [u8; 32] = fs::read(root.join("authority-key.bin"))?.try_into()
        .map_err(|_| anyhow::anyhow!("invalid authority key"))?;
    let authority_key = SigningKey::from_bytes(&seed);
    if authority_key.verifying_key().to_bytes() != authority { bail!("authority key mismatch"); }
    let admission = Admission { invitation, admitted_generation, device: request.device,
        certificate_pin: parse_hex::<32>(&certificate.pin)?, issued_at: now,
        expires_at: certificate.expires_at };
    let admission_wire = admission.sign(&authority_key)
        .map_err(|error| anyhow::anyhow!("could not sign admission: {error:?}"))?;
    let prepared = PreparedRegistration {
        device: hex(&request.device), request_digest,
        display_name: request.display_name,
        certificate_der: URL_SAFE_NO_PAD.encode(&certificate.der),
        certificate_pin: certificate.pin,
        admission_wire: URL_SAFE_NO_PAD.encode(admission_wire),
    };
    write_new(&prepared_path, &serde_json::to_vec(&prepared)?)?;
    Ok(prepared)
}

pub(crate) fn parse_hex<const N: usize>(value: &str) -> Result<[u8; N]> {
    if value.len() != N * 2 { bail!("invalid share metadata"); }
    let mut bytes = [0; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .context("invalid share metadata")?;
    }
    Ok(bytes)
}

/// Issue an invitation for a share made by create_share. This does not yet
/// activate admission or make the key usable from the GUI.
pub fn issue_invitation(configuration: &Path, role: Role, ttl_secs: u64, signal_url: &str)
    -> Result<IssuedInvitation>
{
    if !(60..=7 * 24 * 60 * 60).contains(&ttl_secs)
        || configuration.file_name().is_none_or(|name| name != "server.json")
    { bail!("invalid invitation request"); }
    let root = configuration.parent().context("server configuration has no parent")?;
    let server: serde_json::Value = serde_json::from_slice(&fs::read(configuration)?)?;
    let metadata: serde_json::Value = serde_json::from_slice(&fs::read(root.join("share.json"))?)?;
    let share_text = server["share"].as_str().context("missing share ID")?;
    if metadata["version"] != 1 || metadata["share"].as_str() != Some(share_text) {
        bail!("share metadata does not match configuration");
    }
    let share = parse_hex::<16>(share_text)?;
    let rtc: serde_json::Value = serde_json::from_slice(&fs::read(root.join("rtc.json"))?)?;
    if rtc["signal_url"].as_str() != Some(signal_url) {
        bail!("invitation signaling endpoint differs from share");
    }
    let generation = server["generation"].as_u64().filter(|value| *value > 0)
        .context("invalid share generation")?;
    let authority = parse_hex::<32>(metadata["authority"].as_str().context("missing authority")?)?;
    let manager_peer = parse_hex::<32>(metadata["peer"].as_str().context("missing manager peer")?)?;
    let manager_certificate_pin = parse_hex::<32>(metadata["certificate_pin"].as_str()
        .context("missing manager certificate pin")?)?;
    if crate::sha256(&fs::read(root.join("certificate.der"))?) != manager_certificate_pin {
        bail!("manager certificate pin does not match active credentials");
    }
    let seed: [u8; 32] = fs::read(root.join("authority-key.bin"))?.try_into()
        .map_err(|_| anyhow::anyhow!("invalid authority key"))?;
    let signer = SigningKey::from_bytes(&seed);
    if signer.verifying_key().to_bytes() != authority { bail!("authority key mismatch"); }
    let now = u64::try_from(OffsetDateTime::now_utc().unix_timestamp())?;
    let expires_at = now.checked_add(ttl_secs).context("invitation expiry overflow")?;
    let mut invite_id = [0; 32];
    getrandom::fill(&mut invite_id).map_err(|error| anyhow::anyhow!("random invitation: {error}"))?;
    let invitation = Invitation {
        share, generation, authority, manager_peer, manager_certificate_pin,
        role, invite_id, expires_at,
        signal_url: signal_url.to_owned(),
    };
    let key = invitation.sign_key(&signer).map_err(|error| anyhow::anyhow!("invalid invitation: {error:?}"))?;
    let room = invitation.signaling_room();
    let record = InvitationRecord {
        share: share_text.to_owned(), generation, role, expires_at,
        key_digest: hex(&crate::sha256(key.as_bytes())),
    };
    let directory = root.join("invitations");
    fs::create_dir_all(&directory)?;
    write_new(&directory.join(format!("{room}.json")), &serde_json::to_vec(&record)?)?;
    Ok(IssuedInvitation { key, room, expires_at, role })
}

/// Invalidate an invitation that has not prepared any device. Preserve the
/// record for audit, but remove it from the path accepted by registration.
/// An in-progress or staged join must be resumed instead.
pub fn abandon_unprepared_invitation(configuration: &Path, room: &str) -> Result<()> {
    if configuration.file_name().is_none_or(|name| name != "server.json")
        || room.len() != 32 || !room.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid invitation location");
    }
    let root = configuration.parent().context("server configuration has no parent")?;
    let directory = root.join("invitations");
    let lock = OpenOptions::new().read(true).write(true).create(true)
        .truncate(false).open(directory.join(".registration.lock"))?;
    lock.lock()?;
    let record_path = directory.join(format!("{room}.json"));
    let cancelled_path = directory.join(format!("{room}.cancelled.json"));
    if !record_path.try_exists()? && cancelled_path.try_exists()? { return Ok(()); }
    let record: InvitationRecord = serde_json::from_slice(&read_limited(&record_path, 4096)?)?;
    let current: serde_json::Value = serde_json::from_slice(&read_limited(configuration, 256 * 1024)?)?;
    if current["share"].as_str() != Some(&record.share)
        || current["generation"].as_u64() != Some(record.generation) {
        bail!("invitation is not for the current generation");
    }
    let next = record.generation.checked_add(1).context("generation overflow")?;
    if directory.join(format!("{room}.prepared.json")).try_exists()?
        || root.join("generations").join(next.to_string()).try_exists()?
        || root.join("join-receipts").join(room).try_exists()?
        || cancelled_path.try_exists()? {
        bail!("invitation has a prepared join or conflicting state");
    }
    fs::rename(record_path, cancelled_path)?;
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct CreatedShare {
    pub share: String,
    pub peer: String,
    pub authority: String,
    pub display_name: String,
    pub server_configuration: PathBuf,
    pub bind: SocketAddr,
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Create one writer and an independent management signing key. The output
/// must be a new directory in the application's private storage. No join key
/// is issued until the admission flow can register another device safely.
pub fn create_share(output: &Path, display_name: &str) -> Result<CreatedShare> {
    let display_name: String = display_name.nfc().collect();
    if display_name.is_empty() || display_name.chars().count() > 64
        || display_name.chars().any(char::is_control) {
        bail!("invalid device display name");
    }
    let parent = fs::canonicalize(output.parent().context("output has no parent")?)?;
    let name = output.file_name().context("output has no name")?;
    let output = parent.join(name);
    if output.try_exists()? { bail!("share directory already exists"); }
    let staged = tempfile::Builder::new().prefix(".p2psync-new-").tempdir_in(&parent)?;
    let root = staged.path();

    let mut share = [0_u8; 16];
    let mut event_seed = [0_u8; 32];
    let mut authority_seed = [0_u8; 32];
    getrandom::fill(&mut share).map_err(|error| anyhow::anyhow!("random share: {error}"))?;
    getrandom::fill(&mut event_seed).map_err(|error| anyhow::anyhow!("random device: {error}"))?;
    getrandom::fill(&mut authority_seed)
        .map_err(|error| anyhow::anyhow!("random authority: {error}"))?;
    let peer = SigningKey::from_bytes(&event_seed).verifying_key().to_bytes();
    let authority = SigningKey::from_bytes(&authority_seed).verifying_key().to_bytes();
    let share_hex = hex(&share);
    let peer_hex = hex(&peer);

    let now = OffsetDateTime::now_utc();
    let mut ca_parameters = CertificateParams::default();
    ca_parameters.not_before = now - Duration::minutes(5);
    ca_parameters.not_after = now + Duration::days(365);
    ca_parameters.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_parameters.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = CertifiedIssuer::self_signed(ca_parameters, KeyPair::generate()?)?;
    let key = KeyPair::generate()?;
    let mut parameters = CertificateParams::new(vec!["p2p-sync.local".into()])?;
    parameters.not_before = now - Duration::minutes(5);
    parameters.not_after = now + Duration::days(365);
    parameters.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth,
    ];
    parameters.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let certificate = parameters.signed_by(&key, &ca)?;
    let pin = hex(&crate::sha256(certificate.der().as_ref()));

    // The bridge and server will bind the same loopback port in sequence.
    // The GUI retries creation or reports a port conflict if it was claimed.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let bind = listener.local_addr()?;
    drop(listener);
    write_new(&root.join("ca.der"), ca.der().as_ref())?;
    write_new(&root.join("ca-key.der"), &ca.key().serialize_der())?;
    write_new(&root.join("certificate.der"), certificate.der().as_ref())?;
    write_new(&root.join("private-key.der"), &key.serialize_der())?;
    write_new(&root.join("event-key.bin"), &event_seed)?;
    write_new(&root.join("authority-key.bin"), &authority_seed)?;
    let mut members = serde_json::Map::new();
    members.insert(peer_hex.clone(), "writer".into());
    let mut names = serde_json::Map::new();
    names.insert(peer_hex.clone(), display_name.clone().into());
    let server = json!({
        "share": share_hex, "generation": 1,
        "members": members,
        "member_names": names,
        "bind": bind.to_string(),
        "client_pins": [], "client_identities": {},
        "ca_der": "ca.der", "certificate_der": "certificate.der",
        "private_key_der": "private-key.der", "event_key": "event-key.bin",
    });
    write_new(&root.join("server.json"), &serde_json::to_vec_pretty(&server)?)?;
    let rtc = json!({
        "signal_url": DEFAULT_SIGNAL_URL,
        "room": synchronization_room(share, authority),
        "local_tcp": bind.to_string(),
        "mode": "connect",
    });
    write_new(&root.join("rtc.json"), &serde_json::to_vec_pretty(&rtc)?)?;
    let metadata = json!({
        "version": 1, "share": share_hex, "peer": peer_hex,
        "authority": hex(&authority), "display_name": display_name,
        "certificate_pin": pin,
    });
    write_new(&root.join("share.json"), &serde_json::to_vec_pretty(&metadata)?)?;
    fs::rename(root, &output).context("commit new share directory")?;
    Ok(CreatedShare {
        share: share_hex, peer: peer_hex, authority: hex(&authority),
        display_name, server_configuration: output.join("server.json"), bind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_labels_detect_duplicate_of_local_metadata_name() {
        let root = tempfile::tempdir().unwrap();
        let share = create_share(&root.path().join("share"), "Shared").unwrap();
        let mut config: serde_json::Value = serde_json::from_slice(
            &fs::read(&share.server_configuration).unwrap()).unwrap();
        let other = hex(&SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes());
        config["members"][&other] = "reader".into();
        config["member_names"] = json!({});
        config["member_names"][&other] = "Shared".into();
        fs::write(&share.server_configuration, serde_json::to_vec(&config).unwrap()).unwrap();

        let listed = list_peers(&share.server_configuration).unwrap();
        assert_eq!(listed.peers.len(), 2);
        for peer in &listed.peers {
            assert_eq!(peer.display_name, "Shared");
            assert_eq!(peer.label, format!("Shared ({})", &peer.peer[..12]));
        }
        config["member_names"][&other] = "Other".into();
        fs::write(&share.server_configuration, serde_json::to_vec(&config).unwrap()).unwrap();
        let listed = list_peers(&share.server_configuration).unwrap();
        assert!(listed.peers.iter().any(|peer| peer.local && peer.label == "Shared"));
        assert!(listed.peers.iter().any(|peer| !peer.local && peer.label == "Other"));
        let original_config = fs::read(&share.server_configuration).unwrap();
        let original_metadata = fs::read(root.path().join("share/share.json")).unwrap();
        set_local_peer_name(&share.server_configuration, &other, "Shared").unwrap();
        let duplicate = list_peers(&share.server_configuration).unwrap();
        assert!(duplicate.peers.iter().all(|peer| peer.label.ends_with(&format!("({})", &peer.peer[..12]))));
        set_local_peer_name(&share.server_configuration, &other, "Renamed").unwrap();
        assert!(list_peers(&share.server_configuration).unwrap().peers.iter()
            .any(|peer| peer.peer == other && peer.label == "Renamed"));
        assert!(set_local_peer_name(&share.server_configuration, &"ff".repeat(32), "Unknown").is_err());
        assert!(set_local_peer_name(&share.server_configuration, &other, "Bad\nName").is_err());
        set_local_peer_name(&share.server_configuration, &other, "").unwrap();
        assert!(list_peers(&share.server_configuration).unwrap().peers.iter()
            .any(|peer| peer.peer == other && peer.label == "Other"));
        assert_eq!(fs::read(&share.server_configuration).unwrap(), original_config);
        assert_eq!(fs::read(root.path().join("share/share.json")).unwrap(), original_metadata);
    }

    #[test]
    fn unprepared_invitation_can_be_abandoned_without_touching_share_data() {
        let root = tempfile::tempdir().unwrap();
        let manager = create_share(&root.path().join("share"), "Windows").unwrap();
        let issued = issue_invitation(&manager.server_configuration, Role::Reader, 600,
            DEFAULT_SIGNAL_URL).unwrap();
        let draft = root.path().join("draft");
        begin_join(&issued.key, "iPhone", &draft).unwrap();
        let request = fs::read(draft.join("join-request.bin")).unwrap();
        abandon_unprepared_invitation(&manager.server_configuration, &issued.room).unwrap();
        abandon_unprepared_invitation(&manager.server_configuration, &issued.room).unwrap();
        assert!(prepare_registration(&manager.server_configuration, &request).is_err());
        assert!(manager.server_configuration.is_file());
        assert!(root.path().join("share/invitations")
            .join(format!("{}.cancelled.json", issued.room)).is_file());

        let active = issue_invitation(&manager.server_configuration, Role::Writer, 600,
            DEFAULT_SIGNAL_URL).unwrap();
        let next_draft = root.path().join("next-draft");
        begin_join(&active.key, "another", &next_draft).unwrap();
        let next_request = fs::read(next_draft.join("join-request.bin")).unwrap();
        prepare_registration(&manager.server_configuration, &next_request).unwrap();
        assert!(abandon_unprepared_invitation(&manager.server_configuration, &active.room).is_err());
    }

    #[test]
    fn peer_revocation_stages_signed_generation_without_switching_or_deleting_data() {
        let root = tempfile::tempdir().unwrap();
        let manager = create_share(&root.path().join("share"), "Windows").unwrap();
        let state = root.path().join("state");
        let source = root.path().join("song.tja");
        fs::write(&source, b"existing song").unwrap();
        let mut sender = Sender::open(&manager.server_configuration, &state).unwrap();
        sender.publish(&source).unwrap();
        drop(sender);
        let issued = issue_invitation(&manager.server_configuration, Role::Writer,
            600, DEFAULT_SIGNAL_URL).unwrap();
        let draft = root.path().join("draft");
        let joining = begin_join(&issued.key, "iPhone", &draft).unwrap();
        prepare_registration(&manager.server_configuration,
            &fs::read(draft.join("join-request.bin")).unwrap()).unwrap();
        record_join_delivery_receipt(&manager.server_configuration,
            &state, &issued.room, &joining.peer).unwrap();
        let active = activate_ready_join_generation(&manager.server_configuration,
            &state, &issued.room).unwrap();
        let old_bytes = fs::read(&active).unwrap();
        assert!(stage_peer_revocation(&active, &state, &manager.peer).is_err());
        assert!(stage_peer_revocation(&active, &state, &"ff".repeat(32)).is_err());
        let staged = stage_peer_revocation(&active, &state, &joining.peer).unwrap();
        assert_eq!(staged.generation, 3);
        assert_eq!(staged.removed_peer, joining.peer);
        assert_eq!(staged.checkpoint_files, 1);
        let next: serde_json::Value = serde_json::from_slice(
            &fs::read(&staged.configuration).unwrap()).unwrap();
        assert!(next["members"].get(&joining.peer).is_none());
        assert!(next["member_names"].get(&joining.peer).is_none());
        assert!(next["client_identities"].get(&joining.peer).is_none());
        assert_eq!(next["client_pins"].as_array().unwrap().len(), 0);
        assert_eq!(fs::read(&active).unwrap(), old_bytes);
        assert_eq!(fs::read(&source).unwrap(), b"existing song");
        drop(Sender::open(&active, &state).unwrap());
        let retried = stage_peer_revocation(&active, &state, &joining.peer).unwrap();
        assert_eq!(retried.configuration, staged.configuration);
        assert_eq!(retried.checkpoint_files, staged.checkpoint_files);
    }

    #[test]
    fn join_activation_waits_for_matching_durable_receipts() {
        let root = tempfile::tempdir().unwrap();
        let manager = create_share(&root.path().join("share"), "Windows").unwrap();
        let state = root.path().join("state");
        drop(Sender::open(&manager.server_configuration, &state).unwrap());
        let invite = issue_invitation(&manager.server_configuration, Role::Reader,
            600, DEFAULT_SIGNAL_URL).unwrap();
        let draft = root.path().join("draft");
        let joining = begin_join(&invite.key, "iPhone", &draft).unwrap();
        prepare_registration(&manager.server_configuration,
            &fs::read(draft.join("join-request.bin")).unwrap()).unwrap();
        let before = join_readiness(&manager.server_configuration, &state, &invite.room).unwrap();
        assert_eq!(before.missing, vec![joining.peer.clone()]);
        assert!(before.existing.is_empty());
        assert!(!before.ready);
        assert!(activate_ready_join_generation(&manager.server_configuration,
            &state, &invite.room).is_err());
        assert!(record_join_delivery_receipt(&manager.server_configuration,
            &state, &invite.room, &manager.peer).is_err());
        record_join_delivery_receipt(&manager.server_configuration,
            &state, &invite.room, &joining.peer).unwrap();
        record_join_delivery_receipt(&manager.server_configuration,
            &state, &invite.room, &joining.peer).unwrap();
        let package = export_join_package(&manager.server_configuration, &state,
            &invite.room).unwrap();
        let next_config = package.join("next-server.json");
        let intact_config = fs::read(&next_config).unwrap();
        let mut altered: serde_json::Value = serde_json::from_slice(&intact_config).unwrap();
        altered["client_identities"][&joining.peer] = "00".repeat(32).into();
        fs::write(&next_config, serde_json::to_vec(&altered).unwrap()).unwrap();
        assert!(join_readiness(&manager.server_configuration, &state, &invite.room).is_err());
        fs::write(&next_config, intact_config).unwrap();
        let path = manager.server_configuration.parent().unwrap()
            .join("join-receipts").join(&invite.room)
            .join(format!("{}.json", joining.peer));
        let intact = fs::read(&path).unwrap();
        fs::write(&path, b"invalid receipt").unwrap();
        assert!(join_readiness(&manager.server_configuration, &state, &invite.room).is_err());
        fs::write(&path, intact).unwrap();
        assert!(join_readiness(&manager.server_configuration, &state, &invite.room).unwrap().ready);
        let active = Sender::open(&manager.server_configuration, &state).unwrap();
        assert!(activate_ready_join_generation(&manager.server_configuration,
            &state, &invite.room).is_err());
        drop(active);
        let next = activate_ready_join_generation(&manager.server_configuration,
            &state, &invite.room).unwrap();
        assert_eq!(activate_ready_join_generation(&manager.server_configuration,
            &state, &invite.room).unwrap(), next);
        drop(Sender::open(&next, &state).unwrap());
        assert!(Sender::open(&manager.server_configuration, &state).is_err());
    }

    #[test]
    fn manager_signs_only_a_valid_device_csr() {
        use x509_parser::{extensions::GeneralName, prelude::FromDer};

        let root = tempfile::tempdir().unwrap();
        let share = create_share(&root.path().join("share"), "Windows").unwrap();
        let key = KeyPair::generate().unwrap();
        let mut requested = CertificateParams::new(vec!["untrusted.example".into()]).unwrap();
        requested.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let csr = requested.serialize_request(&key).unwrap();
        let signed = sign_join_csr(&share.server_configuration, csr.der().as_ref()).unwrap();
        assert_eq!(signed.pin, hex(&crate::sha256(&signed.der)));
        let (_, certificate) = x509_parser::certificate::X509Certificate::from_der(&signed.der).unwrap();
        assert!(!certificate.is_ca());
        let san = certificate.subject_alternative_name().unwrap().unwrap();
        assert!(san.value.general_names.iter().any(|name|
            matches!(name, GeneralName::DNSName("p2p-sync.local"))));
        assert!(!san.value.general_names.iter().any(|name|
            matches!(name, GeneralName::DNSName("untrusted.example"))));
        let mut damaged = csr.der().as_ref().to_vec();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert!(sign_join_csr(&share.server_configuration, &damaged).is_err());
    }

    #[test]
    fn invitation_preparation_is_idempotent_and_device_bound() {
        let root = tempfile::tempdir().unwrap();
        let share = create_share(&root.path().join("share"), "Windows").unwrap();
        let issued = issue_invitation(&share.server_configuration, Role::Reader, 600,
            DEFAULT_SIGNAL_URL).unwrap();
        let (invitation, invitation_wire) = Invitation::parse_key(&issued.key, 1).unwrap();
        let tls_key = KeyPair::generate().unwrap();
        let csr = CertificateParams::new(vec!["untrusted.example".into()]).unwrap()
            .serialize_request(&tls_key).unwrap();
        let device_key = SigningKey::from_bytes(&[8; 32]);
        let request = JoinRequest { invitation_wire, device: device_key.verifying_key().to_bytes(),
            csr_der: csr.der().as_ref().to_vec(), display_name: "iPhone 11".into() };
        let wire = request.sign(&device_key).unwrap();
        let original_config = fs::read(&share.server_configuration).unwrap();
        assert!(prepare_registration_at(&share.server_configuration,
            &wire, issued.expires_at + 1).is_err());
        let prepared = prepare_registration(&share.server_configuration, &wire).unwrap();
        let again = prepare_registration(&share.server_configuration, &wire).unwrap();
        assert_eq!(again.admission_wire, prepared.admission_wire);
        assert_eq!(again.certificate_der, prepared.certificate_der);
        assert_eq!(prepared.device, hex(&request.device));
        assert_eq!(fs::read(&share.server_configuration).unwrap(), original_config);
        let now = u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap();
        let after_invite_expiry = prepare_registration_at(&share.server_configuration,
            &wire, issued.expires_at + 1).unwrap();
        assert_eq!(after_invite_expiry.admission_wire, prepared.admission_wire);
        Admission::verify(&URL_SAFE_NO_PAD.decode(&prepared.admission_wire).unwrap(),
            invitation.authority, invitation.share, invitation.generation + 1, request.device,
            parse_hex::<32>(&prepared.certificate_pin).unwrap(), now)
            .unwrap();
        let expected_device = hex(&request.device);
        let other_key = SigningKey::from_bytes(&[9; 32]);
        let other_request = JoinRequest { device: other_key.verifying_key().to_bytes(), ..request };
        assert!(prepare_registration(&share.server_configuration,
            &other_request.sign(&other_key).unwrap()).is_err());
        let state = root.path().join("state");
        let source = root.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("song.tja"), b"original chart").unwrap();
        let mut sender = Sender::open(&share.server_configuration, &state).unwrap();
        sender.publish_tree(&source).unwrap();
        drop(sender);
        let staged = stage_join_generation(&share.server_configuration, &state, &issued.room).unwrap();
        assert_eq!(staged.generation, 2);
        assert!(staged_join_is_current(&share.server_configuration, &state, &issued.room).unwrap());
        assert_eq!(staged.device, expected_device);
        assert_eq!(staged.checkpoint_files, 1);
        assert_eq!(fs::read(&share.server_configuration).unwrap(), original_config);
        assert_eq!(fs::read(source.join("song.tja")).unwrap(), b"original chart");
        let next: serde_json::Value = serde_json::from_slice(&fs::read(&staged.configuration).unwrap()).unwrap();
        assert_eq!(next["members"][&staged.device], "reader");
        assert_eq!(next["client_identities"][&staged.device], prepared.certificate_pin);
        let repeated = stage_join_generation(&share.server_configuration, &state, &issued.room).unwrap();
        assert_eq!(repeated.configuration, staged.configuration);
        assert_eq!(repeated.checkpoint_files, staged.checkpoint_files);
        let package = export_join_package(&share.server_configuration, &state, &issued.room).unwrap();
        assert!(package.join("package.json").is_file());
        assert!(package.join("registration.json").is_file());
        assert!(package.join("migration").join("transition.bin").is_file());
        for secret in ["authority-key.bin", "ca-key.der", "private-key.der", "event-key.bin"] {
            assert!(!package.join(secret).exists());
        }
        let manifest: JoinPackageManifest = serde_json::from_slice(
            &fs::read(package.join("package.json")).unwrap()).unwrap();
        assert_eq!(manifest.device, expected_device);
        assert_eq!(manifest.manager_certificate_pin,
            hex(&crate::sha256(&fs::read(package.join("manager-certificate.der")).unwrap())));
        Sender::open(&share.server_configuration, &state).unwrap();
        Sender::open(&staged.configuration, &state).unwrap();
    }

    #[test]
    fn changed_source_generation_blocks_staged_join_activation() {
        let root = tempfile::tempdir().unwrap();
        let share = create_share(&root.path().join("share"), "Windows").unwrap();
        let issued = issue_invitation(&share.server_configuration, Role::Reader, 600,
            DEFAULT_SIGNAL_URL).unwrap();
        let draft = root.path().join("draft");
        begin_join(&issued.key, "iPhone", &draft).unwrap();
        prepare_registration(&share.server_configuration,
            &fs::read(draft.join("join-request.bin")).unwrap()).unwrap();
        let state = root.path().join("state");
        let source = root.path().join("first.tja");
        fs::write(&source, b"first").unwrap();
        let mut sender = Sender::open(&share.server_configuration, &state).unwrap();
        sender.publish(&source).unwrap();
        drop(sender);
        let staged = stage_join_generation(&share.server_configuration, &state, &issued.room).unwrap();
        assert!(staged_join_is_current(&share.server_configuration, &state, &issued.room).unwrap());
        let next = root.path().join("second.tja");
        fs::write(&next, b"second").unwrap();
        let mut sender = Sender::open(&share.server_configuration, &state).unwrap();
        sender.publish(&next).unwrap();
        drop(sender);
        assert!(!staged_join_is_current(&share.server_configuration, &state, &issued.room).unwrap());
        assert!(export_join_package(&share.server_configuration, &state, &issued.room).is_err());
        assert!(matches!(host::activate_verified_generation(&share.server_configuration,
            &staged.configuration, &state), Err(host::HostError::InactiveGeneration)));
        assert_eq!(fs::read(&source).unwrap(), b"first");
        assert_eq!(fs::read(&next).unwrap(), b"second");
        Sender::open(&share.server_configuration, &state).unwrap();
    }

    #[test]
    fn manager_can_stage_a_second_join_after_verified_first_transition() {
        let root = tempfile::tempdir().unwrap();
        let share = create_share(&root.path().join("share"), "Windows").unwrap();
        let state = root.path().join("state");
        let source = root.path().join("song.tja");
        fs::write(&source, b"song").unwrap();
        let mut sender = Sender::open(&share.server_configuration, &state).unwrap();
        sender.publish(&source).unwrap();
        drop(sender);
        let first = issue_invitation(&share.server_configuration, Role::Reader, 600,
            DEFAULT_SIGNAL_URL).unwrap();
        let first_draft = root.path().join("first-draft");
        begin_join(&first.key, "iPhone", &first_draft).unwrap();
        prepare_registration(&share.server_configuration,
            &fs::read(first_draft.join("join-request.bin")).unwrap()).unwrap();
        let first_stage = stage_join_generation(&share.server_configuration,
            &state, &first.room).unwrap();
        let first_package = export_join_package(&share.server_configuration,
            &state, &first.room).unwrap();
        let joined = accept_join_package(&first_draft, &first_package,
            &root.path().join("joined-first")).unwrap();
        let joined_state = root.path().join("joined-state");
        drop(Sender::open(&joined.server_configuration, &joined_state).unwrap());
        assert!(staged_join_is_current(&share.server_configuration, &state, &first.room).unwrap());
        let active_sender = Sender::open(&share.server_configuration, &state).unwrap();
        assert!(matches!(host::activate_verified_generation(&share.server_configuration,
            &first_stage.configuration, &state), Err(host::HostError::RejoinIncomplete)));
        drop(active_sender);
        host::activate_verified_generation(&share.server_configuration,
            &first_stage.configuration, &state).unwrap();
        host::activate_verified_generation(&share.server_configuration,
            &first_stage.configuration, &state).unwrap();
        drop(Sender::open(&first_stage.configuration, &state).unwrap());
        assert!(Sender::open(&share.server_configuration, &state).is_err());

        // A reader's serving cache must also catch up before it can stage a
        // later join. This is the state used by both GUI receiver and peer
        // generation switching, even though the reader cannot publish.
        let later = root.path().join("later.tja");
        fs::write(&later, b"later song").unwrap();
        let mut active_manager = Sender::open(&first_stage.configuration, &state).unwrap();
        active_manager.publish(&later).unwrap();
        let listener = TcpListener::bind(share.bind).unwrap();
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            active_manager.serve(socket).unwrap();
        });
        let mut local_direct: serde_json::Value = serde_json::from_slice(
            &fs::read(&joined.direct_configuration).unwrap()).unwrap();
        local_direct["address"] = share.bind.to_string().into();
        let catch_up_config = joined.direct_configuration.parent().unwrap().join("catch-up-direct.json");
        fs::write(&catch_up_config, serde_json::to_vec(&local_direct).unwrap()).unwrap();
        let mut reader = Sender::open(&joined.server_configuration, &joined_state).unwrap();
        assert!(reader.catch_up(&catch_up_config).unwrap() >= 1);
        drop(reader);
        server.join().unwrap();

        let second = issue_invitation(&first_stage.configuration, Role::Writer, 600,
            DEFAULT_SIGNAL_URL).unwrap();
        let second_draft = root.path().join("second-draft");
        begin_join(&second.key, "second Windows", &second_draft).unwrap();
        prepare_registration(&first_stage.configuration,
            &fs::read(second_draft.join("join-request.bin")).unwrap()).unwrap();
        let second_stage = stage_join_generation(&first_stage.configuration,
            &state, &second.room).unwrap();
        assert_eq!(second_stage.generation, 3);
        assert!(staged_join_is_current(&first_stage.configuration, &state, &second.room).unwrap());
        let second_package = export_join_package(&first_stage.configuration,
            &state, &second.room).unwrap();
        let verified = verify_join_package(&second_draft, &second_package).unwrap();
        assert_eq!(verified.generation, 3);
        assert_eq!(verified.role, Role::Writer);
        record_join_delivery_receipt(&first_stage.configuration, &state,
            &second.room, &verified.device).unwrap();
        assert_eq!(join_readiness(&first_stage.configuration, &state,
            &second.room).unwrap().missing, vec![joined.peer.clone()]);
        assert!(activate_ready_join_generation(&first_stage.configuration,
            &state, &second.room).is_err());
        let existing = verify_existing_peer_transition(&joined.server_configuration,
            &joined_state, &second_package).unwrap();
        assert_eq!(existing.generation, 3);
        assert_eq!(existing.new_peer, verified.device);
        assert_eq!(existing.role, Role::Writer);
        let next_config = second_package.join("next-server.json");
        let intact_config = fs::read(&next_config).unwrap();
        let mut altered: serde_json::Value = serde_json::from_slice(&intact_config).unwrap();
        altered["client_identities"][&joined.peer] = "00".repeat(32).into();
        fs::write(&next_config, serde_json::to_vec(&altered).unwrap()).unwrap();
        assert!(verify_existing_peer_transition(&joined.server_configuration,
            &joined_state, &second_package).is_err());
        fs::write(&next_config, intact_config).unwrap();
        let original_key = fs::read(root.path().join("joined-first/event-key.bin")).unwrap();
        let staged_peer = stage_existing_peer_transition(&joined.server_configuration,
            &joined_state, &second_package).unwrap();
        let peer_list = list_peers(&staged_peer.server_configuration).unwrap();
        assert!(peer_list.peers.iter().any(|peer| peer.display_name == "second Windows"
            && peer.role == Role::Writer && !peer.local));
        assert!(peer_list.peers.iter().any(|peer| peer.display_name == "iPhone"
            && peer.role == Role::Reader && peer.local));
        let retried = stage_existing_peer_transition(&joined.server_configuration,
            &joined_state, &second_package).unwrap();
        assert_eq!(staged_peer.server_configuration, retried.server_configuration);
        assert_eq!(fs::read(root.path().join("joined-first/event-key.bin")).unwrap(), original_key);
        assert_eq!(fs::read(staged_peer.server_configuration.parent().unwrap()
            .join("event-key.bin")).unwrap(), original_key);
        host::activate_verified_generation(&joined.server_configuration,
            &staged_peer.server_configuration, &joined_state).unwrap();
        drop(Sender::open(&staged_peer.server_configuration, &joined_state).unwrap());
        assert!(Sender::open(&joined.server_configuration, &joined_state).is_err());
        record_join_delivery_receipt(&first_stage.configuration, &state,
            &second.room, &joined.peer).unwrap();
        assert!(join_readiness(&first_stage.configuration, &state, &second.room).unwrap().ready);
        let activated = activate_ready_join_generation(&first_stage.configuration,
            &state, &second.room).unwrap();
        assert_eq!(activated, second_stage.configuration);
        drop(Sender::open(&activated, &state).unwrap());
        let revocation = export_revocation_package(&activated, &state, &verified.device).unwrap();
        let checked = verify_existing_peer_revocation(&staged_peer.server_configuration,
            &joined_state, &revocation).unwrap();
        assert_eq!(checked.generation, 4);
        assert_eq!(checked.removed_peer, verified.device);
        let saved_next = fs::read(revocation.join("next-server.json")).unwrap();
        let mut changed: serde_json::Value = serde_json::from_slice(&saved_next).unwrap();
        changed["members"][&verified.device] = "writer".into();
        fs::write(revocation.join("next-server.json"), serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(verify_existing_peer_revocation(&staged_peer.server_configuration,
            &joined_state, &revocation).is_err());
        fs::write(revocation.join("next-server.json"), saved_next).unwrap();
        let retained = stage_existing_peer_transition(&staged_peer.server_configuration,
            &joined_state, &revocation).unwrap();
        assert_eq!(retained.generation, 4);
        assert!(list_peers(&retained.server_configuration).unwrap().peers
            .iter().all(|peer| peer.peer != verified.device));
        drop(Sender::open(&staged_peer.server_configuration, &joined_state).unwrap());
        assert_eq!(fs::read(&source).unwrap(), b"song");
    }

    #[test]
    fn joining_device_creates_distinct_private_keys_and_retryable_request() {
        let root = tempfile::tempdir().unwrap();
        let share = create_share(&root.path().join("share"), "Windows").unwrap();
        let issued = issue_invitation(&share.server_configuration, Role::Reader, 600,
            DEFAULT_SIGNAL_URL).unwrap();
        let draft = root.path().join("join-draft");
        let started = begin_join(&issued.key, "iPhone 11", &draft).unwrap();
        assert_eq!(started.share, share.share);
        assert_eq!(started.role, Role::Reader);
        assert_eq!(started.room, issued.room);
        let request = fs::read(draft.join("join-request.bin")).unwrap();
        let (verified, invitation) = JoinRequest::verify(&request,
            parse_hex::<32>(&share.authority).unwrap(),
            parse_hex::<16>(&share.share).unwrap(), 1,
            u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap()).unwrap();
        assert_eq!(verified.device, parse_hex::<32>(&started.peer).unwrap());
        assert_eq!(invitation.role, Role::Reader);
        assert_ne!(fs::read(draft.join("event-key.bin")).unwrap(),
            fs::read(root.path().join("share").join("event-key.bin")).unwrap());
        assert!(begin_join(&issued.key, "other", &draft).is_err());
        assert_eq!(request, fs::read(draft.join("join-request.bin")).unwrap());
        let source = root.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("chart.tja"), b"test chart").unwrap();
        let state = root.path().join("state");
        let mut sender = Sender::open(&share.server_configuration, &state).unwrap();
        sender.publish_tree(&source).unwrap();
        drop(sender);
        prepare_registration(&share.server_configuration, &request).unwrap();
        let package = export_join_package(&share.server_configuration, &state, &issued.room).unwrap();
        let verified = verify_join_package(&draft, &package).unwrap();
        assert_eq!(verified.share, started.share);
        assert_eq!(verified.device, started.peer);
        assert_eq!(verified.generation, 2);
        assert_eq!(verified.checkpoint_files, 1);
        let joined = accept_join_package(&draft, &package, &root.path().join("joined")).unwrap();
        assert_eq!(joined.role, Role::Reader);
        assert_eq!(joined.generation, 2);
        let peers = list_peers(&joined.server_configuration).unwrap();
        assert_eq!(peers.peers.len(), 2);
        assert!(peers.peers.iter().any(|peer| peer.local && peer.display_name == "iPhone 11"
            && peer.role == Role::Reader));
        assert!(peers.peers.iter().any(|peer| !peer.local && peer.display_name == "Windows"
            && peer.role == Role::Writer));
        let joined_rtc: serde_json::Value = serde_json::from_slice(&fs::read(
            joined.server_configuration.parent().unwrap().join("rtc.json")).unwrap()).unwrap();
        assert_eq!(joined_rtc["mode"], "listen");
        assert!(joined_rtc.get("turn_username").is_none());
        let resumed = accept_join_package(&draft, &package, &root.path().join("joined")).unwrap();
        assert_eq!(resumed.server_configuration, joined.server_configuration);
        let direct_path = root.path().join("joined/direct.json");
        let intact_direct = fs::read(&direct_path).unwrap();
        let mut changed: serde_json::Value = serde_json::from_slice(&intact_direct).unwrap();
        changed["server_pin"] = "00".repeat(32).into();
        fs::write(&direct_path, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(accept_join_package(&draft, &package, &root.path().join("joined")).is_err());
        fs::write(&direct_path, intact_direct).unwrap();
        let mut reader = Sender::open(&joined.server_configuration,
            &root.path().join("joined-state")).unwrap();
        assert!(reader.publish(&source.join("chart.tja")).is_err());
        drop(reader);
        let mut damaged = fs::read(package.join("manager-certificate.der")).unwrap();
        damaged[10] ^= 1;
        fs::write(package.join("manager-certificate.der"), damaged).unwrap();
        assert!(verify_join_package(&draft, &package).is_err());
    }

    #[test]
    fn writer_join_can_publish_under_signed_next_generation() {
        let root = tempfile::tempdir().unwrap();
        let share = create_share(&root.path().join("share"), "Windows").unwrap();
        let issued = issue_invitation(&share.server_configuration, Role::Writer, 600,
            DEFAULT_SIGNAL_URL).unwrap();
        let draft = root.path().join("draft");
        begin_join(&issued.key, "iPhone writer", &draft).unwrap();
        let request = fs::read(draft.join("join-request.bin")).unwrap();
        prepare_registration(&share.server_configuration, &request).unwrap();
        let package = export_join_package(&share.server_configuration,
            &root.path().join("manager-state"), &issued.room).unwrap();
        let joined = accept_join_package(&draft, &package, &root.path().join("joined")).unwrap();
        assert_eq!(joined.role, Role::Writer);
        let chart = root.path().join("new-chart.tja");
        fs::write(&chart, b"writer contribution").unwrap();
        let mut sender = Sender::open(&joined.server_configuration,
            &root.path().join("joined-state")).unwrap();
        sender.publish(&chart).unwrap();
    }
}
