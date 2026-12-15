//! One invitation's authenticated bootstrap channel. The existing WebRTC
//! bridge carries this TCP stream; it never receives a private device key.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{atomic::{AtomicBool, Ordering}, Arc},
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::Serialize;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{ring::default_provider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    version::TLS13,
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, ServerConfig,
    ServerConnection, SignatureScheme, StreamOwned,
};

use crate::{host, provision::{self, StartedJoin}, rtc::{self, BridgeConfig, BridgeMode}};

const ALPN: &[u8] = b"p2p-file-sync/join/1";
const MAGIC: &[u8; 16] = b"P2PSYNC-JOIN-1\0\0";
const VERIFIED_RECEIPT: u8 = 1;
const ACTIVATION_MAGIC: &[u8; 16] = b"P2PSYNC-ACTIVE\0\0";
const EXISTING_PEER_DOMAIN: &[u8] = b"p2p-file-sync/existing-peer-delivery/v1\0";
const NEW_PEER_ACTIVE_DOMAIN: &[u8] = b"p2p-file-sync/new-peer-active/v1\0";
const MAX_FILES: u32 = 100_000;
const MAX_TOTAL: u64 = 1 << 40;

#[derive(Debug)]
struct PinnedManager {
    pin: [u8; 32],
}

impl ServerCertVerifier for PinnedManager {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        if crate::sha256(leaf.as_ref()) != self.pin {
            return Err(TlsError::General(
                "join manager certificate pin mismatch".into(),
            ));
        }
        let (rest, certificate) = x509_parser::parse_x509_certificate(leaf.as_ref())
            .map_err(|_| TlsError::General("invalid join manager certificate".into()))?;
        if !rest.is_empty()
            || certificate.is_ca()
            || certificate.validity().not_before.timestamp() > now.as_secs() as i64
            || certificate.validity().not_after.timestamp() <= now.as_secs() as i64
        {
            return Err(TlsError::General("expired join manager certificate".into()));
        }
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn secure_stream_server(
    tcp: TcpStream,
    configuration: &Path,
) -> Result<StreamOwned<ServerConnection, TcpStream>> {
    let root = configuration.parent().context("missing share directory")?;
    let certificate = CertificateDer::from(fs::read(root.join("certificate.der"))?);
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(fs::read(
        root.join("private-key.der"),
    )?));
    let mut config = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.send_tls13_tickets = 0;
    let mut tls = StreamOwned::new(ServerConnection::new(Arc::new(config))?, tcp);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock)?;
    }
    if tls.conn.alpn_protocol() != Some(ALPN) {
        bail!("unexpected join protocol");
    }
    Ok(tls)
}

fn secure_stream_client(
    tcp: TcpStream,
    pin: [u8; 32],
) -> Result<StreamOwned<ClientConnection, TcpStream>> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedManager { pin }))
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    let name = ServerName::try_from("p2p-sync.local")?.to_owned();
    let mut tls = StreamOwned::new(ClientConnection::new(Arc::new(config), name)?, tcp);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock)?;
    }
    if tls.conn.alpn_protocol() != Some(ALPN) {
        bail!("unexpected join protocol");
    }
    Ok(tls)
}

fn file_limit(name: &str) -> Option<u64> {
    match name {
        "ca.der"
        | "manager-certificate.der"
        | "previous-server.json"
        | "next-server.json"
        | "authority-public.bin"
        | "registration.json"
        | "revocation.json"
        | "package.json" => Some(256 * 1024),
        "migration/checkpoint.bin" => Some(128 * 1024 * 1024),
        "migration/transition.bin" => Some(48 * 1024),
        _ if name.starts_with("migration/files/")
            && name.len() == "migration/files/".len() + 64
            && name["migration/files/".len()..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit()) =>
        {
            Some(MAX_TOTAL)
        }
        _ => None,
    }
}

fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() { bail!("expected a regular package file"); }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit { bail!("package file exceeds size limit"); }
    Ok(bytes)
}

fn package_files(root: &Path) -> Result<Vec<(String, PathBuf, u64)>> {
    let operation = if root.join("revocation.json").is_file() {
        if root.join("registration.json").try_exists()? {
            bail!("ambiguous peer package operation");
        }
        "revocation.json"
    } else { "registration.json" };
    let mut names: Vec<String> = [
        "ca.der",
        "manager-certificate.der",
        "previous-server.json",
        "next-server.json",
        "authority-public.bin",
        operation,
        "package.json",
        "migration/checkpoint.bin",
        "migration/transition.bin",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for entry in fs::read_dir(root.join("migration/files"))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        names.push(format!("migration/files/{name}"));
    }
    names.sort();
    if names.len() > MAX_FILES as usize {
        bail!("join package has too many files");
    }
    let mut total = 0u64;
    let mut files = Vec::with_capacity(names.len());
    for name in names {
        let limit = file_limit(&name).context("invalid join package path")?;
        let path = root.join(&name);
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_file() || metadata.len() > limit {
            bail!("invalid join package file");
        }
        total = total
            .checked_add(metadata.len())
            .context("join package too large")?;
        if total > MAX_TOTAL {
            bail!("join package too large");
        }
        files.push((name, path, metadata.len()));
    }
    Ok(files)
}

fn send_package(stream: &mut impl Write, package: &Path) -> Result<()> {
    let files = package_files(package)?;
    stream.write_all(&[0])?;
    stream.write_all(&(files.len() as u32).to_be_bytes())?;
    for (name, path, length) in files {
        stream.write_all(&(name.len() as u16).to_be_bytes())?;
        stream.write_all(name.as_bytes())?;
        stream.write_all(&length.to_be_bytes())?;
        let copied = io::copy(&mut File::open(path)?.take(length), stream)?;
        if copied != length {
            bail!("join package changed while sending");
        }
    }
    stream.flush()?;
    Ok(())
}

fn receive_package(stream: &mut impl Read, target: &Path) -> Result<()> {
    let mut status = [0];
    stream.read_exact(&mut status)?;
    receive_package_after_status(stream, status[0], target)
}

fn receive_package_after_status(stream: &mut impl Read, status: u8, target: &Path) -> Result<()> {
    if status != 0 {
        bail!("join rejected by manager");
    }
    let mut count = [0; 4];
    stream.read_exact(&mut count)?;
    let count = u32::from_be_bytes(count);
    if count < 9 || count > MAX_FILES {
        bail!("invalid join package file count");
    }
    // A valid empty share has no migration/files entries on the wire.
    fs::create_dir_all(target.join("migration/files"))?;
    let mut total = 0u64;
    for _ in 0..count {
        let mut name_length = [0; 2];
        stream.read_exact(&mut name_length)?;
        let length = u16::from_be_bytes(name_length) as usize;
        if length == 0 || length > 96 {
            bail!("invalid join package file name");
        }
        let mut name = vec![0; length];
        stream.read_exact(&mut name)?;
        let name = std::str::from_utf8(&name)?;
        let limit = file_limit(name).context("unexpected join package file")?;
        let mut file_length = [0; 8];
        stream.read_exact(&mut file_length)?;
        let file_length = u64::from_be_bytes(file_length);
        total = total
            .checked_add(file_length)
            .context("join package too large")?;
        if file_length > limit || total > MAX_TOTAL {
            bail!("join package too large");
        }
        let path = target.join(name);
        fs::create_dir_all(path.parent().context("missing package parent")?)?;
        let mut file = File::create_new(path)?;
        let copied = io::copy(&mut stream.take(file_length), &mut file)?;
        if copied != file_length {
            bail!("incomplete join package");
        }
        file.sync_all()?;
    }
    Ok(())
}

/// Handle one signed request through an invitation-specific WebRTC bridge.
/// Bind only a loopback address; the caller starts the existing bridge with
/// its matching invitation room and `mode: connect`.
pub fn serve_once(
    configuration: &Path,
    state_root: &Path,
    room: &str,
    listener: TcpListener,
) -> Result<()> {
    serve_once_with_cancel(configuration, state_root, room, listener, &|| false)
}

fn accept_until_cancelled(listener: &TcpListener, cancelled: &dyn Fn() -> bool) -> Result<TcpStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(10 * 60);
    loop {
        if cancelled() { bail!("join delivery cancelled"); }
        match listener.accept() {
            Ok((tcp, _)) => { tcp.set_nonblocking(false)?; return Ok(tcp); }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline { bail!("join delivery timed out"); }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

pub fn serve_once_with_cancel(
    configuration: &Path, state_root: &Path, room: &str,
    listener: TcpListener, cancelled: &dyn Fn() -> bool,
) -> Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        bail!("join registrar must bind loopback");
    }
    let tcp = accept_until_cancelled(&listener, cancelled)?;
    tcp.set_read_timeout(Some(Duration::from_secs(60)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(60)))?;
    let mut stream = secure_stream_server(tcp, configuration)?;
    let mut magic = [0; 16];
    stream.read_exact(&mut magic)?;
    if &magic != MAGIC {
        bail!("invalid join request framing");
    }
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length);
    if length == 0 || length > 8192 {
        bail!("join request too large");
    }
    let mut request = vec![0; length as usize];
    stream.read_exact(&mut request)?;
    let outcome = (|| {
        let expected_room = provision::invitation_room_for_request(configuration, &request)?;
        if expected_room != room {
            bail!("join request uses a different invitation room");
        }
        let registration = provision::prepare_registration(configuration, &request)?;
        let package = provision::export_join_package(configuration, state_root, room)?;
        if registration.device.is_empty() {
            bail!("missing registered device");
        }
        send_package(&mut stream, &package)?;
        let mut receipt = [0];
        stream.read_exact(&mut receipt)?;
        if receipt != [VERIFIED_RECEIPT] {
            bail!("joining device did not confirm the verified package");
        }
        Ok(())
    })();
    if outcome.is_err() {
        let _ = stream.write_all(&[1]);
    }
    outcome
}

/// Fetch into a new package directory and verify it against the local draft
/// before making it visible. The caller must connect through a join-room
/// WebRTC bridge with `mode: listen`.
pub fn fetch_package(draft: &Path, address: SocketAddr, output: &Path) -> Result<PathBuf> {
    if !address.ip().is_loopback() {
        bail!("join bridge must listen on loopback");
    }
    let started: StartedJoin = serde_json::from_slice(&fs::read(draft.join("join.json"))?)?;
    let pin = decode_pin(&started.manager_certificate_pin)?;
    let tcp = TcpStream::connect_timeout(&address, Duration::from_secs(30))?;
    tcp.set_read_timeout(Some(Duration::from_secs(60)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(60)))?;
    let mut stream = secure_stream_client(tcp, pin)?;
    let request = fs::read(draft.join("join-request.bin"))?;
    if request.len() > 8192 {
        bail!("join request too large");
    }
    stream.write_all(MAGIC)?;
    stream.write_all(&(request.len() as u32).to_be_bytes())?;
    stream.write_all(&request)?;
    stream.flush()?;
    let parent = fs::canonicalize(output.parent().context("package has no parent")?)?;
    let output = parent.join(output.file_name().context("package has no name")?);
    if output.try_exists()? {
        bail!("join package already exists");
    }
    let temporary = tempfile::Builder::new()
        .prefix(".p2psync-received-")
        .tempdir_in(&parent)?;
    receive_package(&mut stream, temporary.path())?;
    provision::verify_join_package(draft, temporary.path())?;
    fs::rename(temporary.path(), &output)?;
    #[cfg(unix)]
    File::open(&parent)?.sync_all()?;
    // Confirm only after the verified package is at its final path.
    stream.write_all(&[VERIFIED_RECEIPT])?;
    stream.flush()?;
    Ok(output)
}

fn decode_pin(value: &str) -> Result<[u8; 32]> {
    if value.len() != 64 {
        bail!("invalid manager certificate pin");
    }
    let mut pin = [0; 32];
    for (index, byte) in pin.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)?;
    }
    Ok(pin)
}

/// Each existing peer gets its own signaling room for a generation delivery.
/// The room is an address, not an authentication credential.
pub fn existing_peer_delivery_room(share: [u8; 16], generation: u64, peer: [u8; 32]) -> String {
    let mut material = EXISTING_PEER_DOMAIN.to_vec();
    material.extend_from_slice(&share);
    material.extend_from_slice(&generation.to_be_bytes());
    material.extend_from_slice(&peer);
    crate::sha256(&material)[..16].iter().map(|byte| format!("{byte:02x}")).collect()
}

fn existing_peer_challenge(nonce: [u8; 32], share: [u8; 16], generation: u64) -> Vec<u8> {
    let mut message = EXISTING_PEER_DOMAIN.to_vec();
    message.extend_from_slice(&nonce);
    message.extend_from_slice(&share);
    message.extend_from_slice(&generation.to_be_bytes());
    message
}

/// Deliver a verified join generation to one already registered peer. The
/// existing peer proves possession of its current event key before receiving
/// any package data. The caller must bridge the peer-specific WebRTC room.
pub fn serve_existing_peer_once(
    configuration: &Path, state_root: &Path, join_room: &str,
    expected_peer: [u8; 32], listener: TcpListener,
) -> Result<()> {
    serve_existing_peer_once_with_cancel(configuration, state_root, join_room,
        expected_peer, listener, &|| false)
}

pub fn serve_existing_peer_once_with_cancel(
    configuration: &Path, state_root: &Path, join_room: &str,
    expected_peer: [u8; 32], listener: TcpListener,
    cancelled: &dyn Fn() -> bool,
) -> Result<()> {
    serve_existing_peer_package_once_with_cancel(configuration, expected_peer, listener,
        cancelled, || provision::export_join_package(configuration, state_root, join_room))
}

pub fn serve_revocation_to_existing_peer_once(
    configuration: &Path, state_root: &Path, removed_peer: &str,
    expected_peer: [u8; 32], listener: TcpListener,
) -> Result<()> {
    serve_revocation_to_existing_peer_once_with_cancel(configuration, state_root, removed_peer,
        expected_peer, listener, &|| false)
}

fn serve_revocation_to_existing_peer_once_with_cancel(
    configuration: &Path, state_root: &Path, removed_peer: &str,
    expected_peer: [u8; 32], listener: TcpListener,
    cancelled: &dyn Fn() -> bool,
) -> Result<()> {
    let package = provision::export_revocation_package(configuration, state_root, removed_peer)?;
    let next: serde_json::Value = serde_json::from_slice(&read_limited(
        &package.join("next-server.json"), 256 * 1024)?)?;
    if next["members"][provision::hex(&expected_peer)].is_null() {
        bail!("removed peer cannot receive the new generation");
    }
    serve_existing_peer_package_once_with_cancel(configuration, expected_peer, listener,
        cancelled, || Ok(package))
}

fn serve_existing_peer_package_once_with_cancel(
    configuration: &Path, expected_peer: [u8; 32], listener: TcpListener,
    cancelled: &dyn Fn() -> bool, package: impl FnOnce() -> Result<PathBuf>,
) -> Result<()> {
    if !listener.local_addr()?.ip().is_loopback() { bail!("delivery listener must bind loopback"); }
    let roster = host::read_sender_roster(configuration)
        .map_err(|error| anyhow::anyhow!("invalid manager roster: {error:?}"))?;
    if !roster.membership().members.contains(&expected_peer) { bail!("unknown existing peer"); }
    let root = configuration.parent().context("missing manager share directory")?;
    let manager_seed: [u8; 32] = fs::read(root.join("event-key.bin"))?.try_into()
        .map_err(|_| anyhow::anyhow!("invalid manager event key"))?;
    if SigningKey::from_bytes(&manager_seed).verifying_key().to_bytes() == expected_peer {
        bail!("cannot deliver to the local manager");
    }
    let tcp = accept_until_cancelled(&listener, cancelled)?;
    tcp.set_read_timeout(Some(Duration::from_secs(60)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(60)))?;
    let mut stream = secure_stream_server(tcp, configuration)?;
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|error| anyhow::anyhow!("random challenge: {error}"))?;
    stream.write_all(&nonce)?;
    stream.flush()?;
    let mut peer = [0; 32];
    let mut signature = [0; 64];
    stream.read_exact(&mut peer)?;
    stream.read_exact(&mut signature)?;
    if peer != expected_peer { bail!("unexpected existing peer"); }
    let verifier = VerifyingKey::from_bytes(&peer)?;
    verifier.verify(&existing_peer_challenge(nonce, roster.membership().share,
        roster.membership().generation), &Signature::from_bytes(&signature))?;
    send_package(&mut stream, &package()?)?;
    let mut receipt = [0];
    stream.read_exact(&mut receipt)?;
    if receipt != [VERIFIED_RECEIPT] { bail!("existing peer did not stage the generation"); }
    Ok(())
}

/// Result of resuming a saved delivery or receiving the manager's next action.
#[derive(Debug, Serialize)]
pub struct ExistingPeerProgress {
    pub server_configuration: PathBuf,
    pub direct_configuration: PathBuf,
    pub generation: u64,
    pub activated: bool,
}

impl ExistingPeerProgress {
    fn from_stage(staged: provision::StagedExistingPeerTransition, activated: bool) -> Self {
        Self { server_configuration: staged.server_configuration,
            direct_configuration: staged.direct_configuration,
            generation: staged.generation, activated }
    }
}

fn existing_peer_locally_active(previous: &Path, state_root: &Path)
    -> Result<Option<ExistingPeerProgress>> {
    let old = host::read_sender_roster(previous)
        .map_err(|error| anyhow::anyhow!("invalid old roster: {error:?}"))?;
    let current_root = previous.parent().context("missing peer share directory")?;
    let base = if current_root.file_name().is_some_and(|name| name.to_string_lossy()
        .parse::<u64>().is_ok()) && current_root.parent().and_then(Path::file_name)
        .is_some_and(|name| name == "generations") {
        current_root.parent().and_then(Path::parent).context("missing peer share root")?
    } else { current_root };
    let generation = old.membership().generation.checked_add(1).context("generation overflow")?;
    let staged_root = base.join("generations").join(generation.to_string());
    let staged = staged_root.join("server.json");
    if !staged.try_exists()? { return Ok(None); }
    let transition = read_limited(&staged_root.join("migration/transition.bin"), 48 * 1024)?;
    let digest = crate::sha256(&transition);
    let mut expected = [0; 40];
    expected[..8].copy_from_slice(&generation.to_be_bytes());
    expected[8..].copy_from_slice(&digest);
    let marker = state_root.join(provision::hex(&old.membership().share))
        .join("active-generation");
    let actual = fs::read(marker)?;
    if actual == expected {
        host::verify_generation_bundle(previous, &staged,
            &staged_root.join("authority-public.bin"), &staged_root.join("migration"))
            .map_err(|error| anyhow::anyhow!("invalid active peer transition: {error:?}"))?;
        drop(host::Sender::open(&staged, state_root)
            .map_err(|error| anyhow::anyhow!("activated peer is unusable: {error:?}"))?);
        return Ok(Some(ExistingPeerProgress { server_configuration: staged,
            direct_configuration: staged_root.join("direct.json"), generation,
            activated: true }));
    }
    if actual.len() != 40 || actual[..8] != old.membership().generation.to_be_bytes() {
        bail!("local active generation differs from pending transition");
    }
    Ok(None)
}

/// Preserve the old configuration and source files until a signed activation
/// notice has been received, or a prior local activation is verified.
pub fn fetch_existing_peer_generation(
    configuration: &Path, state_root: &Path, address: SocketAddr, output: &Path,
) -> Result<ExistingPeerProgress> {
    if !address.ip().is_loopback() { bail!("delivery bridge must listen on loopback"); }
    let parent = fs::canonicalize(output.parent().context("package has no parent")?)?;
    let output = parent.join(output.file_name().context("package has no name")?);
    if let Some(active) = existing_peer_locally_active(configuration, state_root)? {
        return Ok(active);
    }
    if output.try_exists()? {
        provision::verify_peer_package_generation(configuration, state_root, &output)?;
        provision::stage_existing_peer_transition(configuration, state_root, &output)?;
    }
    let root = configuration.parent().context("missing peer share directory")?;
    let direct: serde_json::Value = serde_json::from_slice(&fs::read(root.join("direct.json"))?)?;
    let pin = decode_pin(direct["server_pin"].as_str().context("missing manager pin")?)?;
    let roster = host::read_sender_roster(configuration)
        .map_err(|error| anyhow::anyhow!("invalid existing peer roster: {error:?}"))?;
    let seed: [u8; 32] = fs::read(root.join("event-key.bin"))?.try_into()
        .map_err(|_| anyhow::anyhow!("invalid existing peer key"))?;
    let signer = SigningKey::from_bytes(&seed);
    let peer = signer.verifying_key().to_bytes();
    if !roster.membership().members.contains(&peer) { bail!("peer is not in the current roster"); }
    let tcp = TcpStream::connect_timeout(&address, Duration::from_secs(30))?;
    tcp.set_read_timeout(Some(Duration::from_secs(60)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(60)))?;
    let mut stream = secure_stream_client(tcp, pin)?;
    let mut nonce = [0; 32];
    stream.read_exact(&mut nonce)?;
    let signature = signer.sign(&existing_peer_challenge(nonce, roster.membership().share,
        roster.membership().generation));
    stream.write_all(&peer)?;
    stream.write_all(&signature.to_bytes())?;
    stream.flush()?;
    let mut status = [0];
    stream.read_exact(&mut status)?;
    if status[0] == ACTIVATION_MAGIC[0] {
        if !output.try_exists()? { bail!("activation received before saved delivery"); }
        let staged = provision::stage_existing_peer_transition(configuration, state_root, &output)?;
        apply_existing_peer_activation_stream(configuration, &staged.server_configuration,
            state_root, &mut stream, Some(status[0]))?;
        return Ok(ExistingPeerProgress::from_stage(staged, true));
    }
    let temporary = tempfile::Builder::new().prefix(".p2psync-peer-delivery-").tempdir_in(&parent)?;
    receive_package_after_status(&mut stream, status[0], temporary.path())?;
    provision::verify_peer_package_generation(configuration, state_root, temporary.path())?;
    if output.try_exists()? {
        provision::verify_peer_package_generation(configuration, state_root, &output)?;
        let operation = if temporary.path().join("revocation.json").is_file() {
            "revocation.json"
        } else { "registration.json" };
        for (name, limit) in [("package.json", 4096), (operation, 16 * 1024),
            ("migration/transition.bin", 48 * 1024)] {
            if read_limited(&output.join(name), limit)? != read_limited(&temporary.path().join(name), limit)? {
                bail!("saved delivery differs from manager retry");
            }
        }
    }
    let staged = provision::stage_existing_peer_transition(configuration, state_root, temporary.path())?;
    if !output.try_exists()? {
        fs::rename(temporary.path(), &output)?;
        #[cfg(unix)] File::open(&parent)?.sync_all()?;
    }
    stream.write_all(&[VERIFIED_RECEIPT])?;
    stream.flush()?;
    Ok(ExistingPeerProgress::from_stage(staged, false))
}

fn share_signal_url(configuration: &Path) -> Result<String> {
    let root = configuration.parent().context("missing share directory")?;
    let bytes = fs::read(root.join("rtc.json"))?;
    if bytes.len() > 4096 { bail!("WebRTC configuration too large"); }
    let rtc: serde_json::Value = serde_json::from_slice(&bytes)?;
    Ok(rtc["signal_url"].as_str().context("missing signaling URL")?.to_owned())
}

fn with_manager_bridge<T>(
    signal_url: String, room: String, cancelled: &(dyn Fn() -> bool + Sync),
    status: &(dyn Fn(&str) + Sync),
    serve: impl FnOnce(TcpListener, &dyn Fn() -> bool) -> Result<T>,
) -> Result<T> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let config = BridgeConfig::direct(signal_url, room, listener.local_addr()?, BridgeMode::Connect);
    let stop = AtomicBool::new(false);
    let finished = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let bridge = scope.spawn(|| {
            let outcome = rtc::run_config(&config,
                &|| stop.load(Ordering::Relaxed) || cancelled(), status);
            finished.store(true, Ordering::Relaxed);
            outcome
        });
        let outcome = serve(listener, &|| cancelled() || finished.load(Ordering::Relaxed));
        stop.store(true, Ordering::Relaxed);
        let bridge_result = bridge.join().map_err(|_| anyhow::anyhow!("WebRTC bridge panicked"))?;
        bridge_result?;
        outcome
    })
}

fn with_client_bridge_timeout<T>(
    signal_url: String, room: String, cancelled: &(dyn Fn() -> bool + Sync),
    status: &(dyn Fn(&str) + Sync), timeout: Duration,
    fetch: impl FnOnce(SocketAddr) -> Result<T>,
) -> Result<T> {
    let reservation = TcpListener::bind("127.0.0.1:0")?;
    let address = reservation.local_addr()?;
    drop(reservation);
    let config = BridgeConfig::direct(signal_url, room, address, BridgeMode::Listen);
    let stop = AtomicBool::new(false);
    let ready = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let bridge = scope.spawn(|| rtc::run_config(&config,
            &|| stop.load(Ordering::Relaxed) || cancelled(),
            &|phase| {
                status(phase);
                if phase == "ready" { ready.store(true, Ordering::Relaxed); }
            }));
        let deadline = Instant::now() + timeout;
        let outcome = loop {
            if cancelled() { break Err(anyhow::anyhow!("join delivery cancelled")); }
            if bridge.is_finished() { break Err(anyhow::anyhow!("WebRTC bridge ended before connection")); }
            if Instant::now() >= deadline { break Err(anyhow::anyhow!("WebRTC connection timed out")); }
            if ready.load(Ordering::Relaxed) { break fetch(address); }
            std::thread::sleep(Duration::from_millis(50));
        };
        stop.store(true, Ordering::Relaxed);
        let bridge_result = bridge.join().map_err(|_| anyhow::anyhow!("WebRTC bridge panicked"))?;
        bridge_result?;
        outcome
    })
}

fn with_client_bridge<T>(
    signal_url: String, room: String, cancelled: &(dyn Fn() -> bool + Sync),
    status: &(dyn Fn(&str) + Sync), fetch: impl FnOnce(SocketAddr) -> Result<T>,
) -> Result<T> {
    with_client_bridge_timeout(signal_url, room, cancelled, status,
        Duration::from_secs(2 * 60), fetch)
}

/// Run a manager's invitation room through the existing STUN-only bridge.
/// The caller can stop waiting with `cancelled`; a verified package receipt is
/// required before this returns success.
pub fn serve_join_via_rtc_once(
    configuration: &Path, state_root: &Path, room: &str,
    cancelled: &(dyn Fn() -> bool + Sync), status: &(dyn Fn(&str) + Sync),
) -> Result<()> {
    with_manager_bridge(share_signal_url(configuration)?, room.to_owned(), cancelled, status,
        |listener, stop| serve_once_with_cancel(configuration, state_root, room, listener, stop))?;
    let root = configuration.parent().context("missing manager share directory")?;
    let prepared: provision::PreparedRegistration = serde_json::from_slice(&fs::read(
        root.join("invitations").join(format!("{room}.prepared.json")))?)?;
    provision::record_join_delivery_receipt(configuration, state_root, room, &prepared.device)
}

pub fn fetch_join_via_rtc(
    draft: &Path, output: &Path,
    cancelled: &(dyn Fn() -> bool + Sync), status: &(dyn Fn(&str) + Sync),
) -> Result<PathBuf> {
    let started: StartedJoin = serde_json::from_slice(&fs::read(draft.join("join.json"))?)?;
    with_client_bridge(started.signal_url, started.room, cancelled, status,
        |address| fetch_package(draft, address, output))
}

pub fn serve_existing_peer_via_rtc_once(
    configuration: &Path, state_root: &Path, join_room: &str, peer: [u8; 32],
    cancelled: &(dyn Fn() -> bool + Sync), status: &(dyn Fn(&str) + Sync),
) -> Result<()> {
    let roster = host::read_sender_roster(configuration)
        .map_err(|error| anyhow::anyhow!("invalid manager roster: {error:?}"))?;
    let room = existing_peer_delivery_room(roster.membership().share,
        roster.membership().generation, peer);
    with_manager_bridge(share_signal_url(configuration)?, room, cancelled, status,
        |listener, stop| serve_existing_peer_once_with_cancel(
            configuration, state_root, join_room, peer, listener, stop))?;
    provision::record_join_delivery_receipt(configuration, state_root, join_room,
        &provision::hex(&peer))
}

pub fn serve_revocation_to_existing_peer_via_rtc_once(
    configuration: &Path, state_root: &Path, removed_peer: &str, peer: [u8; 32],
    cancelled: &(dyn Fn() -> bool + Sync), status: &(dyn Fn(&str) + Sync),
) -> Result<()> {
    let roster = host::read_sender_roster(configuration)
        .map_err(|error| anyhow::anyhow!("invalid manager roster: {error:?}"))?;
    let room = existing_peer_delivery_room(roster.membership().share,
        roster.membership().generation, peer);
    with_manager_bridge(share_signal_url(configuration)?, room, cancelled, status,
        |listener, stop| serve_revocation_to_existing_peer_once_with_cancel(
            configuration, state_root, removed_peer, peer, listener, stop))?;
    provision::record_revocation_delivery_receipt(configuration, state_root, removed_peer,
        &provision::hex(&peer))
}

pub fn fetch_existing_peer_via_rtc(
    configuration: &Path, state_root: &Path, output: &Path,
    cancelled: &(dyn Fn() -> bool + Sync), status: &(dyn Fn(&str) + Sync),
) -> Result<ExistingPeerProgress> {
    if let Some(active) = existing_peer_locally_active(configuration, state_root)? {
        return Ok(active);
    }
    let roster = host::read_sender_roster(configuration)
        .map_err(|error| anyhow::anyhow!("invalid existing peer roster: {error:?}"))?;
    let root = configuration.parent().context("missing peer share directory")?;
    let seed: [u8; 32] = fs::read(root.join("event-key.bin"))?.try_into()
        .map_err(|_| anyhow::anyhow!("invalid existing peer key"))?;
    let peer = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let room = existing_peer_delivery_room(roster.membership().share,
        roster.membership().generation, peer);
    with_client_bridge(share_signal_url(configuration)?, room, cancelled, status,
        |address| fetch_existing_peer_generation(configuration, state_root, address, output))
}

fn activation_material(current: &Path, state_root: &Path, peer: [u8; 32])
    -> Result<(PathBuf, [u8; 16], u64, u64, [u8; 32])>
{
    let root = current.parent().context("missing active manager directory")?;
    let config: serde_json::Value = serde_json::from_slice(&fs::read(current)?)?;
    let migration = &config["migration"];
    let previous = root.join(migration["previous_server"].as_str()
        .context("missing previous generation")?);
    let administrator = root.join(migration["administrator_public_key"].as_str()
        .context("missing generation authority")?);
    let bundle = root.join(migration["bundle"].as_str().context("missing migration bundle")?);
    host::verify_generation_bundle(&previous, current, &administrator, &bundle)
        .map_err(|error| anyhow::anyhow!("invalid active migration: {error:?}"))?;
    let old = host::read_sender_roster(&previous)
        .map_err(|error| anyhow::anyhow!("invalid old roster: {error:?}"))?;
    let new = host::read_sender_roster(current)
        .map_err(|error| anyhow::anyhow!("invalid active roster: {error:?}"))?;
    if !old.membership().members.contains(&peer)
        || !new.membership().members.contains(&peer)
        || old.membership().generation.checked_add(1) != Some(new.membership().generation) {
        bail!("peer is not retained in the active generation");
    }
    let transition = fs::read(bundle.join("transition.bin"))?;
    if transition.is_empty() || transition.len() > 48 * 1024 {
        bail!("invalid active transition");
    }
    let digest = crate::sha256(&transition);
    require_active_generation(current, state_root, digest)?;
    Ok((previous, old.membership().share, old.membership().generation,
        new.membership().generation, digest))
}

fn require_active_generation(current: &Path, state_root: &Path, digest: [u8; 32])
    -> Result<()>
{
    let config: serde_json::Value = serde_json::from_slice(&fs::read(current)?)?;
    let share = config["share"].as_str().context("missing active share ID")?;
    let generation = config["generation"].as_u64().context("missing active generation")?;
    let mut expected = [0; 40];
    expected[..8].copy_from_slice(&generation.to_be_bytes());
    expected[8..].copy_from_slice(&digest);
    let marker = state_root.join(share.to_ascii_lowercase()).join("active-generation");
    let actual = fs::read(marker)?;
    if actual != expected { bail!("manager has not activated the signed generation"); }
    drop(host::Sender::open(current, state_root)
        .map_err(|error| anyhow::anyhow!("activated generation is unusable: {error:?}"))?);
    Ok(())
}

pub fn serve_existing_peer_activation_once(
    current: &Path, state_root: &Path, peer: [u8; 32],
    listener: TcpListener, cancelled: &dyn Fn() -> bool,
) -> Result<()> {
    if !listener.local_addr()?.ip().is_loopback() { bail!("activation listener must bind loopback"); }
    let (previous, share, old_generation, new_generation, digest) =
        activation_material(current, state_root, peer)?;
    let old_root = previous.parent().context("missing old manager directory")?;
    let manager_seed: [u8; 32] = fs::read(old_root.join("event-key.bin"))?.try_into()
        .map_err(|_| anyhow::anyhow!("invalid manager event key"))?;
    if SigningKey::from_bytes(&manager_seed).verifying_key().to_bytes() == peer {
        bail!("cannot notify the local manager");
    }
    let tcp = accept_until_cancelled(&listener, cancelled)?;
    tcp.set_read_timeout(Some(Duration::from_secs(60)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(60)))?;
    let mut stream = secure_stream_server(tcp, current)?;
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|error| anyhow::anyhow!("random challenge: {error}"))?;
    stream.write_all(&nonce)?;
    stream.flush()?;
    let mut claimant = [0; 32];
    let mut signature = [0; 64];
    stream.read_exact(&mut claimant)?;
    stream.read_exact(&mut signature)?;
    if claimant != peer { bail!("unexpected activation peer"); }
    VerifyingKey::from_bytes(&peer)?.verify(
        &existing_peer_challenge(nonce, share, old_generation),
        &Signature::from_bytes(&signature))?;
    stream.write_all(ACTIVATION_MAGIC)?;
    stream.write_all(&new_generation.to_be_bytes())?;
    stream.write_all(&digest)?;
    stream.flush()?;
    let mut receipt = [0];
    stream.read_exact(&mut receipt)?;
    if receipt != [VERIFIED_RECEIPT] { bail!("peer did not activate the generation"); }
    Ok(())
}

pub fn apply_existing_peer_activation_once(
    previous: &Path, staged: &Path, state_root: &Path, address: SocketAddr,
) -> Result<()> {
    if !address.ip().is_loopback() { bail!("activation bridge must listen on loopback"); }
    let old = host::read_sender_roster(previous)
        .map_err(|error| anyhow::anyhow!("invalid old roster: {error:?}"))?;
    let root = previous.parent().context("missing peer share directory")?;
    let direct: serde_json::Value = serde_json::from_slice(&fs::read(root.join("direct.json"))?)?;
    let pin = decode_pin(direct["server_pin"].as_str().context("missing manager pin")?)?;
    let seed: [u8; 32] = fs::read(root.join("event-key.bin"))?.try_into()
        .map_err(|_| anyhow::anyhow!("invalid existing peer key"))?;
    let signer = SigningKey::from_bytes(&seed);
    let peer = signer.verifying_key().to_bytes();
    if !old.membership().members.contains(&peer) { bail!("peer is not in the old roster"); }
    let tcp = TcpStream::connect_timeout(&address, Duration::from_secs(30))?;
    tcp.set_read_timeout(Some(Duration::from_secs(60)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(60)))?;
    let mut stream = secure_stream_client(tcp, pin)?;
    let mut nonce = [0; 32];
    stream.read_exact(&mut nonce)?;
    let signature = signer.sign(&existing_peer_challenge(nonce, old.membership().share,
        old.membership().generation));
    stream.write_all(&peer)?;
    stream.write_all(&signature.to_bytes())?;
    stream.flush()?;
    apply_existing_peer_activation_stream(previous, staged, state_root, &mut stream, None)
}

fn apply_existing_peer_activation_stream(
    previous: &Path, staged: &Path, state_root: &Path,
    stream: &mut (impl Read + Write), first_magic_byte: Option<u8>,
) -> Result<()> {
    let mut magic = [0; 16];
    let mut generation = [0; 8];
    let mut digest = [0; 32];
    if let Some(first) = first_magic_byte {
        magic[0] = first;
        stream.read_exact(&mut magic[1..])?;
    } else {
        stream.read_exact(&mut magic)?;
    }
    stream.read_exact(&mut generation)?;
    stream.read_exact(&mut digest)?;
    if &magic != ACTIVATION_MAGIC { bail!("invalid activation notice"); }
    let staged_root = staged.parent().context("missing staged peer directory")?;
    let next: serde_json::Value = serde_json::from_slice(&fs::read(staged)?)?;
    let bundle = staged_root.join(next["migration"]["bundle"].as_str()
        .context("missing staged migration bundle")?);
    let transition = fs::read(bundle.join("transition.bin"))?;
    if transition.is_empty() || transition.len() > 48 * 1024
        || next["generation"].as_u64() != Some(u64::from_be_bytes(generation))
        || crate::sha256(&transition) != digest {
        bail!("activation notice differs from the staged generation");
    }
    host::activate_verified_generation(previous, staged, state_root)
        .map_err(|error| anyhow::anyhow!("could not activate peer generation: {error:?}"))?;
    stream.write_all(&[VERIFIED_RECEIPT])?;
    stream.flush()?;
    Ok(())
}

pub fn serve_existing_peer_activation_via_rtc_once(
    current: &Path, state_root: &Path, peer: [u8; 32],
    cancelled: &(dyn Fn() -> bool + Sync), status: &(dyn Fn(&str) + Sync),
) -> Result<()> {
    let (_, share, old_generation, _, _) = activation_material(current, state_root, peer)?;
    let room = existing_peer_delivery_room(share, old_generation, peer);
    with_manager_bridge(share_signal_url(current)?, room, cancelled, status,
        |listener, stop| serve_existing_peer_activation_once(current, state_root,
            peer, listener, stop))
}

pub fn apply_existing_peer_activation_via_rtc(
    previous: &Path, staged: &Path, state_root: &Path,
    cancelled: &(dyn Fn() -> bool + Sync), status: &(dyn Fn(&str) + Sync),
) -> Result<()> {
    let old = host::read_sender_roster(previous)
        .map_err(|error| anyhow::anyhow!("invalid old roster: {error:?}"))?;
    let root = previous.parent().context("missing peer share directory")?;
    let seed: [u8; 32] = fs::read(root.join("event-key.bin"))?.try_into()
        .map_err(|_| anyhow::anyhow!("invalid existing peer key"))?;
    let peer = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let room = existing_peer_delivery_room(old.membership().share,
        old.membership().generation, peer);
    with_client_bridge(share_signal_url(previous)?, room, cancelled, status,
        |address| apply_existing_peer_activation_once(previous, staged, state_root, address))
}

fn new_peer_challenge(nonce: [u8; 32], share: [u8; 16], generation: u64,
    room: [u8; 16]) -> Vec<u8>
{
    let mut bytes = NEW_PEER_ACTIVE_DOMAIN.to_vec();
    bytes.extend_from_slice(&nonce);
    bytes.extend_from_slice(&share);
    bytes.extend_from_slice(&generation.to_be_bytes());
    bytes.extend_from_slice(&room);
    bytes
}

fn new_peer_activation_material(previous: &Path, current: &Path, state_root: &Path,
    room: &str) -> Result<([u8; 32], [u8; 16], u64, [u8; 32])>
{
    provision::parse_hex::<16>(room)?;
    let current_root = current.parent().context("missing active manager directory")?;
    let previous_root = previous.parent().context("missing previous manager directory")?;
    let config: serde_json::Value = serde_json::from_slice(&fs::read(current)?)?;
    let migration = &config["migration"];
    let bundle = current_root.join(migration["bundle"].as_str()
        .context("missing active migration bundle")?);
    host::verify_generation_bundle(previous, current,
        &current_root.join(migration["administrator_public_key"].as_str()
            .context("missing generation authority")?), &bundle)
        .map_err(|error| anyhow::anyhow!("invalid activated join: {error:?}"))?;
    let prepared: provision::PreparedRegistration = serde_json::from_slice(&fs::read(
        previous_root.join("invitations").join(format!("{room}.prepared.json")))?)?;
    let peer = provision::parse_hex::<32>(&prepared.device)?;
    let old = host::read_sender_roster(previous)
        .map_err(|error| anyhow::anyhow!("invalid old roster: {error:?}"))?;
    let new = host::read_sender_roster(current)
        .map_err(|error| anyhow::anyhow!("invalid new roster: {error:?}"))?;
    if old.membership().members.contains(&peer)
        || !new.membership().members.contains(&peer)
        || old.membership().share != new.membership().share
        || old.membership().generation.checked_add(1) != Some(new.membership().generation) {
        bail!("new device is not admitted by this active generation");
    }
    let transition = fs::read(bundle.join("transition.bin"))?;
    if transition.is_empty() || transition.len() > 48 * 1024 {
        bail!("invalid active transition");
    }
    let digest = crate::sha256(&transition);
    require_active_generation(current, state_root, digest)?;
    Ok((peer, new.membership().share, new.membership().generation,
        digest))
}

fn has_local_activation_receipt(draft: &Path, joined: &Path, state_root: &Path)
    -> Result<bool>
{
    let started: StartedJoin = serde_json::from_slice(&fs::read(draft.join("join.json"))?)?;
    let root = joined.parent().context("missing joined share directory")?;
    let config: serde_json::Value = serde_json::from_slice(&fs::read(joined)?)?;
    let direct: serde_json::Value = serde_json::from_slice(&fs::read(root.join("direct.json"))?)?;
    let generation = started.invitation_generation.checked_add(1)
        .context("generation overflow")?;
    if config["share"] != started.share || config["generation"].as_u64() != Some(generation)
        || direct["server_pin"] != started.manager_certificate_pin {
        bail!("joined share differs from signed invitation");
    }
    let transition = fs::read(root.join("migration/transition.bin"))?;
    if transition.is_empty() || transition.len() > 48 * 1024 {
        bail!("invalid joined transition");
    }
    let mut expected = [0; 40];
    expected[..8].copy_from_slice(&generation.to_be_bytes());
    expected[8..].copy_from_slice(&crate::sha256(&transition));
    let marker = root.join("activation-confirmed.bin");
    if !marker.try_exists()? { return Ok(false); }
    if fs::read(marker)? != expected { bail!("joined activation receipt changed"); }
    drop(host::Sender::open(joined, state_root)
        .map_err(|error| anyhow::anyhow!("confirmed generation is unusable: {error:?}"))?);
    Ok(true)
}

/// Confirm that the manager actually activated the joined generation. The
/// joining device signs a fresh challenge, and the manager waits for its ACK.
pub fn serve_new_peer_activation_once(
    previous: &Path, current: &Path, state_root: &Path, room: &str,
    listener: TcpListener, cancelled: &dyn Fn() -> bool,
) -> Result<()> {
    if !listener.local_addr()?.ip().is_loopback() { bail!("activation listener must bind loopback"); }
    let (peer, share, generation, digest) =
        new_peer_activation_material(previous, current, state_root, room)?;
    let room_bytes = provision::parse_hex::<16>(room)?;
    let tcp = accept_until_cancelled(&listener, cancelled)?;
    tcp.set_read_timeout(Some(Duration::from_secs(60)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(60)))?;
    let mut stream = secure_stream_server(tcp, current)?;
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|error| anyhow::anyhow!("random challenge: {error}"))?;
    stream.write_all(&nonce)?;
    stream.flush()?;
    let mut claimant = [0; 32];
    let mut signature = [0; 64];
    stream.read_exact(&mut claimant)?;
    stream.read_exact(&mut signature)?;
    if claimant != peer { bail!("unexpected joining device"); }
    VerifyingKey::from_bytes(&peer)?.verify(
        &new_peer_challenge(nonce, share, generation, room_bytes),
        &Signature::from_bytes(&signature))?;
    stream.write_all(ACTIVATION_MAGIC)?;
    stream.write_all(&generation.to_be_bytes())?;
    stream.write_all(&digest)?;
    stream.flush()?;
    let mut receipt = [0];
    stream.read_exact(&mut receipt)?;
    if receipt != [VERIFIED_RECEIPT] { bail!("joining device did not confirm activation"); }
    Ok(())
}

pub fn confirm_new_peer_activation_once(
    draft: &Path, joined: &Path, state_root: &Path, address: SocketAddr,
) -> Result<()> {
    if !address.ip().is_loopback() { bail!("activation bridge must listen on loopback"); }
    let started: StartedJoin = serde_json::from_slice(&fs::read(draft.join("join.json"))?)?;
    let root = joined.parent().context("missing joined share directory")?;
    let direct: serde_json::Value = serde_json::from_slice(&fs::read(root.join("direct.json"))?)?;
    let pin = decode_pin(direct["server_pin"].as_str().context("missing manager pin")?)?;
    if pin != provision::parse_hex::<32>(&started.manager_certificate_pin)? {
        bail!("joined share manager pin changed");
    }
    let seed: [u8; 32] = fs::read(root.join("event-key.bin"))?.try_into()
        .map_err(|_| anyhow::anyhow!("invalid joined device key"))?;
    let signer = SigningKey::from_bytes(&seed);
    let peer = signer.verifying_key().to_bytes();
    if peer != provision::parse_hex::<32>(&started.peer)? { bail!("joined device key changed"); }
    let share = provision::parse_hex::<16>(&started.share)?;
    let generation = started.invitation_generation.checked_add(1)
        .context("generation overflow")?;
    let room = provision::parse_hex::<16>(&started.room)?;
    let tcp = TcpStream::connect_timeout(&address, Duration::from_secs(30))?;
    tcp.set_read_timeout(Some(Duration::from_secs(60)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(60)))?;
    let mut stream = secure_stream_client(tcp, pin)?;
    let mut nonce = [0; 32];
    stream.read_exact(&mut nonce)?;
    let signature = signer.sign(&new_peer_challenge(nonce, share, generation, room));
    stream.write_all(&peer)?;
    stream.write_all(&signature.to_bytes())?;
    stream.flush()?;
    let mut magic = [0; 16];
    let mut announced_generation = [0; 8];
    let mut digest = [0; 32];
    stream.read_exact(&mut magic)?;
    stream.read_exact(&mut announced_generation)?;
    stream.read_exact(&mut digest)?;
    let config: serde_json::Value = serde_json::from_slice(&fs::read(joined)?)?;
    let transition = fs::read(root.join("migration/transition.bin"))?;
    if &magic != ACTIVATION_MAGIC || config["share"] != started.share
        || config["generation"].as_u64() != Some(generation)
        || u64::from_be_bytes(announced_generation) != generation
        || transition.is_empty() || transition.len() > 48 * 1024
        || crate::sha256(&transition) != digest {
        bail!("manager activation differs from joined share");
    }
    drop(host::Sender::open(joined, state_root)
        .map_err(|error| anyhow::anyhow!("could not open joined generation: {error:?}"))?);
    let marker = root.join("activation-confirmed.bin");
    let mut receipt = [0; 40];
    receipt[..8].copy_from_slice(&generation.to_be_bytes());
    receipt[8..].copy_from_slice(&digest);
    if marker.try_exists()? {
        if fs::read(&marker)? != receipt { bail!("joined activation receipt changed"); }
    } else {
        let mut temporary = tempfile::NamedTempFile::new_in(root)?;
        temporary.write_all(&receipt)?;
        temporary.as_file().sync_all()?;
        match temporary.persist_noclobber(&marker) {
            Ok(_) => (),
            Err(_error) if marker.try_exists()? && fs::read(&marker)? == receipt => (),
            Err(error) => return Err(error.error.into()),
        }
    }
    stream.write_all(&[VERIFIED_RECEIPT])?;
    stream.flush()?;
    Ok(())
}

pub fn serve_new_peer_activation_via_rtc_once(
    previous: &Path, current: &Path, state_root: &Path, room: &str,
    cancelled: &(dyn Fn() -> bool + Sync), status: &(dyn Fn(&str) + Sync),
) -> Result<()> {
    new_peer_activation_material(previous, current, state_root, room)?;
    with_manager_bridge(share_signal_url(current)?, room.to_owned(), cancelled, status,
        |listener, stop| serve_new_peer_activation_once(previous, current, state_root,
            room, listener, stop))
}

pub fn confirm_new_peer_activation_via_rtc(
    draft: &Path, joined: &Path, state_root: &Path,
    cancelled: &(dyn Fn() -> bool + Sync), status: &(dyn Fn(&str) + Sync),
) -> Result<()> {
    let already_confirmed = has_local_activation_receipt(draft, joined, state_root)?;
    let started: StartedJoin = serde_json::from_slice(&fs::read(draft.join("join.json"))?)?;
    let timeout = if already_confirmed { Duration::from_secs(30) }
        else { Duration::from_secs(2 * 60) };
    let result = with_client_bridge_timeout(started.signal_url, started.room, cancelled, status,
        timeout,
        |address| confirm_new_peer_activation_once(draft, joined, state_root, address));
    if result.is_err() && already_confirmed && !cancelled() {
        return Ok(());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth::Role, host::Sender};

    #[test]
    fn cancelled_join_bridge_returns_without_waiting_for_a_remote_peer() {
        let start = Instant::now();
        assert!(with_client_bridge(provision::DEFAULT_SIGNAL_URL.to_owned(),
            "0".repeat(32), &|| true, &|_| {}, |_| -> Result<()> {
                panic!("cancelled join must not fetch a package")
            }).is_err());
        assert!(with_manager_bridge(provision::DEFAULT_SIGNAL_URL.to_owned(),
            "1".repeat(32), &|| true, &|_| {}, |listener, stop| {
                accept_until_cancelled(&listener, stop).map(|_| ())
            }).is_err());
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    #[ignore = "requires live Cloudflare signaling and WebRTC"]
    fn live_join_uses_the_existing_webrtc_bridge() {
        let root = tempfile::tempdir().unwrap();
        let manager = provision::create_share(&root.path().join("manager"), "Windows").unwrap();
        let state = root.path().join("manager-state");
        drop(Sender::open(&manager.server_configuration, &state).unwrap());
        let invite = provision::issue_invitation(&manager.server_configuration, Role::Reader,
            600, provision::DEFAULT_SIGNAL_URL).unwrap();
        let draft = root.path().join("draft");
        provision::begin_join(&invite.key, "iPhone", &draft).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let manager_stop = stop.clone();
        let manager_room = invite.room.clone();
        let manager_config = manager.server_configuration.clone();
        let manager_state = state.clone();
        let manager_thread = std::thread::spawn(move ||
            serve_join_via_rtc_once(&manager_config, &manager_state, &manager_room,
                &|| manager_stop.load(Ordering::Relaxed), &|_| {}));
        let received = fetch_join_via_rtc(&draft, &root.path().join("received"),
            &|| stop.load(Ordering::Relaxed), &|_| {});
        stop.store(true, Ordering::Relaxed);
        let served = manager_thread.join().unwrap();
        let package = received.unwrap();
        served.unwrap();
        assert_eq!(provision::verify_join_package(&draft, &package).unwrap().generation, 2);
        assert!(provision::join_readiness(&manager.server_configuration,
            &state, &invite.room).unwrap().ready);
    }

    #[test]
    #[ignore = "requires live Cloudflare signaling and WebRTC"]
    fn live_existing_peer_delivery_uses_the_webrtc_bridge() {
        let root = tempfile::tempdir().unwrap();
        let manager = provision::create_share(&root.path().join("manager"), "Windows").unwrap();
        let manager_state = root.path().join("manager-state");
        drop(Sender::open(&manager.server_configuration, &manager_state).unwrap());
        let first = provision::issue_invitation(&manager.server_configuration, Role::Reader,
            600, provision::DEFAULT_SIGNAL_URL).unwrap();
        let draft = root.path().join("first-draft");
        provision::begin_join(&first.key, "existing peer", &draft).unwrap();
        provision::prepare_registration(&manager.server_configuration,
            &fs::read(draft.join("join-request.bin")).unwrap()).unwrap();
        let first_package = provision::export_join_package(&manager.server_configuration,
            &manager_state, &first.room).unwrap();
        let joined = provision::accept_join_package(&draft, &first_package,
            &root.path().join("joined")).unwrap();
        let first_stage = provision::stage_join_generation(&manager.server_configuration,
            &manager_state, &first.room).unwrap();
        host::activate_verified_generation(&manager.server_configuration,
            &first_stage.configuration, &manager_state).unwrap();
        let peer_state = root.path().join("peer-state");
        drop(Sender::open(&joined.server_configuration, &peer_state).unwrap());
        let second = provision::issue_invitation(&first_stage.configuration, Role::Writer,
            600, provision::DEFAULT_SIGNAL_URL).unwrap();
        let second_draft = root.path().join("second-draft");
        provision::begin_join(&second.key, "new peer", &second_draft).unwrap();
        provision::prepare_registration(&first_stage.configuration,
            &fs::read(second_draft.join("join-request.bin")).unwrap()).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let manager_stop = stop.clone();
        let manager_room = second.room.clone();
        let manager_config = first_stage.configuration.clone();
        let delivery_state = manager_state.clone();
        let peer = provision::parse_hex::<32>(&joined.peer).unwrap();
        let manager_thread = std::thread::spawn(move ||
            serve_existing_peer_via_rtc_once(&manager_config, &delivery_state,
                &manager_room, peer, &|| manager_stop.load(Ordering::Relaxed), &|_| {}));
        let staged = fetch_existing_peer_via_rtc(&joined.server_configuration, &peer_state,
            &root.path().join("received"), &|| stop.load(Ordering::Relaxed), &|_| {});
        stop.store(true, Ordering::Relaxed);
        let served = manager_thread.join().unwrap();
        let staged = staged.unwrap();
        served.unwrap();
        assert_eq!(staged.generation, 3);
        let readiness = provision::join_readiness(&first_stage.configuration,
            &manager_state, &second.room).unwrap();
        assert!(!readiness.ready);
        assert!(readiness.received.contains(&joined.peer));
        let second_package = provision::export_join_package(&first_stage.configuration,
            &manager_state, &second.room).unwrap();
        let second_joined = provision::accept_join_package(&second_draft, &second_package,
            &root.path().join("second-joined")).unwrap();
        provision::record_join_delivery_receipt(&first_stage.configuration,
            &manager_state, &second.room, &second_joined.peer).unwrap();
        let active = provision::activate_ready_join_generation(&first_stage.configuration,
            &manager_state, &second.room).unwrap();
        let active_for_revocation = active.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let manager_stop = stop.clone();
        let delivery_state = manager_state.clone();
        let manager_thread = std::thread::spawn(move ||
            serve_existing_peer_activation_via_rtc_once(&active, &delivery_state,
                peer, &|| manager_stop.load(Ordering::Relaxed), &|_| {}));
        let activated = apply_existing_peer_activation_via_rtc(&joined.server_configuration,
            &staged.server_configuration, &peer_state,
            &|| stop.load(Ordering::Relaxed), &|_| {});
        stop.store(true, Ordering::Relaxed);
        activated.unwrap();
        manager_thread.join().unwrap().unwrap();
        drop(Sender::open(&staged.server_configuration, &peer_state).unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let manager_stop = stop.clone();
        let delivery_state = manager_state.clone();
        let removed = second_joined.peer.clone();
        let manager_config = active_for_revocation.clone();
        let manager_thread = std::thread::spawn(move ||
            serve_revocation_to_existing_peer_via_rtc_once(&manager_config, &delivery_state,
                &removed, peer, &|| manager_stop.load(Ordering::Relaxed), &|_| {}));
        let revoked_stage = fetch_existing_peer_via_rtc(&staged.server_configuration, &peer_state,
            &root.path().join("received-revocation"), &|| stop.load(Ordering::Relaxed), &|_| {});
        stop.store(true, Ordering::Relaxed);
        let revoked_stage = revoked_stage.unwrap();
        manager_thread.join().unwrap().unwrap();
        assert_eq!(revoked_stage.generation, 4);
        assert!(provision::revocation_readiness(&active_for_revocation, &manager_state,
            &second_joined.peer).unwrap().ready);
        let active_revoked = provision::activate_ready_peer_revocation(&active_for_revocation,
            &manager_state, &second_joined.peer).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let manager_stop = stop.clone();
        let delivery_state = manager_state.clone();
        let manager_thread = std::thread::spawn(move ||
            serve_existing_peer_activation_via_rtc_once(&active_revoked, &delivery_state,
                peer, &|| manager_stop.load(Ordering::Relaxed), &|_| {}));
        let activated = apply_existing_peer_activation_via_rtc(&staged.server_configuration,
            &revoked_stage.server_configuration, &peer_state,
            &|| stop.load(Ordering::Relaxed), &|_| {});
        stop.store(true, Ordering::Relaxed);
        activated.unwrap();
        manager_thread.join().unwrap().unwrap();
        drop(Sender::open(&revoked_stage.server_configuration, &peer_state).unwrap());
    }

    #[test]
    fn existing_peer_receives_and_stages_next_generation_over_pinned_tls() {
        let root = tempfile::tempdir().unwrap();
        let manager = provision::create_share(&root.path().join("manager"), "Windows").unwrap();
        let manager_state = root.path().join("manager-state");
        drop(Sender::open(&manager.server_configuration, &manager_state).unwrap());
        let first = provision::issue_invitation(&manager.server_configuration, Role::Reader,
            600, provision::DEFAULT_SIGNAL_URL).unwrap();
        let first_draft = root.path().join("first-draft");
        provision::begin_join(&first.key, "iPhone", &first_draft).unwrap();
        provision::prepare_registration(&manager.server_configuration,
            &fs::read(first_draft.join("join-request.bin")).unwrap()).unwrap();
        let first_package = provision::export_join_package(&manager.server_configuration,
            &manager_state, &first.room).unwrap();
        let joined = provision::accept_join_package(&first_draft, &first_package,
            &root.path().join("joined")).unwrap();
        let first_stage = provision::stage_join_generation(&manager.server_configuration,
            &manager_state, &first.room).unwrap();
        host::activate_verified_generation(&manager.server_configuration,
            &first_stage.configuration, &manager_state).unwrap();
        let peer_state = root.path().join("peer-state");
        drop(Sender::open(&joined.server_configuration, &peer_state).unwrap());
        let second = provision::issue_invitation(&first_stage.configuration, Role::Writer,
            600, provision::DEFAULT_SIGNAL_URL).unwrap();
        let second_draft = root.path().join("second-draft");
        provision::begin_join(&second.key, "new Windows", &second_draft).unwrap();
        provision::prepare_registration(&first_stage.configuration,
            &fs::read(second_draft.join("join-request.bin")).unwrap()).unwrap();
        let existing_id = provision::parse_hex::<32>(&joined.peer).unwrap();
        let share = provision::parse_hex::<16>(&manager.share).unwrap();
        assert_ne!(existing_peer_delivery_room(share, 2, existing_id),
            existing_peer_delivery_room(share, 3, existing_id));
        let refused_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let refused_address = refused_listener.local_addr().unwrap();
        let refused_config = first_stage.configuration.clone();
        let refused_state = manager_state.clone();
        let refused_room = second.room.clone();
        let refused_server = std::thread::spawn(move ||
            serve_existing_peer_once(&refused_config, &refused_state, &refused_room,
                existing_id, refused_listener));
        let manager_pin = crate::sha256(&fs::read(first_package.join("manager-certificate.der")).unwrap());
        let mut unregistered = secure_stream_client(TcpStream::connect(refused_address).unwrap(),
            manager_pin).unwrap();
        let mut challenge = [0; 32];
        unregistered.read_exact(&mut challenge).unwrap();
        unregistered.write_all(&[0; 96]).unwrap();
        drop(unregistered);
        assert!(refused_server.join().unwrap().is_err());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let room = second.room.clone();
        let manager_config = first_stage.configuration.clone();
        let manager_thread = std::thread::spawn(move ||
            serve_existing_peer_once(&manager_config, &manager_state, &room,
                existing_id, listener));
        let original_key = fs::read(root.path().join("joined/event-key.bin")).unwrap();
        let staged = fetch_existing_peer_generation(&joined.server_configuration, &peer_state,
            address, &root.path().join("received-peer-package")).unwrap();
        manager_thread.join().unwrap().unwrap();
        assert_eq!(staged.generation, 3);
        assert!(!staged.activated);
        assert_eq!(fs::read(staged.server_configuration.parent().unwrap()
            .join("event-key.bin")).unwrap(), original_key);
        let saved_transition = fs::read(root.path().join(
            "received-peer-package/migration/transition.bin")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let retry_config = first_stage.configuration.clone();
        let retry_state = root.path().join("manager-state");
        let retry_room = second.room.clone();
        let retry_server = std::thread::spawn(move ||
            serve_existing_peer_once(&retry_config, &retry_state, &retry_room,
                existing_id, listener));
        let retried = fetch_existing_peer_generation(&joined.server_configuration, &peer_state,
            address, &root.path().join("received-peer-package")).unwrap();
        retry_server.join().unwrap().unwrap();
        assert_eq!(retried.server_configuration, staged.server_configuration);
        assert!(!retried.activated);
        assert_eq!(fs::read(root.path().join("received-peer-package/migration/transition.bin"))
            .unwrap(), saved_transition);
        let manager_state = root.path().join("manager-state");
        let next_manager = provision::stage_join_generation(&first_stage.configuration,
            &manager_state, &second.room).unwrap();
        let premature = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(serve_existing_peer_activation_once(&next_manager.configuration,
            &manager_state, existing_id, premature, &|| false).is_err());
        let second_package = provision::export_join_package(&first_stage.configuration,
            &manager_state, &second.room).unwrap();
        let second_joined = provision::accept_join_package(&second_draft, &second_package,
            &root.path().join("second-joined")).unwrap();
        provision::record_join_delivery_receipt(&first_stage.configuration,
            &manager_state, &second.room, &second_joined.peer).unwrap();
        provision::record_join_delivery_receipt(&first_stage.configuration,
            &manager_state, &second.room, &joined.peer).unwrap();
        let active = provision::activate_ready_join_generation(&first_stage.configuration,
            &manager_state, &second.room).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let retry_active = active.clone();
        let manager_thread = std::thread::spawn(move ||
            serve_existing_peer_activation_once(&active, &manager_state,
                existing_id, listener, &|| false));
        let resumed = fetch_existing_peer_generation(&joined.server_configuration, &peer_state,
            address, &root.path().join("received-peer-package")).unwrap();
        assert!(resumed.activated);
        assert_eq!(resumed.server_configuration, staged.server_configuration);
        manager_thread.join().unwrap().unwrap();
        // A lost acknowledgement can be retried without changing old data.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let manager_state = root.path().join("manager-state");
        let revocation_active = retry_active.clone();
        let manager_thread = std::thread::spawn(move ||
            serve_existing_peer_activation_once(&retry_active, &manager_state,
                existing_id, listener, &|| false));
        apply_existing_peer_activation_once(&joined.server_configuration,
            &staged.server_configuration, &peer_state, address).unwrap();
        manager_thread.join().unwrap().unwrap();
        let offline_resume = fetch_existing_peer_generation(&joined.server_configuration,
            &peer_state, address, &root.path().join("received-peer-package")).unwrap();
        assert!(offline_resume.activated);
        let offline_via_rtc = fetch_existing_peer_via_rtc(&joined.server_configuration,
            &peer_state, &root.path().join("received-peer-package"), &|| false, &|_| {}).unwrap();
        assert!(offline_via_rtc.activated);
        drop(Sender::open(&staged.server_configuration, &peer_state).unwrap());
        assert!(Sender::open(&joined.server_configuration, &peer_state).is_err());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let manager_state = root.path().join("manager-state");
        let removed = second_joined.peer.clone();
        let active_before_revocation = revocation_active.clone();
        let server = std::thread::spawn(move ||
            serve_revocation_to_existing_peer_once(&revocation_active, &manager_state,
                &removed, existing_id, listener));
        let retained = fetch_existing_peer_generation(&staged.server_configuration,
            &peer_state, address, &root.path().join("received-revocation")).unwrap();
        server.join().unwrap().unwrap();
        assert_eq!(retained.generation, 4);
        assert!(!retained.activated);
        let peers = provision::list_peers(&retained.server_configuration).unwrap();
        assert!(peers.peers.iter().all(|peer| peer.peer != second_joined.peer));
        let manager_state = root.path().join("manager-state");
        assert!(!provision::revocation_readiness(&active_before_revocation, &manager_state,
            &second_joined.peer).unwrap().ready);
        assert!(provision::activate_ready_peer_revocation(&active_before_revocation,
            &manager_state, &second_joined.peer).is_err());
        provision::record_revocation_delivery_receipt(&active_before_revocation,
            &manager_state, &second_joined.peer, &joined.peer).unwrap();
        assert!(provision::revocation_readiness(&active_before_revocation, &manager_state,
            &second_joined.peer).unwrap().ready);
        let active_revoked = provision::activate_ready_peer_revocation(&active_before_revocation,
            &manager_state, &second_joined.peer).unwrap();
        assert_eq!(provision::activate_ready_peer_revocation(&active_before_revocation,
            &manager_state, &second_joined.peer).unwrap(), active_revoked);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move ||
            serve_existing_peer_activation_once(&active_revoked, &manager_state,
                existing_id, listener, &|| false));
        apply_existing_peer_activation_once(&staged.server_configuration,
            &retained.server_configuration, &peer_state, address).unwrap();
        server.join().unwrap().unwrap();
        drop(Sender::open(&retained.server_configuration, &peer_state).unwrap());
    }

    #[test]
    fn joining_device_confirms_only_the_activated_signed_generation() {
        let root = tempfile::tempdir().unwrap();
        let manager = provision::create_share(&root.path().join("manager"), "Windows").unwrap();
        let state = root.path().join("manager-state");
        let source = root.path().join("joined-sync.tja");
        fs::write(&source, b"joined generation file").unwrap();
        let mut initial_sender = Sender::open(&manager.server_configuration, &state).unwrap();
        initial_sender.publish(&source).unwrap();
        drop(initial_sender);
        let invite = provision::issue_invitation(&manager.server_configuration, Role::Reader,
            600, provision::DEFAULT_SIGNAL_URL).unwrap();
        let draft = root.path().join("draft");
        provision::begin_join(&invite.key, "iPhone", &draft).unwrap();
        provision::prepare_registration(&manager.server_configuration,
            &fs::read(draft.join("join-request.bin")).unwrap()).unwrap();
        let package = provision::export_join_package(&manager.server_configuration,
            &state, &invite.room).unwrap();
        let joined = provision::accept_join_package(&draft, &package,
            &root.path().join("joined")).unwrap();
        provision::record_join_delivery_receipt(&manager.server_configuration,
            &state, &invite.room, &joined.peer).unwrap();
        let staged = provision::stage_join_generation(&manager.server_configuration,
            &state, &invite.room).unwrap();
        assert!(new_peer_activation_material(&manager.server_configuration,
            &staged.configuration, &state, &invite.room).is_err());
        let active = provision::activate_ready_join_generation(&manager.server_configuration,
            &state, &invite.room).unwrap();
        let active_sync = active.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let previous = manager.server_configuration.clone();
        let room = invite.room.clone();
        let manager_thread = std::thread::spawn(move ||
            serve_new_peer_activation_once(&previous, &active, &state,
                &room, listener, &|| false));
        let peer_state = root.path().join("peer-state");
        confirm_new_peer_activation_once(&draft, &joined.server_configuration,
            &peer_state, address).unwrap();
        manager_thread.join().unwrap().unwrap();
        assert!(has_local_activation_receipt(&draft, &joined.server_configuration,
            &peer_state).unwrap());
        let marker = root.path().join("joined/activation-confirmed.bin");
        let intact = fs::read(&marker).unwrap();
        let mut altered = intact.clone();
        altered[8] ^= 1;
        fs::write(&marker, altered).unwrap();
        assert!(has_local_activation_receipt(&draft, &joined.server_configuration,
            &peer_state).is_err());
        fs::write(&marker, intact).unwrap();
        drop(Sender::open(&joined.server_configuration, &peer_state).unwrap());

        // The first ordinary pull must work with the state root already used
        // to confirm the joining device's activated generation.
        let manager_state = root.path().join("manager-state");
        let mut current_sender = Sender::open(&active_sync, &manager_state).unwrap();
        let sync_listener = current_sender.bind().unwrap();
        let sync_address = sync_listener.local_addr().unwrap();
        sync_listener.set_nonblocking(true).unwrap();
        let mut direct: serde_json::Value = serde_json::from_slice(
            &fs::read(&joined.direct_configuration).unwrap()).unwrap();
        direct["address"] = sync_address.to_string().into();
        fs::write(&joined.direct_configuration, serde_json::to_vec(&direct).unwrap()).unwrap();
        let destination = root.path().join("joined-files");
        fs::create_dir(&destination).unwrap();
        std::thread::scope(|scope| {
            let serving = scope.spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(10);
                let socket = loop {
                    match sync_listener.accept() {
                        Ok((socket, _)) => break socket,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                            std::thread::sleep(Duration::from_millis(10)),
                        Err(error) => panic!("joined sync listener: {error}"),
                    }
                };
                socket.set_nonblocking(false).unwrap();
                current_sender.serve(socket).unwrap();
            });
            let report = host::pull_from_config(&joined.direct_configuration,
                &peer_state, &destination).unwrap();
            assert_eq!(report.files_published, 1);
            serving.join().unwrap();
        });
        assert_eq!(fs::read(destination.join("joined-sync.tja")).unwrap(),
            b"joined generation file");
    }

    #[test]
    fn join_package_crosses_pinned_tls_without_private_keys() {
        let root = tempfile::tempdir().unwrap();
        let manager = provision::create_share(&root.path().join("manager"), "Windows").unwrap();
        let invite = provision::issue_invitation(
            &manager.server_configuration,
            Role::Reader,
            600,
            provision::DEFAULT_SIGNAL_URL,
        )
        .unwrap();
        let draft = root.path().join("draft");
        provision::begin_join(&invite.key, "iPhone", &draft).unwrap();
        let state = root.path().join("state");
        let source = root.path().join("song.tja");
        fs::write(&source, b"chart content").unwrap();
        let mut sender = Sender::open(&manager.server_configuration, &state).unwrap();
        sender.publish(&source).unwrap();
        drop(sender);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let room = invite.room.clone();
        let config = manager.server_configuration.clone();
        let manager_thread =
            std::thread::spawn(move || serve_once(&config, &state, &room, listener));
        let received = fetch_package(&draft, address, &root.path().join("received")).unwrap();
        manager_thread.join().unwrap().unwrap();
        let verified = provision::verify_join_package(&draft, &received).unwrap();
        assert_eq!(verified.generation, 2);
        assert_eq!(verified.role, Role::Reader);
        assert_eq!(verified.checkpoint_files, 1);
        for secret in [
            "authority-key.bin",
            "ca-key.der",
            "private-key.der",
            "event-key.bin",
        ] {
            assert!(!received.join(secret).exists());
        }
        let joined =
            provision::accept_join_package(&draft, &received, &root.path().join("joined")).unwrap();
        assert_eq!(joined.role, Role::Reader);
        // A dropped client may retry the same signed request without creating
        // a second certificate, migration or package.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let room = invite.room;
        let config = manager.server_configuration;
        let state = root.path().join("state");
        let manager_thread =
            std::thread::spawn(move || serve_once(&config, &state, &room, listener));
        let retried = fetch_package(&draft, address, &root.path().join("retried")).unwrap();
        manager_thread.join().unwrap().unwrap();
        assert_eq!(
            fs::read(received.join("registration.json")).unwrap(),
            fs::read(retried.join("registration.json")).unwrap()
        );
    }

    #[test]
    fn wrong_manager_pin_rejects_before_package_creation() {
        let root = tempfile::tempdir().unwrap();
        let manager = provision::create_share(&root.path().join("manager"), "Windows").unwrap();
        let invite = provision::issue_invitation(
            &manager.server_configuration,
            Role::Reader,
            600,
            provision::DEFAULT_SIGNAL_URL,
        )
        .unwrap();
        let draft = root.path().join("draft");
        provision::begin_join(&invite.key, "iPhone", &draft).unwrap();
        let mut metadata: serde_json::Value =
            serde_json::from_slice(&fs::read(draft.join("join.json")).unwrap()).unwrap();
        metadata["manager_certificate_pin"] = "00".repeat(32).into();
        fs::write(
            draft.join("join.json"),
            serde_json::to_vec(&metadata).unwrap(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let room = invite.room;
        let config = manager.server_configuration;
        let state = root.path().join("state");
        let manager_thread =
            std::thread::spawn(move || serve_once(&config, &state, &room, listener));
        assert!(fetch_package(&draft, address, &root.path().join("received")).is_err());
        assert!(!root.path().join("received").exists());
        assert!(manager_thread.join().unwrap().is_err());
    }

    #[test]
    fn manager_does_not_confirm_an_unacknowledged_join() {
        let root = tempfile::tempdir().unwrap();
        let manager = provision::create_share(&root.path().join("manager"), "Windows").unwrap();
        let invite = provision::issue_invitation(
            &manager.server_configuration,
            Role::Reader,
            600,
            provision::DEFAULT_SIGNAL_URL,
        )
        .unwrap();
        let draft = root.path().join("draft");
        let started = provision::begin_join(&invite.key, "iPhone", &draft).unwrap();
        let state = root.path().join("state");
        drop(Sender::open(&manager.server_configuration, &state).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let manager_thread = std::thread::spawn(move || {
            serve_once(&manager.server_configuration, &state, &invite.room, listener)
        });
        let tcp = TcpStream::connect(address).unwrap();
        let mut client = secure_stream_client(tcp, decode_pin(&started.manager_certificate_pin).unwrap()).unwrap();
        let request = fs::read(draft.join("join-request.bin")).unwrap();
        client.write_all(MAGIC).unwrap();
        client.write_all(&(request.len() as u32).to_be_bytes()).unwrap();
        client.write_all(&request).unwrap();
        receive_package(&mut client, &root.path().join("incomplete-receipt")).unwrap();
        drop(client);
        assert!(manager_thread.join().unwrap().is_err());
    }

    #[test]
    fn incomplete_package_never_exposes_an_output() {
        let root = tempfile::tempdir().unwrap();
        let mut truncated = &[0u8, 0, 0, 0, 9, 0, 6, b'c', b'a'][..];
        let target = root.path().join("partial");
        assert!(receive_package(&mut truncated, &target).is_err());
        assert!(!target.join("ca.der").exists());
    }
}
