//! One invitation's authenticated bootstrap channel. The existing WebRTC
//! bridge carries this TCP stream; it never receives a private device key.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{ring::default_provider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    version::TLS13,
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, ServerConfig,
    ServerConnection, SignatureScheme, StreamOwned,
};

use crate::provision::{self, StartedJoin};

const ALPN: &[u8] = b"p2p-file-sync/join/1";
const MAGIC: &[u8; 16] = b"P2PSYNC-JOIN-1\0\0";
const VERIFIED_RECEIPT: u8 = 1;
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

fn package_files(root: &Path) -> Result<Vec<(String, PathBuf, u64)>> {
    let mut names: Vec<String> = [
        "ca.der",
        "manager-certificate.der",
        "previous-server.json",
        "next-server.json",
        "authority-public.bin",
        "registration.json",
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
    if status != [0] {
        bail!("join rejected by manager");
    }
    let mut count = [0; 4];
    stream.read_exact(&mut count)?;
    let count = u32::from_be_bytes(count);
    if count < 9 || count > MAX_FILES {
        bail!("invalid join package file count");
    }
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
    if !listener.local_addr()?.ip().is_loopback() {
        bail!("join registrar must bind loopback");
    }
    let (tcp, _) = listener.accept()?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth::Role, host::Sender};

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
