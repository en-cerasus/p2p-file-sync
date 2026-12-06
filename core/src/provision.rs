//! Create a private first-device share without pre-generating other devices.
//! Admission and invitation delivery are separate steps.

use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use serde::Serialize;
use serde_json::json;
use time::{Duration, OffsetDateTime};
use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Serialize)]
pub struct CreatedShare {
    pub share: String,
    pub peer: String,
    pub authority: String,
    pub display_name: String,
    pub server_configuration: PathBuf,
    pub bind: SocketAddr,
}

fn hex(bytes: &[u8]) -> String {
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
    let server = json!({
        "share": share_hex, "generation": 1,
        "members": members,
        "bind": bind.to_string(),
        "client_pins": [], "client_identities": {},
        "ca_der": "ca.der", "certificate_der": "certificate.der",
        "private_key_der": "private-key.der", "event_key": "event-key.bin",
    });
    write_new(&root.join("server.json"), &serde_json::to_vec_pretty(&server)?)?;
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
