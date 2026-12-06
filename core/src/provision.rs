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
    KeyPair, KeyUsagePurpose, CertificateSigningRequestParams, Issuer,
};
use serde::Serialize;
use serde_json::json;
use time::{Duration, OffsetDateTime};
use unicode_normalization::UnicodeNormalization;
use rustls::pki_types::{CertificateDer, CertificateSigningRequestDer};

use crate::{auth::Role, invite::Invitation};

/// A key is only displayed after its issuance record is durable. The record
/// contains no bearer invite ID and is kept inside the private share folder.
#[derive(Debug)]
pub struct IssuedInvitation {
    pub key: String,
    pub room: String,
    pub expires_at: u64,
    pub role: Role,
}

pub struct IssuedDeviceCertificate {
    pub der: Vec<u8>,
    pub pin: String,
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
    Ok(IssuedDeviceCertificate { der, pin })
}

#[derive(Serialize)]
struct InvitationRecord {
    share: String,
    generation: u64,
    role: Role,
    expires_at: u64,
    key_digest: String,
}

fn parse_hex<const N: usize>(value: &str) -> Result<[u8; N]> {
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
    let generation = server["generation"].as_u64().filter(|value| *value > 0)
        .context("invalid share generation")?;
    let authority = parse_hex::<32>(metadata["authority"].as_str().context("missing authority")?)?;
    let seed: [u8; 32] = fs::read(root.join("authority-key.bin"))?.try_into()
        .map_err(|_| anyhow::anyhow!("invalid authority key"))?;
    let signer = SigningKey::from_bytes(&seed);
    if signer.verifying_key().to_bytes() != authority { bail!("authority key mismatch"); }
    let now = u64::try_from(OffsetDateTime::now_utc().unix_timestamp())?;
    let expires_at = now.checked_add(ttl_secs).context("invitation expiry overflow")?;
    let mut invite_id = [0; 32];
    getrandom::fill(&mut invite_id).map_err(|error| anyhow::anyhow!("random invitation: {error}"))?;
    let invitation = Invitation {
        share, generation, authority, role, invite_id, expires_at,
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
