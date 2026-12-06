//! Signed, bearer-style invitations and device-bound admission certificates.
//! Transport and one-time redemption are separate from these wire formats.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};

use crate::auth::Role;

const INVITE_DOMAIN: &[u8] = b"p2p-file-sync/invitation/v2\0";
const ADMISSION_DOMAIN: &[u8] = b"p2p-file-sync/admission/v2\0";
const MAX_WIRE: usize = 512;
const KEY_PREFIX: &str = "P2PSYNC1-";
const MAX_KEY_TEXT: usize = 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Invitation {
    pub share: [u8; 16],
    pub generation: u64,
    pub authority: [u8; 32],
    pub role: Role,
    pub invite_id: [u8; 32],
    pub expires_at: u64,
    /// The public signaling endpoint. The room is derived from invite_id.
    pub signal_url: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Admission {
    pub invitation: Invitation,
    pub device: [u8; 32],
    /// Registration must happen while the invitation is valid. The admitted
    /// device may remain valid after the invitation's redemption window.
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Signed<T> {
    payload: T,
    signature: Vec<u8>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum InviteError {
    InvalidFormat,
    WrongScope,
    Expired,
    BadSignature,
}

fn signature_bytes<T: Serialize>(domain: &[u8], payload: &T) -> Result<Vec<u8>, InviteError> {
    let mut bytes = domain.to_vec();
    bytes.extend(postcard::to_allocvec(payload).map_err(|_| InviteError::InvalidFormat)?);
    Ok(bytes)
}

fn seal<T: Serialize + Clone>(domain: &[u8], payload: &T, key: &SigningKey) -> Result<Vec<u8>, InviteError> {
    let signature = key.sign(&signature_bytes(domain, payload)?).to_bytes().to_vec();
    postcard::to_allocvec(&Signed { payload: payload.clone(), signature })
        .map_err(|_| InviteError::InvalidFormat)
}

fn open<T: for<'a> Deserialize<'a> + Serialize>(domain: &[u8], wire: &[u8], authority: [u8; 32]) -> Result<T, InviteError> {
    if wire.len() > MAX_WIRE { return Err(InviteError::InvalidFormat); }
    let signed: Signed<T> = postcard::from_bytes(wire).map_err(|_| InviteError::InvalidFormat)?;
    let canonical = postcard::to_allocvec(&signed).map_err(|_| InviteError::InvalidFormat)?;
    if canonical != wire { return Err(InviteError::InvalidFormat); }
    let key = VerifyingKey::from_bytes(&authority).map_err(|_| InviteError::BadSignature)?;
    let signature: [u8; 64] = signed.signature.try_into().map_err(|_| InviteError::InvalidFormat)?;
    key.verify(&signature_bytes(domain, &signed.payload)?, &Signature::from_bytes(&signature))
        .map_err(|_| InviteError::BadSignature)?;
    Ok(signed.payload)
}

impl Invitation {
    fn validate_fields(&self) -> Result<(), InviteError> {
        if self.share == [0; 16] || self.generation == 0 || self.invite_id == [0; 32]
            || self.signal_url.len() > 256
            || !self.signal_url.is_ascii()
            || !self.signal_url.starts_with("wss://")
            || !self.signal_url.ends_with("/signal")
            || self.signal_url.bytes().any(|byte| byte <= b' ' || byte == 0x7f)
            || self.signal_url.contains(['@', '?', '#'])
            || self.signal_url[6..].split('/').next().is_none_or(str::is_empty)
        {
            return Err(InviteError::InvalidFormat);
        }
        Ok(())
    }

    /// A bearer key for the GUI clipboard. Verification on a new device is
    /// trust-on-first-use; an existing share must still pin its authority.
    pub fn sign_key(&self, authority: &SigningKey) -> Result<String, InviteError> {
        let wire = self.sign(authority)?;
        Ok(format!("{KEY_PREFIX}{}", URL_SAFE_NO_PAD.encode(wire)))
    }

    /// Parse and verify the pasted key before any network or state mutation.
    /// The returned wire is retained for later admission verification.
    pub fn parse_key(text: &str, now: u64) -> Result<(Self, Vec<u8>), InviteError> {
        let text = text.trim();
        if text.len() > MAX_KEY_TEXT { return Err(InviteError::InvalidFormat); }
        let body = text.strip_prefix(KEY_PREFIX).ok_or(InviteError::InvalidFormat)?;
        let wire = URL_SAFE_NO_PAD.decode(body).map_err(|_| InviteError::InvalidFormat)?;
        if wire.len() > MAX_WIRE || URL_SAFE_NO_PAD.encode(&wire) != body {
            return Err(InviteError::InvalidFormat);
        }
        let untrusted: Signed<Invitation> = postcard::from_bytes(&wire)
            .map_err(|_| InviteError::InvalidFormat)?;
        let invite = Self::verify(&wire, untrusted.payload.authority,
            untrusted.payload.share, untrusted.payload.generation, now)?;
        Ok((invite, wire))
    }

    pub fn signaling_room(&self) -> String {
        let hash = crate::sha256(&self.invite_id);
        hash[..16].iter().map(|byte| format!("{byte:02x}")).collect()
    }

    pub fn sign(&self, authority: &SigningKey) -> Result<Vec<u8>, InviteError> {
        self.validate_fields()?;
        if self.authority != authority.verifying_key().to_bytes() { return Err(InviteError::WrongScope); }
        seal(INVITE_DOMAIN, self, authority)
    }

    /// The expected authority must come from local trust, not the untrusted key text.
    pub fn verify(wire: &[u8], expected_authority: [u8; 32], share: [u8; 16], generation: u64, now: u64) -> Result<Self, InviteError> {
        let invite: Self = open(INVITE_DOMAIN, wire, expected_authority)?;
        invite.validate_fields()?;
        if invite.authority != expected_authority || invite.share != share || invite.generation != generation { return Err(InviteError::WrongScope); }
        if invite.expires_at <= now { return Err(InviteError::Expired); }
        Ok(invite)
    }
}

impl Admission {
    pub fn sign(&self, authority: &SigningKey) -> Result<Vec<u8>, InviteError> {
        self.invitation.validate_fields()?;
        if self.invitation.authority != authority.verifying_key().to_bytes()
            || self.device == [0; 32]
            || self.issued_at >= self.invitation.expires_at
            || self.expires_at <= self.issued_at
        { return Err(InviteError::WrongScope); }
        seal(ADMISSION_DOMAIN, self, authority)
    }

    pub fn verify(wire: &[u8], expected_authority: [u8; 32], share: [u8; 16], generation: u64, device: [u8; 32], now: u64) -> Result<Self, InviteError> {
        let admission: Self = open(ADMISSION_DOMAIN, wire, expected_authority)?;
        let invite = &admission.invitation;
        invite.validate_fields()?;
        if invite.authority != expected_authority || invite.share != share || invite.generation != generation
            || admission.device != device || device == [0; 32]
            || admission.issued_at >= invite.expires_at
            || admission.issued_at > now
            || admission.expires_at <= admission.issued_at
        { return Err(InviteError::WrongScope); }
        if admission.expires_at <= now { return Err(InviteError::Expired); }
        Ok(admission)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitation_and_admission_are_scoped_and_device_bound() {
        let admin = SigningKey::from_bytes(&[7; 32]);
        let authority = admin.verifying_key().to_bytes();
        let invite = Invitation { share: [2; 16], generation: 3, authority, role: Role::Reader, invite_id: [9; 32], expires_at: 100, signal_url: "wss://p2p-file-sync-signaling.example.workers.dev/signal".into() };
        let wire = invite.sign(&admin).unwrap();
        assert_eq!(Invitation::verify(&wire, authority, [2; 16], 3, 99), Ok(invite.clone()));
        assert_eq!(Invitation::verify(&wire, authority, [2; 16], 4, 99), Err(InviteError::WrongScope));
        assert_eq!(Invitation::verify(&wire, authority, [2; 16], 3, 100), Err(InviteError::Expired));
        let mut tampered = wire.clone();
        tampered[10] ^= 1;
        assert!(Invitation::verify(&tampered, authority, [2; 16], 3, 99).is_err());

        let admission = Admission { invitation: invite.clone(), device: [4; 32], issued_at: 90, expires_at: 200 };
        let proof = admission.sign(&admin).unwrap();
        assert_eq!(Admission::verify(&proof, authority, [2; 16], 3, [4; 32], 100), Ok(admission.clone()));
        assert_eq!(Admission::verify(&proof, authority, [2; 16], 3, [4; 32], 89), Err(InviteError::WrongScope));
        assert_eq!(Admission::verify(&proof, authority, [2; 16], 3, [4; 32], 200), Err(InviteError::Expired));
        assert_eq!(Admission::verify(&proof, authority, [2; 16], 3, [5; 32], 100), Err(InviteError::WrongScope));
        let mut issued_too_late = admission.clone();
        issued_too_late.issued_at = 100;
        assert_eq!(issued_too_late.sign(&admin), Err(InviteError::WrongScope));
        let mut zero_device = admission;
        zero_device.device = [0; 32];
        assert_eq!(zero_device.sign(&admin), Err(InviteError::WrongScope));
        let key = invite.sign_key(&admin).unwrap();
        let (parsed, original_wire) = Invitation::parse_key(&key, 99).unwrap();
        assert_eq!(parsed, invite);
        assert_eq!(original_wire, wire);
        assert_eq!(parsed.signaling_room().len(), 32);
        assert_eq!(Invitation::parse_key(&key, 100), Err(InviteError::Expired));
        let mut wrong = key.into_bytes();
        let changed = &mut wrong[KEY_PREFIX.len() + 10];
        *changed = if *changed == b'A' { b'B' } else { b'A' };
        assert!(Invitation::parse_key(std::str::from_utf8(&wrong).unwrap(), 99).is_err());
        let mut unsafe_target = invite.clone();
        unsafe_target.signal_url = "ws://example.invalid/signal".into();
        assert_eq!(unsafe_target.sign_key(&admin), Err(InviteError::InvalidFormat));
        let mut no_entropy = invite;
        no_entropy.invite_id = [0; 32];
        assert_eq!(no_entropy.sign_key(&admin), Err(InviteError::InvalidFormat));
    }
}
