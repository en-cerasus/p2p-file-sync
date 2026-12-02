//! Signed agreement on a candidate history checkpoint. Collecting these
//! proofs does not authorize pruning until each peer has reconciled its local
//! files and a restorable snapshot has been verified.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{
    auth::{AuthError, Roster},
    replica::{ContentHash, PeerId, VersionVector},
};

pub const ACK_VERSION: u8 = 1;
pub const MAX_ACK_PEERS: usize = 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HistoryAcknowledgement {
    pub version: u8,
    pub share: [u8; 16],
    pub generation: u64,
    pub peer: PeerId,
    pub frontier: VersionVector,
    pub checkpoint: ContentHash,
}

impl HistoryAcknowledgement {
    pub fn valid_for(&self, share: [u8; 16], generation: u64, peer: PeerId) -> bool {
        self.version == ACK_VERSION
            && self.share == share
            && self.generation == generation
            && self.peer == peer
            && self.frontier.len() <= MAX_ACK_PEERS
            && self.frontier.values().all(|&sequence| sequence != 0)
    }

    pub fn matches_candidate(&self, frontier: &VersionVector, checkpoint: ContentHash) -> bool {
        &self.frontier == frontier && self.checkpoint == checkpoint
    }
}

#[derive(Debug)]
pub enum AgreementError {
    Authentication(AuthError),
    WrongCandidate,
    DuplicatePeer,
    MissingPeer,
}

/// Require one matching signature from every member in the current roster.
/// The caller must separately prove each peer completed local reconciliation.
pub fn verify_checkpoint_agreement<'a>(
    roster: &Roster,
    wires: impl IntoIterator<Item = &'a [u8]>,
    frontier: &VersionVector,
    checkpoint: ContentHash,
) -> Result<(), AgreementError> {
    let mut confirmed = BTreeSet::new();
    for wire in wires {
        let acknowledgement = roster.verify_history_ack(wire)
            .map_err(AgreementError::Authentication)?;
        if !acknowledgement.matches_candidate(frontier, checkpoint) {
            return Err(AgreementError::WrongCandidate);
        }
        if !confirmed.insert(acknowledgement.peer) {
            return Err(AgreementError::DuplicatePeer);
        }
    }
    if confirmed != roster.membership().members {
        return Err(AgreementError::MissingPeer);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AuthError, PeerSigningKey, Role, Roster};

    #[test]
    fn checkpoint_ack_binds_member_scope_frontier_and_digest() {
        let writer = PeerSigningKey::from_bytes(&[71; 32]);
        let reader = PeerSigningKey::from_bytes(&[72; 32]);
        let outsider = PeerSigningKey::from_bytes(&[73; 32]);
        let writer_id = writer.verifying_key().to_bytes();
        let reader_id = reader.verifying_key().to_bytes();
        let roster = Roster::new(
            [74; 16],
            3,
            [(writer_id, Role::Writer), (reader_id, Role::Reader)].into(),
        );
        let acknowledgement = HistoryAcknowledgement {
            version: ACK_VERSION,
            share: [74; 16],
            generation: 3,
            peer: reader_id,
            frontier: [(writer_id, 2)].into(),
            checkpoint: [75; 32],
        };
        let wire = roster.sign_history_ack(&reader, &acknowledgement).unwrap();
        let mut writer_ack = acknowledgement.clone();
        writer_ack.peer = writer_id;
        let writer_wire = roster.sign_history_ack(&writer, &writer_ack).unwrap();
        assert_eq!(roster.verify_history_ack(&wire).unwrap(), acknowledgement);
        assert!(verify_checkpoint_agreement(
            &roster, [wire.as_slice(), writer_wire.as_slice()],
            &acknowledgement.frontier, acknowledgement.checkpoint,
        ).is_ok());
        assert!(matches!(verify_checkpoint_agreement(
            &roster, [wire.as_slice()], &acknowledgement.frontier,
            acknowledgement.checkpoint,
        ), Err(AgreementError::MissingPeer)));
        assert!(matches!(verify_checkpoint_agreement(
            &roster, [wire.as_slice(), wire.as_slice()],
            &acknowledgement.frontier, acknowledgement.checkpoint,
        ), Err(AgreementError::DuplicatePeer)));
        assert!(matches!(verify_checkpoint_agreement(
            &roster, [wire.as_slice(), writer_wire.as_slice()],
            &acknowledgement.frontier, [76; 32],
        ), Err(AgreementError::WrongCandidate)));
        assert!(acknowledgement.matches_candidate(&[(writer_id, 2)].into(), [75; 32]));
        assert!(!acknowledgement.matches_candidate(&[(writer_id, 1)].into(), [75; 32]));
        assert!(!acknowledgement.matches_candidate(&[(writer_id, 2)].into(), [76; 32]));
        assert!(matches!(
            roster.sign_history_ack(&outsider, &acknowledgement),
            Err(AuthError::UnknownPeer)
        ));
        let mut wrong_peer = acknowledgement.clone();
        wrong_peer.peer = writer_id;
        assert!(matches!(
            roster.sign_history_ack(&reader, &wrong_peer),
            Err(AuthError::InvalidHistoryAck)
        ));
        let mut zero_sequence = acknowledgement.clone();
        zero_sequence.frontier.insert(writer_id, 0);
        assert!(matches!(
            roster.sign_history_ack(&reader, &zero_sequence),
            Err(AuthError::InvalidHistoryAck)
        ));
        let mut tampered = wire.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(matches!(roster.verify_history_ack(&tampered), Err(AuthError::BadSignature)));
        let old = Roster::new(
            [74; 16],
            2,
            [(writer_id, Role::Writer), (reader_id, Role::Reader)].into(),
        );
        assert!(matches!(old.verify_history_ack(&wire), Err(AuthError::WrongScope)));
    }
}
