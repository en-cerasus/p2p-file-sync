use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{SocketAddr, TcpStream},
    time::Duration,
};

use rustls::pki_types::ServerName;

use crate::{
    auth::{AuthError, PeerSigningKey, Roster},
    blob::BlobStore,
    compaction::RejoinBundle,
    local_target::{open_root, NewFileTarget},
    materialize::FileTarget,
    projection::Projection,
    replica::{Change, EntryKind, EventId, ObjectId, PeerId, Replica},
    recovery::{self, RecoveryError},
    retention::{Confirmation, PeerState},
    store::Store,
    sync::{sync_serving_cache, Destination, FileResult, SyncError, SyncReport},
    tls::{CertificatePin, Client, Server, TlsError},
    wire::{
        exchange_confirmations, exchange_history_acks, finish_session, pull_recovery_anchor, pull_rejoin_bundle, send_confirmation,
        challenge_member, prove_member, SessionProgress, ShareSession,
        WireError,
    },
};

#[derive(Debug)]
pub enum DirectError {
    Socket(io::Error),
    Tls(TlsError),
    Sync(SyncError),
    Wire(WireError),
    Confirmation(AuthError),
    Recovery(RecoveryError),
    Cancelled,
}

/// A peer established by the host's trusted configuration. The endpoint
/// is independent of the DNS name validated by TLS.
pub struct PeerEndpoint {
    pub address: SocketAddr,
    pub server_name: ServerName<'static>,
    pub certificate: CertificatePin,
    pub event_peer: Option<PeerId>,
    pub connect_timeout: Option<Duration>,
}

/// Run one bounded-I/O pull connection against a manually configured peer.
pub fn pull(
    client: &Client,
    peer: &PeerEndpoint,
    timeout: Duration,
    store: &mut Store,
    roster: &Roster,
    destination: Destination<'_>,
) -> Result<SyncReport, DirectError> {
    pull_with_reader(
        client,
        peer,
        timeout,
        store,
        roster,
        destination,
        None,
        &|| false,
    )
}

/// Pull on a direct connection while proving this registered peer's identity
/// in later generations. No reader file confirmation is emitted.
pub(crate) fn pull_with_identity(
    client: &Client,
    peer: &PeerEndpoint,
    timeout: Duration,
    store: &mut Store,
    roster: &Roster,
    destination: Destination<'_>,
    identity: &PeerSigningKey,
) -> Result<SyncReport, DirectError> {
    let (stream, history_capable) = connect(client, peer, timeout)?;
    pull_authenticated_stream(
        stream, store, roster, destination, None, Some(identity),
        peer.event_peer, history_capable, &|| false,
    )
}

pub(crate) fn pull_with_reader(
    client: &Client,
    peer: &PeerEndpoint,
    timeout: Duration,
    store: &mut Store,
    roster: &Roster,
    destination: Destination<'_>,
    reader: Option<&PeerSigningKey>,
    cancelled: &dyn Fn() -> bool,
) -> Result<SyncReport, DirectError> {
    pull_with_reader_progress(client, peer, timeout, store, roster, destination,
        reader, cancelled, &|_, _| {})
}

pub(crate) fn pull_with_reader_progress(
    client: &Client,
    peer: &PeerEndpoint,
    timeout: Duration,
    store: &mut Store,
    roster: &Roster,
    destination: Destination<'_>,
    reader: Option<&PeerSigningKey>,
    cancelled: &dyn Fn() -> bool,
    progress: &dyn Fn(u64, u64),
) -> Result<SyncReport, DirectError> {
    pull_with_reader_progress_observed(client, peer, timeout, store, roster, destination,
        reader, cancelled, progress, &|| {})
}

pub(crate) fn pull_with_reader_progress_observed(
    client: &Client,
    peer: &PeerEndpoint,
    timeout: Duration,
    store: &mut Store,
    roster: &Roster,
    destination: Destination<'_>,
    reader: Option<&PeerSigningKey>,
    cancelled: &dyn Fn() -> bool,
    progress: &dyn Fn(u64, u64),
    authenticated: &dyn Fn(),
) -> Result<SyncReport, DirectError> {
    if cancelled() {
        return Err(DirectError::Cancelled);
    }
    let (stream, history_capable) = connect(client, peer, timeout)?;
    authenticated();
    pull_authenticated_stream_progress(stream, store, roster, destination, reader, reader,
        peer.event_peer, history_capable, cancelled, progress)
}

fn pull_authenticated_stream(
    stream: impl io::Read + io::Write,
    store: &mut Store,
    roster: &Roster,
    destination: Destination<'_>,
    reader: Option<&PeerSigningKey>,
    identity: Option<&PeerSigningKey>,
    remote_author: Option<PeerId>,
    history_capable: bool,
    cancelled: &dyn Fn() -> bool,
) -> Result<SyncReport, DirectError> {
    pull_authenticated_stream_progress(stream, store, roster, destination, reader, identity,
        remote_author, history_capable, cancelled, &|_, _| {})
}

fn pull_authenticated_stream_progress(
    stream: impl io::Read + io::Write,
    store: &mut Store,
    roster: &Roster,
    destination: Destination<'_>,
    reader: Option<&PeerSigningKey>,
    identity: Option<&PeerSigningKey>,
    remote_author: Option<PeerId>,
    history_capable: bool,
    cancelled: &dyn Fn() -> bool,
    progress: &dyn Fn(u64, u64),
) -> Result<SyncReport, DirectError> {
    if cancelled() {
        return Err(DirectError::Cancelled);
    }
    let result = (|| {
        let mut connection = CancellableStream {
            inner: stream,
            cancelled,
        };
        if roster.membership().generation > 1 {
            prove_member(&mut connection, roster, identity.ok_or(DirectError::Wire(WireError::InvalidFrame))?)
                .map_err(DirectError::Wire)?;
        }
        if let Some(peer) = remote_author {
            let wire = pull_recovery_anchor(&mut connection, roster, peer)
                .map_err(DirectError::Wire)?;
            recovery::verify_remote_author(roster, store, &wire, peer)
                .map_err(DirectError::Recovery)?;
        }
        let root = destination.root;
        let report = crate::sync::sync_cancellable_progress(&mut connection, store, roster,
            destination, cancelled, progress)
            .map_err(DirectError::Sync)?;
        exchange_confirmations(&mut connection, store, roster).map_err(DirectError::Wire)?;
        if let Some(reader) = reader {
            confirm_applied(&mut connection, store, roster, reader, root, &report)?;
        }
        if history_capable {
            exchange_history_acks(&mut connection, store, roster).map_err(DirectError::Wire)?;
        }
        finish_session(&mut connection).map_err(DirectError::Wire)?;
        Ok(report)
    })();
    if cancelled() {
        Err(DirectError::Cancelled)
    } else {
        result
    }
}

/// Pull through a supplied byte stream, such as a future WebRTC DataChannel
/// stream. The existing mutual TLS and certificate pin remain mandatory.
pub fn pull_over_stream(
    client: &Client,
    stream: impl io::Read + io::Write,
    peer: &PeerEndpoint,
    store: &mut Store,
    roster: &Roster,
    destination: Destination<'_>,
) -> Result<SyncReport, DirectError> {
    let (authenticated, history_capable) = client.connect_capable(stream, peer.server_name.clone(), peer.certificate)
        .map_err(DirectError::Tls)?;
    pull_authenticated_stream(authenticated, store, roster, destination, None, None, peer.event_peer, history_capable, &|| false)
}

/// Stream transport variant for a registered writer or reader identity.
/// Generation two and later require this key even when no file confirmation
/// is emitted by this call.
pub fn pull_over_stream_with_identity(
    client: &Client,
    stream: impl io::Read + io::Write,
    peer: &PeerEndpoint,
    store: &mut Store,
    roster: &Roster,
    destination: Destination<'_>,
    identity: &PeerSigningKey,
) -> Result<SyncReport, DirectError> {
    let (authenticated, history_capable) = client.connect_capable(stream, peer.server_name.clone(), peer.certificate)
        .map_err(DirectError::Tls)?;
    pull_authenticated_stream(authenticated, store, roster, destination, None, Some(identity), peer.event_peer, history_capable, &|| false)
}

struct CancellableStream<'a, S> {
    inner: S,
    cancelled: &'a dyn Fn() -> bool,
}

impl<S> CancellableStream<'_, S> {
    fn check(&self) -> io::Result<()> {
        if (self.cancelled)() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "sync cancelled",
            ));
        }
        Ok(())
    }
}

impl<S: io::Read> io::Read for CancellableStream<'_, S> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        self.inner.read(bytes)
    }
}

impl<S: io::Write> io::Write for CancellableStream<'_, S> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.check()?;
        self.inner.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check()?;
        self.inner.flush()
    }
}

pub(crate) fn pull_serving_cache_cancellable(
    client: &Client,
    peer: &PeerEndpoint,
    timeout: Duration,
    store: &mut Store,
    roster: &Roster,
    signer: &PeerSigningKey,
    chunks: &BlobStore,
    completed: &BlobStore,
    cancelled: &dyn Fn() -> bool,
) -> Result<usize, DirectError> {
    if cancelled() {
        return Err(DirectError::Cancelled);
    }
    let result = (|| {
        let (stream, history_capable) = connect(client, peer, timeout)?;
        let mut connection = CancellableStream {
            inner: stream,
            cancelled,
        };
        if roster.membership().generation > 1 {
            prove_member(&mut connection, roster, signer).map_err(DirectError::Wire)?;
        }
        if let Some(peer) = peer.event_peer {
            let wire = pull_recovery_anchor(&mut connection, roster, peer)
                .map_err(DirectError::Wire)?;
            recovery::verify_remote_author(roster, store, &wire, peer)
                .map_err(DirectError::Recovery)?;
        }
        let added = sync_serving_cache(&mut connection, store, roster, chunks, completed)
            .map_err(DirectError::Sync)?;
        exchange_confirmations(&mut connection, store, roster).map_err(DirectError::Wire)?;
        if history_capable {
            exchange_history_acks(&mut connection, store, roster).map_err(DirectError::Wire)?;
        }
        finish_session(&mut connection).map_err(DirectError::Wire)?;
        Ok(added)
    })();
    if cancelled() {
        Err(DirectError::Cancelled)
    } else {
        result
    }
}

fn connect(
    client: &Client,
    peer: &PeerEndpoint,
    timeout: Duration,
) -> Result<(impl io::Read + io::Write + use<>, bool), DirectError> {
    let socket = TcpStream::connect_timeout(&peer.address, peer.connect_timeout.unwrap_or(timeout))
        .map_err(DirectError::Socket)?;
    configure(&socket, timeout).map_err(DirectError::Socket)?;
    client
        .connect_capable(socket, peer.server_name.clone(), peer.certificate)
        .map_err(DirectError::Tls)
}

/// Exchange already signed history proofs on a separate authenticated
/// connection. Callers opt in so older peers never receive unknown frames
/// during ordinary file synchronization.
pub fn exchange_history_acknowledgements(
    client: &Client,
    peer: &PeerEndpoint,
    timeout: Duration,
    store: &mut Store,
    roster: &Roster,
    signer: &PeerSigningKey,
) -> Result<(), DirectError> {
    let (mut connection, history_capable) = connect(client, peer, timeout)?;
    if !history_capable {
        return Err(DirectError::Wire(WireError::InvalidFrame));
    }
    if roster.membership().generation > 1 {
        prove_member(&mut connection, roster, signer).map_err(DirectError::Wire)?;
    }
    if let Some(author) = peer.event_peer {
        let wire = pull_recovery_anchor(&mut connection, roster, author)
            .map_err(DirectError::Wire)?;
        recovery::verify_remote_author(roster, store, &wire, author)
            .map_err(DirectError::Recovery)?;
    }
    exchange_history_acks(&mut connection, store, roster).map_err(DirectError::Wire)?;
    finish_session(&mut connection).map_err(DirectError::Wire)
}

/// Fetch an authenticated recovery anchor without changing the local store.
pub fn fetch_recovery_anchor(
    client: &Client,
    peer: &PeerEndpoint,
    timeout: Duration,
    roster: &Roster,
    trusted_peer: PeerId,
    signer: &PeerSigningKey,
) -> Result<Vec<u8>, DirectError> {
    let (mut connection, _) = connect(client, peer, timeout)?;
    if roster.membership().generation > 1 {
        prove_member(&mut connection, roster, signer).map_err(DirectError::Wire)?;
    }
    let anchor = pull_recovery_anchor(&mut connection, roster, trusted_peer)
        .map_err(DirectError::Wire)?;
    finish_session(&mut connection).map_err(DirectError::Wire)?;
    Ok(anchor)
}

/// Retrieve a verified rejoin baseline over the existing pinned TLS session.
/// The caller must stage and review local edits before any later activation.
pub fn fetch_rejoin_bundle(
    client: &Client,
    peer: &PeerEndpoint,
    timeout: Duration,
    roster: &Roster,
    expected_owner: PeerId,
    owner_anchor_wire: &[u8],
    signer: &PeerSigningKey,
) -> Result<RejoinBundle, DirectError> {
    let (mut connection, history_capable) = connect(client, peer, timeout)?;
    if !history_capable {
        return Err(DirectError::Wire(WireError::InvalidFrame));
    }
    if roster.membership().generation > 1 {
        prove_member(&mut connection, roster, signer).map_err(DirectError::Wire)?;
    }
    let bundle = match pull_rejoin_bundle(
        &mut connection, roster, expected_owner, owner_anchor_wire,
    ) {
        Ok(bundle) => bundle,
        Err(error @ WireError::UnavailableBaseline) => {
            finish_session(&mut connection).map_err(DirectError::Wire)?;
            return Err(DirectError::Wire(error));
        }
        Err(error) => return Err(DirectError::Wire(error)),
    };
    finish_session(&mut connection).map_err(DirectError::Wire)?;
    Ok(bundle)
}

fn confirm_applied(
    connection: &mut (impl io::Read + io::Write),
    store: &mut Store,
    roster: &Roster,
    reader: &PeerSigningKey,
    root: &std::path::Path,
    report: &SyncReport,
) -> Result<(), DirectError> {
    let peer = reader.verifying_key().to_bytes();
    if !roster.is_reader(&peer) {
        return Err(DirectError::Confirmation(AuthError::InvalidConfirmation));
    }
    let clock = store.replica().clock();
    let mut awaiting = BTreeMap::<_, BTreeSet<_>>::new();
    for protection in store.protections() {
        if protection
            .peer_states(clock)
            .any(|(member, state)| member == peer && state == PeerState::AwaitingConfirmation)
        {
            awaiting
                .entry(protection.object())
                .or_default()
                .insert(protection.successor());
        }
    }
    let results: BTreeMap<_, _> = report
        .files
        .iter()
        .map(|(object, result)| (*object, result))
        .collect();
    for (object, awaiting) in awaiting {
        let result = results.get(&object).copied();
        if result.is_some_and(|result| {
            !matches!(
                result,
                FileResult::Published
                    | FileResult::Updated
                    | FileResult::Present
                    | FileResult::Removed
            )
        }) || store.replica().has_conflict(object)
        {
            continue;
        }
        let applied = store
            .applied_file(object)
            .map_err(|error| DirectError::Sync(SyncError::Materialize(error)))?;
        let replica = store.replica();
        let root = open_root(root).map_err(|error| DirectError::Sync(SyncError::Content(error)))?;
        let head = if let Some(applied) = applied {
            if !replica.heads(object).any(|head| head.id == applied.event)
                || (result.is_none() && applied.contents.is_some())
            {
                continue;
            }
            let Some(path) = applied.path else { continue };
            let path: Vec<_> = path.iter().map(String::as_str).collect();
            let Ok(mut target) = NewFileTarget::existing(&root, &path) else {
                continue;
            };
            if !target
                .inspect(object)
                .is_ok_and(|actual| actual == applied.contents)
            {
                continue;
            }
            applied.event
        } else {
            let Some((head, path)) = unapplied_deletion_path(replica, object) else {
                continue;
            };
            let Ok(target) = NewFileTarget::existing(&root, &path) else {
                continue;
            };
            if !target.name_is_vacant().unwrap_or(false) {
                continue;
            }
            head
        };
        for successor in applied_lineage(replica, head, &awaiting) {
            let confirmation = Confirmation {
                generation: roster.membership().generation,
                peer,
                object,
                successor,
                sent_through: 0,
            };
            let signed = roster
                .sign_confirmation(reader, &confirmation)
                .map_err(DirectError::Confirmation)?;
            send_confirmation(connection, &signed).map_err(DirectError::Wire)?;
            roster
                .receive_confirmation(store, &signed)
                .map_err(DirectError::Confirmation)?;
        }
    }
    Ok(())
}

fn unapplied_deletion_path(replica: &Replica, object: ObjectId) -> Option<(EventId, Vec<&str>)> {
    let mut heads = replica.heads(object);
    let head = heads.next()?;
    if heads.next().is_some() {
        return None;
    }
    let Change::Revise { base, entry: None } = &head.change else {
        return None;
    };
    let entry = replica.get(*base)?.change.entry()?;
    let projection = Projection::new(replica);
    if !matches!(entry.kind, EntryKind::File(_)) || !projection.vacant(entry.parent, &entry.name) {
        return None;
    }
    let mut path = match entry.parent {
        Some(parent) => projection.path(parent).ok()?,
        None => Vec::new(),
    };
    path.push(&entry.name);
    Some((head.id, path))
}

/// Traverse the actual file-version bases. The causal clock also includes
/// observations of unrelated files and cannot prove they were materialized.
fn applied_lineage(replica: &Replica, head: EventId, awaiting: &BTreeSet<EventId>) -> Vec<EventId> {
    let mut pending = vec![head];
    let mut visited = BTreeSet::new();
    let mut confirmed = Vec::new();
    while let Some(id) = pending.pop() {
        if !visited.insert(id) {
            continue;
        }
        let Some(event) = replica.get(id) else {
            continue;
        };
        if awaiting.contains(&id) {
            confirmed.push(id);
        }
        match &event.change {
            Change::Create(_) => {}
            Change::Revise { base, .. } => pending.push(*base),
            Change::Resolve { bases, .. } => pending.extend(bases.iter().copied()),
        }
    }
    confirmed
}

/// Serve one accepted socket until the authenticated peer finishes.
/// Listener ownership and peer selection remain with the host.
pub fn serve(
    server: &Server,
    socket: TcpStream,
    peers: &[CertificatePin],
    timeout: Duration,
    store: &mut Store,
    roster: &Roster,
    completed: &BlobStore,
) -> Result<(), DirectError> {
    configure(&socket, timeout).map_err(DirectError::Socket)?;
    serve_over_stream(server, socket, peers, store, roster, completed)
}

/// Host-owned serving path that can also answer signed recovery requests.
pub fn serve_signed(
    server: &Server,
    socket: TcpStream,
    peers: &[CertificatePin],
    identities: &BTreeMap<CertificatePin, PeerId>,
    timeout: Duration,
    store: &mut Store,
    roster: &Roster,
    completed: &BlobStore,
    signer: &PeerSigningKey,
    authenticated: &dyn Fn(Option<PeerId>),
) -> Result<(), DirectError> {
    configure(&socket, timeout).map_err(DirectError::Socket)?;
    serve_over_stream_signed(server, socket, peers, Some(identities), store, roster,
        completed, Some(signer), authenticated)
}

/// Serve a supplied byte stream with the same TLS peer checks as TCP.
pub fn serve_over_stream(
    server: &Server,
    stream: impl io::Read + io::Write,
    peers: &[CertificatePin],
    store: &mut Store,
    roster: &Roster,
    completed: &BlobStore,
) -> Result<(), DirectError> {
    serve_over_stream_signed(server, stream, peers, None, store, roster, completed,
        None, &|_| {})
}

fn serve_over_stream_signed(
    server: &Server,
    stream: impl io::Read + io::Write,
    peers: &[CertificatePin],
    identities: Option<&BTreeMap<CertificatePin, PeerId>>,
    store: &mut Store,
    roster: &Roster,
    completed: &BlobStore,
    signer: Option<&PeerSigningKey>,
    authenticated: &dyn Fn(Option<PeerId>),
) -> Result<(), DirectError> {
    let (mut connection, pin) = server
        .accept_registered_with_pin(stream, peers)
        .map_err(DirectError::Tls)?;
    if roster.membership().generation > 1 {
        let expected = identities.and_then(|members| members.get(&pin))
            .ok_or(DirectError::Wire(WireError::InvalidFrame))?;
        challenge_member(&mut connection, roster, expected).map_err(DirectError::Wire)?;
    }
    authenticated(identities.and_then(|members| members.get(&pin)).copied());
    let mut session = ShareSession::default();
    while session
        .serve_next_signed(&mut connection, store, completed, roster, signer)
        .map_err(DirectError::Wire)?
        == SessionProgress::Continue
    {}
    Ok(())
}

fn configure(socket: &TcpStream, timeout: Duration) -> io::Result<()> {
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        io::{Cursor, Read, Write},
    };

    #[test]
    fn cancellation_stops_io_without_consuming_more_bytes() {
        let cancelled = Cell::new(false);
        let mut stream = CancellableStream {
            inner: Cursor::new(vec![1, 2, 3]),
            cancelled: &|| cancelled.get(),
        };
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [1]);
        cancelled.set(true);
        assert_eq!(
            stream.read_exact(&mut byte).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            stream.write_all(&[9]).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(stream.inner.position(), 1);
        assert_eq!(stream.inner.into_inner(), [1, 2, 3]);
    }
}
