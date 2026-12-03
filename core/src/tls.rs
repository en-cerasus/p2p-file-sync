use std::{
    io::{self, Read, Write},
    sync::Arc,
};

use rustls::{
    client::Resumption,
    crypto::ring::default_provider,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::WebPkiClientVerifier,
    version::TLS13,
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

const ALPN: &[u8] = b"p2p-file-sync/2";
const HISTORY_ALPN: &[u8] = b"p2p-file-sync/3";

fn scoped_protocol(share: [u8; 16], generation: u64, baseline: Option<[u8; 32]>) -> Vec<u8> {
    scoped_protocol_version(ALPN, share, generation, baseline)
}

fn scoped_protocol_version(version: &[u8], share: [u8; 16], generation: u64, baseline: Option<[u8; 32]>) -> Vec<u8> {
    let baseline = baseline
        .as_ref()
        .map_or(&[][..], |digest| digest.as_slice());
    let scope = [version, &share, &generation.to_be_bytes(), baseline].concat();
    [version, &crate::sha256(&scope)].concat()
}

pub type CertificatePin = [u8; 32];

pub struct Credentials {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
}

#[derive(Debug)]
pub enum TlsError {
    Handshake(io::Error),
    Configuration(rustls::Error),
    ClientVerifier(rustls::server::VerifierBuilderError),
    MissingPeerCertificate,
    UnexpectedCertificate,
    UnexpectedProtocol,
}

impl From<rustls::Error> for TlsError {
    fn from(error: rustls::Error) -> Self {
        Self::Configuration(error)
    }
}

pub fn certificate_pin(der: &CertificateDer<'_>) -> CertificatePin {
    crate::sha256(der.as_ref())
}

pub struct Client {
    config: Arc<ClientConfig>,
}

impl Client {
    pub fn new(
        roots: RootCertStore,
        credentials: Credentials,
        share: [u8; 16],
        generation: u64,
    ) -> Result<Self, TlsError> {
        Self::with_baseline(roots, credentials, share, generation, None)
    }

    pub(crate) fn with_baseline(
        roots: RootCertStore,
        credentials: Credentials,
        share: [u8; 16],
        generation: u64,
        baseline: Option<[u8; 32]>,
    ) -> Result<Self, TlsError> {
        let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&TLS13])?
            .with_root_certificates(roots)
            .with_client_auth_cert(credentials.chain, credentials.key)?;
        config.alpn_protocols = vec![
            scoped_protocol_version(HISTORY_ALPN, share, generation, baseline),
            scoped_protocol(share, generation, baseline),
        ];
        config.resumption = Resumption::disabled();
        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// The supplied pin must come from the current share's trusted peer
    /// configuration. A verified CA chain alone is insufficient.
    pub fn connect(
        &self,
        stream: impl Read + Write,
        name: ServerName<'static>,
        peer: CertificatePin,
    ) -> Result<impl Read + Write, TlsError> {
        self.connect_capable(stream, name, peer).map(|(stream, _)| stream)
    }

    /// Whether both peers selected the history-ack capable protocol.
    pub fn connect_capable(
        &self,
        mut stream: impl Read + Write,
        name: ServerName<'static>,
        peer: CertificatePin,
    ) -> Result<(impl Read + Write, bool), TlsError> {
        let mut connection = ClientConnection::new(self.config.clone(), name)?;
        while connection.is_handshaking() {
            connection
                .complete_io(&mut stream)
                .map_err(TlsError::Handshake)?;
        }
        let negotiated = verify_peer(
            &self.config.alpn_protocols,
            connection.alpn_protocol(),
            connection.peer_certificates(),
            &[peer],
        )?;
        Ok((StreamOwned::new(connection, stream), negotiated == 0))
    }
}

pub struct Server {
    config: Arc<ServerConfig>,
}

impl Server {
    pub fn new(
        roots: RootCertStore,
        credentials: Credentials,
        share: [u8; 16],
        generation: u64,
    ) -> Result<Self, TlsError> {
        Self::with_baseline(roots, credentials, share, generation, None)
    }

    pub(crate) fn with_baseline(
        roots: RootCertStore,
        credentials: Credentials,
        share: [u8; 16],
        generation: u64,
        baseline: Option<[u8; 32]>,
    ) -> Result<Self, TlsError> {
        let provider = Arc::new(default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(TlsError::ClientVerifier)?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(credentials.chain, credentials.key)?;
        config.alpn_protocols = vec![
            scoped_protocol_version(HISTORY_ALPN, share, generation, baseline),
            scoped_protocol(share, generation, baseline),
        ];
        config.send_tls13_tickets = 0;
        Ok(Self {
            config: Arc::new(config),
        })
    }

    pub fn accept(
        &self,
        stream: impl Read + Write,
        peer: CertificatePin,
    ) -> Result<impl Read + Write, TlsError> {
        self.accept_registered(stream, &[peer])
    }

    pub fn accept_registered(
        &self,
        stream: impl Read + Write,
        peers: &[CertificatePin],
    ) -> Result<impl Read + Write, TlsError> {
        self.accept_registered_with_pin(stream, peers).map(|(stream, _)| stream)
    }

    pub fn accept_registered_with_pin(
        &self,
        mut stream: impl Read + Write,
        peers: &[CertificatePin],
    ) -> Result<(impl Read + Write, CertificatePin), TlsError> {
        let mut connection = ServerConnection::new(self.config.clone())?;
        while connection.is_handshaking() {
            connection
                .complete_io(&mut stream)
                .map_err(TlsError::Handshake)?;
        }
        verify_peer(
            &self.config.alpn_protocols,
            connection.alpn_protocol(),
            connection.peer_certificates(),
            peers,
        )?;
        let leaf = connection.peer_certificates()
            .and_then(|chain| chain.first())
            .ok_or(TlsError::MissingPeerCertificate)?;
        let pin = certificate_pin(leaf);
        Ok((StreamOwned::new(connection, stream), pin))
    }
}

fn verify_peer(
    expected: &[Vec<u8>],
    alpn: Option<&[u8]>,
    chain: Option<&[CertificateDer<'_>]>,
    pins: &[CertificatePin],
) -> Result<usize, TlsError> {
    let selected = expected.iter().position(|candidate| Some(candidate.as_slice()) == alpn)
        .ok_or(TlsError::UnexpectedProtocol)?;
    let leaf = chain
        .and_then(|chain| chain.first())
        .ok_or(TlsError::MissingPeerCertificate)?;
    if !pins.contains(&certificate_pin(leaf)) {
        return Err(TlsError::UnexpectedCertificate);
    }
    Ok(selected)
}
