//! The TLS configuration of both ends: each shows a raw public key
//! (RFC 7250) and accepts exactly the key it knows. Nothing checks a name,
//! a date or a chain; both ends check the signature of the handshake with
//! the key shown, so that the peer proves it holds the private key.

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
    UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};

use crate::keys::{KeyPair, PublicKey};

/// The two kinds of connection, named in the handshake (ALPN).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// `spiegelbild/1`: a paired device's sync session.
    Sync,
    /// `spiegelbild-pair/1`: a pairing.
    Pairing,
}

impl Protocol {
    const ALL: [Protocol; 2] = [Protocol::Sync, Protocol::Pairing];

    fn alpn(self) -> &'static [u8] {
        match self {
            Protocol::Sync => b"spiegelbild/1",
            Protocol::Pairing => b"spiegelbild-pair/1",
        }
    }

    pub(crate) fn from_alpn(alpn: &[u8]) -> Option<Protocol> {
        Protocol::ALL.into_iter().find(|p| p.alpn() == alpn)
    }
}

/// What a [`Judge`] says about a device's key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Refuse,
}

/// What a [`Judge`] says about a key under each of the two protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdicts {
    pub sync: Verdict,
    pub pairing: Verdict,
}

impl Verdicts {
    /// The verdict under `protocol`.
    pub fn under(&self, protocol: Protocol) -> Verdict {
        match protocol {
            Protocol::Sync => self.sync,
            Protocol::Pairing => self.pairing,
        }
    }

    fn accepts_any(&self) -> bool {
        Protocol::ALL
            .into_iter()
            .any(|protocol| self.under(protocol) == Verdict::Accept)
    }
}

/// The server's decision about each device's key, made by the caller.
///
/// **It is asked inside the handshake, on the transport's thread, for any
/// peer on the network, paired or not:** once by the TLS check, when the
/// device has shown its key (rustls does not tell the protocol there, so
/// the judge answers for both protocols at once), and once more by
/// [`ServerEnd::admit`](crate::ServerEnd::admit) right after the
/// handshake. So it answers from memory, does no input or output, takes
/// no lock that can be held long, and does not block: a slow judge slows
/// every handshake of the server.
pub trait Judge: Send + Sync {
    /// Whether the device that proved `key` may connect under each
    /// protocol.
    fn judge(&self, key: &PublicKey) -> Verdicts;
}

/// The DER head of an Ed25519 SubjectPublicKeyInfo; the 32 key bytes
/// follow it. A raw public key on the wire (RFC 7250) is this structure.
const SPKI_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn spki(key: &PublicKey) -> Vec<u8> {
    [&SPKI_HEAD[..], &key.as_bytes()[..]].concat()
}

/// The key a raw public key on the wire holds, if it is an Ed25519 one.
pub(crate) fn key_of_spki(spki: &[u8]) -> Option<PublicKey> {
    let bytes = spki.strip_prefix(&SPKI_HEAD[..])?;
    Some(PublicKey::from_bytes(<[u8; 32]>::try_from(bytes).ok()?))
}

/// The ring provider, made for each configuration and never installed as
/// the process's default, so that a program linking this crate beside
/// another provider does not panic. rustls marks it deprecated since
/// 0.23.48 for want of post-quantum key exchange; it is chosen in ARCH_P8,
/// and exchanged here alone.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn certified_key(keys: &KeyPair, provider: &CryptoProvider) -> Result<Arc<CertifiedKey>, Error> {
    let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(keys.pkcs8().to_vec()));
    let signer = provider.key_provider.load_private_key(private)?;
    let shown = CertificateDer::from(spki(&keys.public()));
    Ok(Arc::new(CertifiedKey::new(vec![shown], signer)))
}

/// The server's TLS configuration: shows the server's key, and takes a
/// device's key if the judge accepts it under either protocol (rustls asks
/// the verifier before the protocol is known to it; the protocol is judged
/// after the handshake, see `ServerEnd::admit`).
pub(crate) fn server_config(
    keys: &KeyPair,
    judge: Arc<dyn Judge>,
) -> Result<rustls::ServerConfig, Error> {
    let provider = provider();
    let me = certified_key(keys, &provider)?;
    let verifier = Arc::new(Devices {
        judge,
        algorithms: provider.signature_verification_algorithms,
    });
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(
            rustls::server::AlwaysResolvesServerRawPublicKeys::new(me),
        ));
    config.alpn_protocols = Protocol::ALL.iter().map(|p| p.alpn().to_vec()).collect();
    // No session is resumed, so that every connection proves its key anew
    // and the judge is asked each time.
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(config)
}

/// The device's TLS configuration: shows the device's key, asks for
/// `protocol`, and takes the server only if it proves `server`.
pub(crate) fn device_config(
    keys: &KeyPair,
    server: PublicKey,
    protocol: Protocol,
) -> Result<rustls::ClientConfig, Error> {
    let provider = provider();
    let me = certified_key(keys, &provider)?;
    let verifier = Arc::new(PinnedServer {
        server: spki(&server),
        algorithms: provider.signature_verification_algorithms,
    });
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(
            rustls::client::AlwaysResolvesClientRawPublicKeys::new(me),
        ));
    config.alpn_protocols = vec![protocol.alpn().to_vec()];
    config.resumption = rustls::client::Resumption::disabled();
    // The server is known by its key; the name it is given is not sent.
    config.enable_sni = false;
    Ok(config)
}

/// The refusal of a key: the peer is told "access denied", and no more.
fn refused() -> Error {
    Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)
}

/// The signature of the handshake, checked with the raw key shown: the
/// proof that the peer holds the private key.
fn verify_signature(
    message: &[u8],
    shown: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    algorithms: &WebPkiSupportedAlgorithms,
) -> Result<HandshakeSignatureValid, Error> {
    rustls::crypto::verify_tls13_signature_with_raw_key(
        message,
        &SubjectPublicKeyInfoDer::from(shown.as_ref()),
        dss,
        algorithms,
    )
}

/// The device's check of the server: exactly the pinned key.
#[derive(Debug)]
struct PinnedServer {
    server: Vec<u8>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if end_entity.as_ref() == self.server.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(refused())
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// The server's check of a device: the judge's word on its key.
struct Devices {
    judge: Arc<dyn Judge>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for Devices {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Devices").finish_non_exhaustive()
    }
}

impl ClientCertVerifier for Devices {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    /// rustls gives the key here without the protocol asked for, so the
    /// key is taken if the judge accepts it under either protocol; the
    /// protocol is judged right after the handshake (`ServerEnd::admit`).
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let key = key_of_spki(end_entity.as_ref()).ok_or_else(refused)?;
        if self.judge.judge(&key).accepts_any() {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(refused())
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}
