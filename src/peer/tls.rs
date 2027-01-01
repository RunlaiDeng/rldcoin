//! RFC 7250: both endpoints prove possession of a fresh ML-DSA-65 transport
//! key on the TLS 1.3 transcript. This proves no external name, reputation or
//! right to mint. The keys are ephemeral and never shared with a wallet.
use std::sync::Arc;

use anyhow::{Context, anyhow};
use aws_lc_rs::signature::{ML_DSA_65, ML_DSA_65_SIGNING, ParsedPublicKey, PqdsaKeyPair};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig, SignatureScheme,
    client::{
        AlwaysResolvesClientRawPublicKeys, Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{
        WebPkiSupportedAlgorithms, aws_lc_rs as provider, verify_tls13_signature_with_raw_key,
    },
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::{
        AlwaysResolvesServerRawPublicKeys,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    sign::CertifiedKey,
};

// One application protocol for every network. Both endpoints require the
// active tip and the binary relay, including for a single payment.
const ALPN: &[u8] = super::ALPN.as_bytes();

#[derive(Debug)]
struct RawKey(WebPkiSupportedAlgorithms);

impl RawKey {
    fn check(&self, key: &CertificateDer<'_>, chain: &[CertificateDer<'_>]) -> Result<(), Error> {
        if !chain.is_empty() || ParsedPublicKey::new(&ML_DSA_65, key.as_ref()).is_err() {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        Ok(())
    }
}

// Both sides require proof of possession, even for a first-time neighbor.
// rustls/webpki parses the SPKI and checks the TLS CertificateVerify signature.
macro_rules! verify_proof {
    () => {
        fn requires_raw_public_keys(&self) -> bool {
            true
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ML_DSA_65]
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            Err(Error::General("TLS 1.3 required".into()))
        }
        fn verify_tls13_signature(
            &self,
            msg: &[u8],
            key: &CertificateDer<'_>,
            sig: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            if sig.scheme != SignatureScheme::ML_DSA_65 {
                return Err(Error::General("ML-DSA-65 required".into()));
            }
            verify_tls13_signature_with_raw_key(msg, &key.as_ref().into(), sig, &self.0)
        }
    };
}

impl ServerCertVerifier for RawKey {
    verify_proof!();
    fn verify_server_cert(
        &self,
        key: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(key, chain)?;
        Ok(ServerCertVerified::assertion())
    }
}
impl ClientCertVerifier for RawKey {
    verify_proof!();
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        key: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(key, chain)?;
        Ok(ClientCertVerified::assertion())
    }
}

pub(super) struct Identity {
    pub client: Arc<ClientConfig>,
    pub server: Arc<ServerConfig>,
    pub public: CertificateDer<'static>,
}

impl Identity {
    pub fn new() -> anyhow::Result<Self> {
        let mut crypto = provider::default_provider();
        crypto.kx_groups = vec![provider::kx_group::X25519MLKEM768];
        let verifier = Arc::new(RawKey(crypto.signature_verification_algorithms));
        let key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .and_then(|p| p.to_pkcs8v1())
            .map_err(|_| anyhow!("transport key generation"))?;
        let signer =
            provider::sign::any_supported_type(&PrivatePkcs8KeyDer::from(key.as_ref()).into())?;
        let public = CertificateDer::from(
            signer
                .public_key()
                .context("missing transport SPKI")?
                .as_ref()
                .to_vec(),
        );
        let cert = Arc::new(CertifiedKey::new(vec![public.clone()], signer));
        let crypto = Arc::new(crypto);
        let versions = &[&rustls::version::TLS13][..];
        let mut client = ClientConfig::builder_with_provider(crypto.clone())
            .with_protocol_versions(versions)?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
                cert.clone(),
            )));
        let mut server = ServerConfig::builder_with_provider(crypto)
            .with_protocol_versions(versions)?
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(cert)));
        client.alpn_protocols = vec![ALPN.to_vec()];
        server.alpn_protocols = client.alpn_protocols.clone();
        client.resumption = Resumption::disabled();
        server.send_tls13_tickets = 0;
        Ok(Self {
            client: Arc::new(client),
            server: Arc::new(server),
            public,
        })
    }
}

use rustls::{ClientConnection, ServerConnection, StreamOwned};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

pub(super) struct Socket {
    tcp: TcpStream,
    deadline: Instant,
    batch_reply: bool,
}

impl Socket {
    fn new(tcp: TcpStream) -> io::Result<Self> {
        // Winsock inherits the listener's nonblocking mode on accept.
        // Each TLS worker uses blocking I/O with bounded read/write timeouts.
        tcp.set_nonblocking(false)?;
        tcp.set_nodelay(true)?;
        tcp.set_read_timeout(Some(Duration::from_secs(3)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(3)))?;
        Ok(Self {
            tcp,
            deadline: Instant::now() + Duration::from_secs(12),
            batch_reply: false,
        })
    }
    // Reuse a fully authenticated connection only within its original
    // lifetime. Always leave room for one more bounded exchange.
    pub(super) fn reusable(&self) -> bool {
        Instant::now() + Duration::from_secs(4) < self.deadline
    }

    // Only the submitting client opts in after flushing its complete request.
    // The peer may perform up to 64 durable commits before the one reply.
    pub(super) fn expect_batch_reply(&mut self) {
        self.batch_reply = true;
    }

    fn check(&self) -> io::Result<()> {
        if Instant::now() > self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}
impl Read for Socket {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        if self.batch_reply {
            // Recompute on every TLS read. Partial records cannot restart
            // the time budget or extend this socket beyond its deadline.
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.tcp.set_read_timeout(Some(left))?;
        }
        self.tcp.read(bytes)
    }
}
impl Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.check()?;
        self.tcp.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

impl Identity {
    fn check(&self, connection: &rustls::CommonState) -> anyhow::Result<()> {
        anyhow::ensure!(
            connection.alpn_protocol() == Some(ALPN)
                && connection.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
                && connection.negotiated_key_exchange_group().map(|g| g.name())
                    == Some(rustls::NamedGroup::X25519MLKEM768),
            "incorrect peer transport"
        );
        let Some([other]) = connection.peer_certificates() else {
            anyhow::bail!("missing peer key");
        };
        anyhow::ensure!(other != &self.public, "self connection");
        Ok(())
    }

    pub fn connect(
        &self,
        addr: SocketAddr,
    ) -> anyhow::Result<StreamOwned<ClientConnection, Socket>> {
        let mut sock = Socket::new(TcpStream::connect_timeout(&addr, Duration::from_secs(2))?)?;
        let mut conn = ClientConnection::new(self.client.clone(), addr.ip().into())?;
        conn.complete_io(&mut sock)?;
        self.check(&conn)?;
        Ok(StreamOwned::new(conn, sock))
    }

    pub fn accept(&self, tcp: TcpStream) -> anyhow::Result<StreamOwned<ServerConnection, Socket>> {
        let mut sock = Socket::new(tcp)?;
        let mut conn = ServerConnection::new(self.server.clone())?;
        conn.complete_io(&mut sock)?;
        self.check(&conn)?;
        Ok(StreamOwned::new(conn, sock))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, thread};

    #[test]
    fn batch_reply_can_outlast_idle_timeout_but_not_connection_budget() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let mut socket = Socket::new(TcpStream::connect(listener.local_addr()?)?)?;
        let (mut peer, _) = listener.accept()?;
        socket
            .tcp
            .set_read_timeout(Some(Duration::from_millis(20)))?;
        let original = socket.deadline;
        socket.expect_batch_reply();
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            peer.write_all(b"ok")
        });
        let mut reply = [0; 2];
        socket.read_exact(&mut reply)?;
        assert_eq!(&reply, b"ok");
        assert_eq!(socket.deadline, original);
        socket.deadline = Instant::now() - Duration::from_millis(1);
        assert_eq!(
            socket.read(&mut reply).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        writer.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn accepted_nonblocking_socket_waits_for_delayed_data() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let mut client = TcpStream::connect(listener.local_addr()?)?;
        let (accepted, _) = listener.accept()?;
        // Reproduce Winsock's inherited mode even on platforms that clear it.
        accepted.set_nonblocking(true)?;
        let mut socket = Socket::new(accepted)?;
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(40));
            client.write_all(b"ok")
        });
        let mut msg = [0; 2];
        socket.read_exact(&mut msg)?;
        assert_eq!(&msg, b"ok");
        writer.join().unwrap()?;
        Ok(())
    }

    #[test]
    fn requires_current_alpn_in_both_directions() -> anyhow::Result<()> {
        for protocols in [
            vec![],
            vec![b"rld-pow/1".to_vec()],
            vec![b"rld-pow/2".to_vec(), b"rld-pow/1".to_vec()],
        ] {
            for replace_client in [false, true] {
                let mut server = Identity::new()?;
                let mut client = Identity::new()?;
                assert_eq!(client.client.alpn_protocols, [ALPN.to_vec()]);
                assert_eq!(server.server.alpn_protocols, [ALPN.to_vec()]);
                if replace_client {
                    Arc::get_mut(&mut client.client).unwrap().alpn_protocols = protocols.clone();
                } else {
                    Arc::get_mut(&mut server.server).unwrap().alpn_protocols = protocols.clone();
                }
                let listener = TcpListener::bind("127.0.0.1:0")?;
                let addr = listener.local_addr()?;
                let worker =
                    thread::spawn(move || server.accept(listener.accept().unwrap().0).is_err());
                assert!(client.connect(addr).is_err());
                assert!(worker.join().unwrap());
            }
        }
        Ok(())
    }

    #[test]
    fn mutual_raw_keys() -> anyhow::Result<()> {
        let server = Identity::new()?;
        let client = Identity::new()?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let client_key = client.public.clone();
        let worker = thread::spawn(move || -> anyhow::Result<()> {
            let mut stream = server.accept(listener.accept()?.0)?;
            assert_eq!(stream.conn.alpn_protocol(), Some(ALPN));
            assert_eq!(stream.conn.peer_certificates().unwrap()[0], client_key);
            stream.write_all(b"ok")?;
            stream.flush()?;
            Ok(())
        });
        let mut stream = client.connect(addr)?;
        let mut msg = [0; 2];
        stream.read_exact(&mut msg)?;
        assert_eq!(&msg, b"ok");
        worker.join().unwrap()
    }
}
