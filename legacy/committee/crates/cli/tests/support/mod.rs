//! Loopback only. Public all-zero ML-DSA-65 test seed, never a wallet or network credential.
//! The sole fixture on disk is the matching public certificate for 127.0.0.1 and ::1.
use rld_protocol::codec::Id;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject},
        version::TLS13,
    },
    server::TlsStream,
};

pub const CERT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/loopback.crt");

fn certificate() -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(include_bytes!("loopback.crt")).unwrap()
}

pub fn pin() -> String {
    Id::digest(certificate().as_ref()).to_string()
}

pub async fn accept(listener: &TcpListener) -> TlsStream<TcpStream> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    // PKCS#8 ML-DSA-65 seed-only encoding with 32 public zero bytes.
    let mut pkcs8 = hex::decode("3034020100300b060960864801650304031204228020").unwrap();
    pkcs8.extend_from_slice(&[0; 32]);
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate()], PrivatePkcs8KeyDer::from(pkcs8).into())
        .unwrap();
    let (socket, _) = listener.accept().await.unwrap();
    TlsAcceptor::from(Arc::new(config))
        .accept(socket)
        .await
        .unwrap()
}
