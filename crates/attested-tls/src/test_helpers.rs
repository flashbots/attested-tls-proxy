//! Helper functions used in tests
use std::{net::IpAddr, sync::Arc};
use tokio_rustls::rustls::{
    self, ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{WebPkiClientVerifier, danger::ClientCertVerifier},
};

use crate::SUPPORTED_ALPN_PROTOCOL_VERSIONS;

pub use attestation::measurements::mock_dcap_measurements;

/// Helper to generate a self-signed certificate for testing
pub fn generate_certificate_chain(
    ip: IpAddr,
) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
    params.subject_alt_names.push(rcgen::SanType::IpAddress(ip));
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, ip.to_string());

    let keypair = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&keypair).unwrap();

    let certs = vec![CertificateDer::from(cert)];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(keypair.serialize_der()));
    (certs, key)
}

/// Helper to generate TLS configuration for testing
///
/// For the server: A given self-signed certificate
/// For the client: A root certificate store with the server's certificate
pub fn generate_tls_config(
    certificate_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> (ServerConfig, ClientConfig) {
    let supported_protocols: Vec<_> = SUPPORTED_ALPN_PROTOCOL_VERSIONS
        .into_iter()
        .map(|p| p.to_vec())
        .collect();

    let mut server_config =
        ServerConfig::builder_with_provider(crate::tls::post_quantum_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certificate_chain.clone(), key)
            .expect("Failed to create rustls server config");

    server_config.alpn_protocols = supported_protocols.clone();

    let mut root_store = RootCertStore::empty();
    root_store.add(certificate_chain[0].clone()).unwrap();

    let mut client_config =
        ClientConfig::builder_with_provider(crate::tls::post_quantum_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth();

    client_config.alpn_protocols = supported_protocols;

    (server_config, client_config)
}

/// Helper to generate a mutual TLS configuration with client authentification for testing
pub fn generate_tls_config_with_client_auth(
    alice_certificate_chain: Vec<CertificateDer<'static>>,
    alice_key: PrivateKeyDer<'static>,
    bob_certificate_chain: Vec<CertificateDer<'static>>,
    bob_key: PrivateKeyDer<'static>,
) -> ((ServerConfig, ClientConfig), (ServerConfig, ClientConfig)) {
    let supported_protocols: Vec<_> = SUPPORTED_ALPN_PROTOCOL_VERSIONS
        .into_iter()
        .map(|p| p.to_vec())
        .collect();

    let (alice_client_verifier, alice_root_store) =
        client_verifier_from_remote_cert(bob_certificate_chain[0].clone());

    let mut alice_server_config =
        ServerConfig::builder_with_provider(crate::tls::post_quantum_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(alice_client_verifier)
            .with_single_cert(alice_certificate_chain.clone(), alice_key.clone_key())
            .expect("Failed to create rustls server config");

    alice_server_config.alpn_protocols = supported_protocols.clone();

    let mut alice_client_config =
        ClientConfig::builder_with_provider(crate::tls::post_quantum_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(alice_root_store)
            .with_client_auth_cert(alice_certificate_chain.clone(), alice_key)
            .unwrap();

    alice_client_config.alpn_protocols = supported_protocols.clone();

    let (bob_client_verifier, bob_root_store) =
        client_verifier_from_remote_cert(alice_certificate_chain[0].clone());

    let mut bob_server_config =
        ServerConfig::builder_with_provider(crate::tls::post_quantum_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(bob_client_verifier)
            .with_single_cert(bob_certificate_chain.clone(), bob_key.clone_key())
            .expect("Failed to create rustls server config");

    bob_server_config.alpn_protocols = supported_protocols.clone();

    let mut bob_client_config =
        ClientConfig::builder_with_provider(crate::tls::post_quantum_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(bob_root_store)
            .with_client_auth_cert(bob_certificate_chain, bob_key)
            .unwrap();

    bob_client_config.alpn_protocols = supported_protocols;
    (
        (alice_server_config, alice_client_config),
        (bob_server_config, bob_client_config),
    )
}

/// Given a TLS certificate, return a [WebPkiClientVerifier] and [RootCertStore] which will accept
/// that certificate
fn client_verifier_from_remote_cert(
    cert: CertificateDer<'static>,
) -> (Arc<dyn ClientCertVerifier>, RootCertStore) {
    let mut root_store = RootCertStore::empty();
    root_store.add(cert).unwrap();

    (
        WebPkiClientVerifier::builder(Arc::new(root_store.clone()))
            .build()
            .unwrap(),
        root_store,
    )
}
