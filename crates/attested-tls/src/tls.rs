//! TLS 1.3 configuration helpers for attested TLS.
mod client_key_allowlist;

use std::{net::IpAddr, path::PathBuf, sync::Arc};

pub use client_key_allowlist::AllowlistedPeer;
pub(crate) use client_key_allowlist::ClientKeyAllowlist;

use crate::self_signed::{SkipServerVerification, generate_self_signed_cert};
use crate::{AttestedTlsError, TlsCertAndKey};
use tokio_rustls::rustls::{
    self, ClientConfig, RootCertStore, ServerConfig,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::CertificateDer,
    server::WebPkiClientVerifier,
};

/// Build a provider for attested TLS with X25519MLKEM768 as its only key exchange group.
pub fn post_quantum_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

pub(crate) fn require_post_quantum_provider(
    provider: &CryptoProvider,
) -> Result<(), AttestedTlsError> {
    match provider.kx_groups.as_slice() {
        [group] if group.name() == rustls::NamedGroup::X25519MLKEM768 => Ok(()),
        _ => Err(AttestedTlsError::PostQuantumKeyExchangeRequired),
    }
}

/// Build a TLS 1.3 client configuration, preserving client authentication even
/// when accepting a self-signed server. The custom CA replaces public roots.
pub fn client_config(
    identity: Option<&TlsCertAndKey>,
    remote_certificate: Option<CertificateDer<'static>>,
    allow_self_signed: bool,
) -> Result<ClientConfig, AttestedTlsError> {
    let provider = post_quantum_provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let builder = if allow_self_signed {
        builder
            .dangerous()
            .with_custom_certificate_verifier(SkipServerVerification::with_provider(&provider))
    } else {
        let roots = match remote_certificate {
            Some(cert) => {
                let mut roots = RootCertStore::empty();
                roots.add(cert)?;
                roots
            }
            None => RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        };
        builder.with_root_certificates(roots)
    };
    Ok(match identity {
        Some(identity) => {
            builder.with_client_auth_cert(identity.cert_chain.clone(), identity.key.clone_key())?
        }
        None => builder.with_no_client_auth(),
    })
}

/// How a TLS server authenticates clients during the handshake.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ClientAuth {
    None,
    WebPki,
    KeyAllowlist {
        path: PathBuf,
        open_when_missing: bool,
    },
}

impl From<bool> for ClientAuth {
    fn from(require_web_pki: bool) -> Self {
        if require_web_pki {
            Self::WebPki
        } else {
            Self::None
        }
    }
}

/// TLS settings with the policy used to reauthorize established connections.
pub struct ServerTlsConfig {
    pub config: ServerConfig,
    pub(crate) allowlist: Option<Arc<ClientKeyAllowlist>>,
}

impl From<ServerConfig> for ServerTlsConfig {
    fn from(config: ServerConfig) -> Self {
        Self {
            config,
            allowlist: None,
        }
    }
}

impl ServerTlsConfig {
    pub fn new(
        identity: &TlsCertAndKey,
        client_auth: impl Into<ClientAuth>,
    ) -> Result<Self, AttestedTlsError> {
        let provider = post_quantum_provider();
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])?;
        let auth = client_auth.into();
        let mut allowlist = None;
        let builder = match auth {
            ClientAuth::None => builder.with_no_client_auth(),
            ClientAuth::WebPki => {
                let roots =
                    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                builder.with_client_cert_verifier(
                    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                        .build()?,
                )
            }
            ClientAuth::KeyAllowlist {
                path,
                open_when_missing,
            } => {
                let policy = Arc::new(ClientKeyAllowlist::new(path, open_when_missing));
                allowlist = Some(policy.clone());
                builder.with_client_cert_verifier(policy)
            }
        };
        let mut config =
            builder.with_single_cert(identity.cert_chain.clone(), identity.key.clone_key())?;
        if allowlist.is_some() {
            // Resumed sessions would skip the allowlist check on subsequent connections.
            config.send_tls13_tickets = 0;
        }
        Ok(Self { config, allowlist })
    }
}

/// Build a TLS 1.3 server config with optional Web PKI client authentication.
/// Use [`ServerTlsConfig::new`] for a live key allowlist.
pub fn server_config(
    identity: &TlsCertAndKey,
    client_auth: bool,
) -> Result<ServerConfig, AttestedTlsError> {
    Ok(ServerTlsConfig::new(identity, client_auth)?.config)
}

/// Generate a self-signed certificate for the given IP address and build a TLS 1.3
/// server configuration. Returns the configuration and its certificate chain.
/// Client authentication uses the policy passed to [`server_config`].
pub fn self_signed_server_config(
    ip_address: IpAddr,
    client_auth: bool,
) -> Result<(ServerConfig, Vec<CertificateDer<'static>>), AttestedTlsError> {
    let identity = generate_self_signed_cert(ip_address)?;
    let config = server_config(&identity, client_auth)?;
    Ok((config, identity.cert_chain))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AttestationGenerator, AttestationVerifier, AttestedTlsClient, AttestedTlsServer};
    use tokio::io::duplex;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    #[tokio::test]
    async fn requires_hybrid_key_exchange_on_both_sides() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let identity = generate_self_signed_cert(ip).unwrap();
        let hybrid_client =
            client_config(None, Some(identity.cert_chain[0].clone()), false).unwrap();
        let hybrid_server = server_config(&identity, false).unwrap();

        let mut classical_provider = aws_lc_rs::default_provider();
        classical_provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let classical_provider = Arc::new(classical_provider);
        let mut roots = RootCertStore::empty();
        roots.add(identity.cert_chain[0].clone()).unwrap();
        let classical_client = ClientConfig::builder_with_provider(classical_provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let classical_server = ServerConfig::builder_with_provider(classical_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(identity.cert_chain.clone(), identity.key)
            .unwrap();

        let (client_io, server_io) = duplex(8192);
        let connector = TlsConnector::from(Arc::new(hybrid_client.clone()));
        let acceptor = TlsAcceptor::from(Arc::new(hybrid_server.clone()));
        let (client, server) = tokio::join!(
            connector.connect(
                rustls::pki_types::ServerName::IpAddress(ip.into()),
                client_io
            ),
            acceptor.accept(server_io),
        );
        assert_eq!(
            client
                .unwrap()
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        server.unwrap();

        for (client_config, server_config) in [
            (hybrid_client, classical_server.clone()),
            (classical_client.clone(), hybrid_server),
        ] {
            let (client_io, server_io) = duplex(8192);
            let connector = TlsConnector::from(Arc::new(client_config));
            let acceptor = TlsAcceptor::from(Arc::new(server_config));
            let (client, server) = tokio::join!(
                connector.connect(
                    rustls::pki_types::ServerName::IpAddress(ip.into()),
                    client_io
                ),
                acceptor.accept(server_io),
            );
            assert!(client.is_err());
            assert!(matches!(
                server
                    .unwrap_err()
                    .get_ref()
                    .and_then(|err| err.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::PeerIncompatible(
                    rustls::PeerIncompatible::NoKxGroupsInCommon
                ))
            ));
        }

        assert!(matches!(
            AttestedTlsClient::new_with_tls_config(
                classical_client,
                AttestationGenerator::with_no_attestation(),
                AttestationVerifier::expect_none(),
                None,
            ),
            Err(AttestedTlsError::PostQuantumKeyExchangeRequired)
        ));
        assert!(matches!(
            AttestedTlsServer::new_with_tls_config(
                identity.cert_chain,
                classical_server,
                AttestationGenerator::with_no_attestation(),
                AttestationVerifier::expect_none(),
            ),
            Err(AttestedTlsError::PostQuantumKeyExchangeRequired)
        ));
    }
}
