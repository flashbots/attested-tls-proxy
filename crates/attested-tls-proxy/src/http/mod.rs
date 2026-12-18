//! HTTP forwarding over attested TLS.
use crate::target::{InvalidTarget, normalize_target};
pub mod attested_get;
pub mod file_server;
pub mod health_check;
use crate::measurements::MeasurementHeaders;
use attested_tls::tls;

pub use attested_tls;
pub use attested_tls::attestation;
pub use attested_tls::attestation::AttestationGenerator;

mod client_request;
mod http_version;
pub use client_request::ProxyClientOptions;
use client_request::{PendingRequest, forward, gateway_timeout, take_sender, worker_finished};

#[cfg(test)]
pub(crate) mod test_helpers;

use ::http::{HeaderMap, HeaderName, HeaderValue};
use bytes::Bytes;
use http_body_util::{BodyExt, combinators::BoxBody};
use hyper::{Response, rt::Executor, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{
    net::SocketAddr,
    num::{NonZeroUsize, TryFromIntError},
    sync::Arc,
    time::{Duration, SystemTime},
};
use thiserror::Error;
use time::{OffsetDateTime, format_description::FormatItem, macros::format_description};
use tokio::io;
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio_rustls::rustls::server::VerifierBuilderError;
use tokio_rustls::rustls::{ClientConfig, pki_types::CertificateDer};
use tracing::{debug, error, warn};

use crate::http::http_version::{ALPN_H2, ALPN_HTTP11, HttpConnection, HttpSender, HttpVersion};
use attested_tls::{
    AttestedTlsClient, AttestedTlsError, AttestedTlsServer, TlsCertAndKey,
    attestation::{
        AttestationError, AttestationType, AttestationVerifier, measurements::MultiMeasurements,
    },
};

/// The header name for giving attestation type
const ATTESTATION_TYPE_HEADER: &str = "X-Flashbots-Attestation-Type";

/// The header name for giving measurements
const MEASUREMENT_HEADER: &str = "X-Flashbots-Measurement";

/// The header name for giving the forwarded for IP
static X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

/// The header name for giving the 'real IP' - in our case that of the client
static X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");

/// The longest time in seconds to wait between reconnection attempts
const SERVER_RECONNECT_MAX_BACKOFF_SECS: u64 = 120;

/// Deadline for a complete outgoing setup or incoming TLS/attestation exchange.
const CONNECTION_SETUP_TIMEOUT: Duration = Duration::from_secs(60);

const KEEP_ALIVE_INTERVAL: u64 = 30;
const KEEP_ALIVE_TIMEOUT: u64 = 10;

const IMF_FIXDATE: &[FormatItem<'static>] = format_description!(
    "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
);

/// Adds HTTP 1 and 2 to the list of allowed protocols
fn ensure_proxy_alpn_protocols(alpn_protocols: &mut Vec<Vec<u8>>) {
    for protocol in [ALPN_H2, ALPN_HTTP11] {
        let already_present = alpn_protocols.iter().any(|p| p.as_slice() == protocol);

        if !already_present {
            alpn_protocols.push(protocol.to_vec());
        }
    }
}

/// Fill a missing Date at response time, including immediately after a backward clock step.
/// Hyper's automatic Date remains available for errors it sends before calling the service.
fn with_date<B>(mut response: Response<B>, now: impl FnOnce() -> SystemTime) -> Response<B> {
    response
        .headers_mut()
        .entry(::http::header::DATE)
        .or_insert_with(|| {
            let date = OffsetDateTime::from(now())
                .format(IMF_FIXDATE)
                .expect("UTC date contains all IMF-fixdate components");
            HeaderValue::try_from(date).expect("IMF-fixdate contains only header-safe ASCII")
        });
    response
}

async fn add_response_date(response: axum::response::Response) -> axum::response::Response {
    with_date(response, SystemTime::now)
}

/// Retrieve the attested remote TLS certificate.
pub async fn get_tls_cert(
    server_name: String,
    attestation_verifier: AttestationVerifier,
    remote_certificate: Option<CertificateDer<'static>>,
    allow_self_signed: bool,
) -> Result<(Vec<CertificateDer<'static>>, Option<MultiMeasurements>), AttestedTlsError> {
    let client_tls_config = tls::client_config(None, remote_certificate, allow_self_signed)?;
    let (cert, measurements) = attested_tls::get_tls_cert_with_config(
        &server_name,
        attestation_verifier,
        client_tls_config,
    )
    .await?;

    debug!("[get-tls-cert] Connected to proxy server with measurements: {measurements:?}");
    Ok((cert, measurements))
}

/// A TLS over TCP server which provides an attestation before forwarding traffic to a given target address
pub struct ProxyServer {
    /// The underlying attested TLS server
    attested_tls_server: AttestedTlsServer,
    /// The underlying TCP listener
    listener: Arc<TcpListener>,
    target: ForwardTarget,
    connection_slots: Arc<Semaphore>,
}

#[derive(Clone)]
struct ForwardTarget {
    /// The original target for the Host header.
    host: String,
    /// The normalized TCP destination.
    addr: String,
}

async fn retry_accept<T>(mut accept: impl AsyncFnMut() -> Result<T, ProxyError>) -> T {
    let mut delay = Duration::from_millis(100);
    loop {
        match accept().await {
            Ok(connection) => return connection,
            Err(error) => {
                warn!(%error, ?delay, "Accept failed, retrying");
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(1));
            }
        }
    }
}

impl ProxyServer {
    pub async fn new(
        cert_and_key: TlsCertAndKey,
        local: impl ToSocketAddrs,
        target: String,
        attestation_generator: AttestationGenerator,
        attestation_verifier: AttestationVerifier,
        client_auth: impl Into<tls::ClientAuth>,
    ) -> Result<Self, ProxyError> {
        let config = tls::ServerTlsConfig::new(&cert_and_key, client_auth)?;
        Self::new_with_tls_config(
            cert_and_key.cert_chain,
            config,
            local,
            target,
            attestation_generator,
            attestation_verifier,
        )
        .await
    }

    /// Start with preconfigured TLS
    pub async fn new_with_tls_config(
        cert_chain: Vec<CertificateDer<'static>>,
        server_config: impl Into<tls::ServerTlsConfig>,
        local: impl ToSocketAddrs,
        target: String,
        attestation_generator: AttestationGenerator,
        attestation_verifier: AttestationVerifier,
    ) -> Result<Self, ProxyError> {
        let target_addr = normalize_target(&target, None)?;
        let mut server_config = server_config.into();
        ensure_proxy_alpn_protocols(&mut server_config.config.alpn_protocols);

        let attested_tls_server = AttestedTlsServer::new_with_server_config(
            cert_chain,
            server_config,
            attestation_generator,
            attestation_verifier,
        )?;

        let listener = TcpListener::bind(local).await?;

        Ok(Self {
            attested_tls_server,
            listener: listener.into(),
            connection_slots: Arc::new(Semaphore::new(crate::DEFAULT_MAX_CONNECTIONS.get())),
            target: ForwardTarget {
                host: target,
                addr: target_addr,
            },
        })
    }

    /// Set the connection limit before accepting connections.
    pub fn with_max_connections(mut self, limit: NonZeroUsize) -> Result<Self, ProxyError> {
        if limit.get() > Semaphore::MAX_PERMITS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "connection limit exceeds Tokio's maximum",
            )
            .into());
        }
        let slots = Arc::get_mut(&mut self.connection_slots)
            .ok_or_else(|| io::Error::other("cannot change the limit with active connections"))?;
        *slots = Semaphore::new(limit.get());
        Ok(self)
    }

    /// Serve incoming connections, backing off on listener errors.
    pub async fn serve(self) -> ! {
        loop {
            retry_accept(|| self.accept()).await;
        }
    }

    /// Wait for capacity, then accept an incoming connection and handle it in a separate task.
    ///
    /// Returns the handle for the task handling the connection
    pub async fn accept(&self) -> Result<tokio::task::JoinHandle<()>, ProxyError> {
        let permit = self
            .connection_slots
            .clone()
            .acquire_owned()
            .await
            .expect("the server never closes its semaphore");
        let (inbound, client_addr) = self.listener.accept().await?;
        let target = self.target.clone();
        let attested_tls_server = self.attested_tls_server.clone();

        let join_handle = tokio::spawn(async move {
            let _permit = permit;
            match tokio::time::timeout(
                CONNECTION_SETUP_TIMEOUT,
                attested_tls_server.handle_connection(inbound),
            )
            .await
            {
                Ok(Ok((tls_stream, measurements, attestation_type))) => {
                    let peer = match attested_tls_server.allowlisted_peer(tls_stream.get_ref().1) {
                        Ok(peer) => peer,
                        Err(err) => {
                            warn!("Invalid client key: {err}");
                            return;
                        }
                    };
                    if let Err(err) = Self::handle_connection(
                        tls_stream,
                        measurements,
                        attestation_type,
                        target,
                        client_addr,
                        peer,
                    )
                    .await
                    {
                        warn!("Failed to handle connection: {err}");
                    }
                }
                Ok(Err(err)) => {
                    warn!("Attestation exchange failed: {err}");
                }
                Err(_) => {
                    warn!(%client_addr, "Incoming TLS/attestation setup timed out");
                }
            }
        });

        Ok(join_handle)
    }

    /// Helper to get the socket address of the underlying TCP listener
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Handle an incoming connection from a proxy-client
    async fn handle_connection(
        tls_stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        measurements: Option<MultiMeasurements>,
        remote_attestation_type: AttestationType,
        target: ForwardTarget,
        client_addr: SocketAddr,
        peer: Option<tls::AllowlistedPeer>,
    ) -> Result<(), ProxyError> {
        debug!("[proxy-server] accepted connection with measurements: {measurements:?}");

        let http_version = HttpVersion::from_negotiated_protocol_server(&tls_stream);

        let monitor = crate::wait_for_revocation(peer.clone());
        let (close_connection, mut revoked) = watch::channel(());
        let executor = TokioExecutor {
            revoked: peer.as_ref().map(|_| revoked.clone()),
        };
        let request_tasks = executor.clone();
        let deny_request = close_connection.clone();
        // Setup a request handler
        let service = service_fn(move |mut req| {
            debug!("[proxy-server] Handling request {req:?}");
            let headers = req.headers_mut();

            // Add or update the HOST header
            let old_value = update_header(headers, &::http::header::HOST, &target.host);
            debug!(
                "Updating Host header - old value: {old_value:?} new value: {}",
                target.host
            );

            // Add the x-real-ip header
            let client_ip = client_addr.ip().to_string();
            update_header(headers, &X_REAL_IP, &client_ip);

            // Add or update the x-forwarded-for header
            let new_x_forwarded_for =
                match headers.get(&X_FORWARDED_FOR).and_then(|v| v.to_str().ok()) {
                    Some(existing) if !existing.trim().is_empty() => {
                        format!("{}, {}", existing.trim(), client_ip)
                    }
                    _ => client_ip.clone(),
                };

            update_header(headers, &X_FORWARDED_FOR, &new_x_forwarded_for);

            // Discard untrusted measurements before inserting verified peer measurements.
            headers.remove(MEASUREMENT_HEADER);
            let measurements = measurements.clone();
            if let Some(measurements) = measurements {
                match measurements.to_header_format() {
                    Ok(header_value) => {
                        headers.insert(MEASUREMENT_HEADER, header_value);
                    }
                    Err(e) => {
                        // This error is highly unlikely - that the measurement values fail to
                        // encode to JSON or fit in an HTTP header
                        error!("Failed to encode measurement values: {e}");
                    }
                }
            }

            update_header(
                headers,
                ATTESTATION_TYPE_HEADER,
                remote_attestation_type.as_str(),
            );

            let target = target.addr.clone();
            let peer = peer.clone();
            let deny_request = deny_request.clone();
            let request_tasks = request_tasks.clone();
            async move {
                if let Some(peer) = peer
                    && !peer.is_allowed().await
                {
                    deny_request.send_replace(());
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "client key revoked",
                    ));
                }
                let response = match Self::handle_http_request(req, target, &request_tasks).await {
                    Ok(res) => {
                        debug!("[proxy-server] Responding {res:?}");
                        res
                    }
                    Err(e) => {
                        warn!("Failed to handle a request from a proxy-client: {e}");
                        let mut resp = Response::new(full(format!("Request failed: {e}")));
                        *resp.status_mut() = hyper::StatusCode::BAD_GATEWAY;
                        resp
                    }
                };
                Ok(with_date(response, SystemTime::now))
            }
        });

        // Serve this connection using the request handler defined above
        let io = TokioIo::new(tls_stream);

        // Setup an HTTP server
        let serve = async {
            match http_version {
                HttpVersion::Http2 => {
                    hyper::server::conn::http2::Builder::new(executor)
                        .timer(hyper_util::rt::tokio::TokioTimer::new())
                        .keep_alive_interval(Some(Duration::from_secs(KEEP_ALIVE_INTERVAL)))
                        .keep_alive_timeout(Duration::from_secs(KEEP_ALIVE_TIMEOUT))
                        .serve_connection(io, service)
                        .await
                }
                HttpVersion::Http1 => {
                    hyper::server::conn::http1::Builder::new()
                        .timer(hyper_util::rt::tokio::TokioTimer::new())
                        .keep_alive(true)
                        .serve_connection(io, service)
                        .await
                }
            }
        };
        tokio::select! {
            biased;
            _ = revoked.changed() => {},
            _ = monitor => { close_connection.send_replace(()); }
            result = serve => result?,
        }

        Ok(())
    }

    // Handle a request from the proxy client to the target server
    async fn handle_http_request(
        req: hyper::Request<hyper::body::Incoming>,
        target: String,
        executor: &TokioExecutor,
    ) -> Result<Response<BoxBody<bytes::Bytes, hyper::Error>>, ProxyError> {
        // Connect to the target server
        let outbound = TcpStream::connect(target).await?;
        let outbound_io = TokioIo::new(outbound);
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .handshake::<_, hyper::body::Incoming>(outbound_io)
            .await?;

        // Revocation also closes the backend socket during a streaming upload or response.
        executor.execute(async move {
            if let Err(e) = conn.await {
                warn!("Client connection error: {e}");
            }
        });

        // Forward the request from the proxy-client to the target server
        match sender.send_request(req).await {
            Ok(resp) => Ok(resp.map(|b| b.boxed())),
            Err(e) => {
                warn!("send_request error: {e}");
                let mut resp = Response::new(full(format!("Request failed: {e}")));
                *resp.status_mut() = hyper::StatusCode::BAD_GATEWAY;
                Ok(resp)
            }
        }
    }
}

/// Helper to create a binary http body
fn full<T: Into<Bytes>>(chunk: T) -> BoxBody<Bytes, hyper::Error> {
    http_body_util::Full::new(chunk.into())
        .map_err(|never| match never {})
        .boxed()
}

/// A proxy client which forwards http traffic to a proxy-server
#[derive(Debug)]
pub struct ProxyClient {
    /// The underlying TCP listener
    listener: TcpListener,
    /// A channel for sending requests to the connection to the proxy-server
    requests_tx: mpsc::Sender<PendingRequest>,
    options: ProxyClientOptions,
    request_slots: Arc<Semaphore>,
}

impl ProxyClient {
    /// Configure request limits before accepting source connections.
    pub fn with_request_options(mut self, options: ProxyClientOptions) -> Self {
        self.request_slots = Arc::new(Semaphore::new(options.max_in_flight_requests.get()));
        self.options = options;
        self
    }

    /// Start with optional TLS client auth
    pub async fn new(
        cert_and_key: Option<TlsCertAndKey>,
        address: impl ToSocketAddrs,
        server_name: String,
        attestation_generator: AttestationGenerator,
        attestation_verifier: AttestationVerifier,
        remote_certificate: Option<CertificateDer<'static>>,
    ) -> Result<Self, ProxyError> {
        let mut client_config =
            tls::client_config(cert_and_key.as_ref(), remote_certificate, false)?;
        ensure_proxy_alpn_protocols(&mut client_config.alpn_protocols);

        let attested_tls_client = AttestedTlsClient::new_with_tls_config(
            client_config,
            attestation_generator,
            attestation_verifier,
            cert_and_key.map(|c| c.cert_chain),
        )?;

        Self::new_with_inner(address, attested_tls_client, &server_name).await
    }

    /// Create a new proxy client with given TLS configuration
    pub async fn new_with_tls_config(
        mut client_config: ClientConfig,
        address: impl ToSocketAddrs,
        target_name: String,
        attestation_generator: AttestationGenerator,
        attestation_verifier: AttestationVerifier,
        cert_chain: Option<Vec<CertificateDer<'static>>>,
    ) -> Result<Self, ProxyError> {
        ensure_proxy_alpn_protocols(&mut client_config.alpn_protocols);

        let attested_tls_client = AttestedTlsClient::new_with_tls_config(
            client_config,
            attestation_generator,
            attestation_verifier,
            cert_chain,
        )?;

        Self::new_with_inner(address, attested_tls_client, &target_name).await
    }

    /// Create a new proxy client with given [AttestedTlsClient]
    pub async fn new_with_inner(
        address: impl ToSocketAddrs,
        attested_tls_client: AttestedTlsClient,
        target_name: &str,
    ) -> Result<Self, ProxyError> {
        let target = normalize_target(target_name, Some(443))?;
        let listener = TcpListener::bind(address).await?;

        // Channel for getting incoming requests from the source client
        let (requests_tx, mut requests_rx) = mpsc::channel::<PendingRequest>(1024);

        // used only to signal "initial connect succeeded" or "failed with error"
        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), ProxyError>>();

        tokio::spawn(async move {
            let mut first = true;
            let mut ready_tx = Some(ready_tx);
            // Retired HTTP/2 connections and their workers drain in the background
            // without blocking a fresh connection.
            let mut draining = tokio::task::JoinSet::new();
            let mut deferred = None;
            'reconnect: loop {
                let (sender, conn, measurements, remote_attestation_type) =
                    // Connect to the proxy server and provide / verify attestation
                    match Self::setup_connection_with_backoff(&target, &attested_tls_client, first)
                        .await
                    {
                        Ok(output) => {
                            if first {
                                if let Some(tx) = ready_tx.take() {
                                    let _ = tx.send(Ok(()));
                                }
                                first = false;
                            }
                            output
                        }
                        Err(err) => {
                            if first {
                                if let Some(tx) = ready_tx.take() {
                                    let _ = tx.send(Err(err));
                                }
                                return;
                            } else {
                                error!("Reconnect setup failed unexpectedly: {err}");
                                continue;
                            }
                        }
                    };

                // HTTP/2 drivers survive retirement so accepted streams can finish.
                // Workers retain their deadlines and connection-specific measurements.
                let http2 = matches!(sender, HttpSender::Http2(_));
                let mut connection = tokio::task::JoinSet::new();
                connection.spawn(conn);
                let mut in_flight = tokio::task::JoinSet::new();
                let mut sender = Some(sender);
                loop {
                    tokio::select! {
                        incoming = async {
                            match deferred.take() {
                                Some(pending) => Some(pending),
                                None => requests_rx.recv().await,
                            }
                        }, if sender.is_some() => {
                            let Some(pending) = incoming else {
                                break 'reconnect;
                            };
                            let Some(request_sender) = take_sender(&mut sender) else {
                                // This request has not been dispatched. Preserve its
                                // deadline and permit across reconnect; never replay
                                // a request already handed to a worker.
                                deferred = Some(pending);
                                break;
                            };
                            in_flight.spawn(forward(
                                request_sender,
                                pending,
                                measurements.clone(),
                                remote_attestation_type,
                            ));
                        }
                        result = in_flight.join_next(), if !in_flight.is_empty() => {
                            if let Some(result) = result
                                && worker_finished(&mut sender, result) {
                                break;
                            }
                        }
                        _ = connection.join_next() => {
                            warn!("Connection dropped - reconnecting...");
                            break;
                        }
                        _ = draining.join_next(), if !draining.is_empty() => {}
                    }
                }
                drop(sender);
                if !http2 {
                    connection.abort_all();
                }
                if !in_flight.is_empty() || !connection.is_empty() {
                    draining.spawn(async move {
                        tokio::join!(
                            async { while in_flight.join_next().await.is_some() {} },
                            async { while connection.join_next().await.is_some() {} },
                        );
                    });
                }
            }
        });

        match ready_rx.await {
            Ok(Ok(())) => Ok(Self {
                listener,
                requests_tx,
                options: ProxyClientOptions::default(),
                request_slots: Arc::new(Semaphore::new(
                    ProxyClientOptions::default().max_in_flight_requests.get(),
                )),
            }),
            Ok(Err(e)) => Err(e),
            Err(e) => Err(e.into()),
        }
    }

    /// Helper to return the local socket address from the underlying TCP listener
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accept an incoming connection and handle it in a separate task
    pub async fn accept(&self) -> io::Result<tokio::task::JoinHandle<()>> {
        let (inbound, _client_addr) = self.listener.accept().await?;

        let requests_tx = self.requests_tx.clone();
        let options = self.options;
        let request_slots = self.request_slots.clone();

        let handle = tokio::spawn(async move {
            if let Err(err) =
                Self::handle_connection(inbound, requests_tx, options, request_slots).await
            {
                warn!("Failed to handle connection from source client: {err}");
            }
        });

        Ok(handle)
    }

    /// Handle an incoming connection from the source client
    async fn handle_connection(
        inbound: TcpStream,
        requests_tx: mpsc::Sender<PendingRequest>,
        options: ProxyClientOptions,
        request_slots: Arc<Semaphore>,
    ) -> Result<(), ProxyError> {
        tracing::debug!("proxy-client accepted connection");

        let (inbound, activity, idle_timeout) =
            client_request::response_idle::new(inbound, options.response_body_idle_timeout);

        // Setup http server and handler
        let http = hyper::server::conn::http1::Builder::new();
        let service = service_fn(move |req| {
            let requests_tx = requests_tx.clone();
            let request_slots = request_slots.clone();
            let activity = activity.clone();
            async move {
                let response =
                    match Self::handle_http_request(req, requests_tx, options, request_slots).await
                    {
                        Ok(res) => res,
                        Err(e) => {
                            warn!("send_request error: {e}");
                            let mut resp = Response::new(
                                full(format!("Request failed: {e}"))
                                    .map_err(Into::into)
                                    .boxed(),
                            );
                            *resp.status_mut() = hyper::StatusCode::BAD_GATEWAY;
                            resp
                        }
                    };
                Ok::<_, hyper::Error>(activity.track(with_date(response, SystemTime::now)))
            }
        });

        let io = TokioIo::new(inbound);
        tokio::select! {
            result = http.serve_connection(io, service) => result?,
            _ = idle_timeout => {
                warn!("Closing source connection after response-body idle timeout");
            }
        }

        Ok(())
    }

    // Attempt connection and handshake with the proxy-server
    // If it fails retry with a backoff (indefinately)
    async fn setup_connection_with_backoff(
        target: &str,
        attested_tls_client: &AttestedTlsClient,
        should_bail: bool,
    ) -> Result<
        (
            HttpSender,
            HttpConnection,
            Option<MultiMeasurements>,
            AttestationType,
        ),
        ProxyError,
    > {
        let mut delay = Duration::from_secs(1);
        let max_delay = Duration::from_secs(SERVER_RECONNECT_MAX_BACKOFF_SECS);

        loop {
            match Self::setup_connection(attested_tls_client, target).await {
                Ok(output) => {
                    return Ok(output);
                }
                Err(e) => {
                    if matches!(e, ProxyError::Io(_)) || !should_bail {
                        warn!("Reconnect failed: {e}. Retrying in {:#?}...", delay);
                        tokio::time::sleep(delay).await;

                        // increase delay for next time (exponential), but clamp to max_delay
                        delay = std::cmp::min(delay * 2, max_delay);
                    } else {
                        // If we get a non-IO error and should_bail is true, bail
                        return Err(e);
                    }
                }
            }
        }
    }

    /// Connect to the proxy-server, do TLS handshake and remote attestation
    async fn setup_connection(
        inner: &AttestedTlsClient,
        target: &str,
    ) -> Result<
        (
            HttpSender,
            HttpConnection,
            Option<MultiMeasurements>,
            AttestationType,
        ),
        ProxyError,
    > {
        tokio::time::timeout(CONNECTION_SETUP_TIMEOUT, async {
            let (tls_stream, measurements, remote_attestation_type) =
                inner.connect_tcp(target).await?;
            debug!("[proxy-client] Connected to proxy server with measurements: {measurements:?}");

            // The attestation exchange is now complete - setup an HTTP client
            let http_version = HttpVersion::from_negotiated_protocol_client(&tls_stream);

            let outbound_io = TokioIo::new(tls_stream);
            let (sender, conn) = match http_version {
                HttpVersion::Http2 => {
                    let (sender, conn) =
                        client_request::http2::handshake(outbound_io.into_inner()).await?;
                    (sender.into(), conn.into())
                }
                HttpVersion::Http1 => {
                    let (sender, conn) = hyper::client::conn::http1::Builder::new()
                        .handshake::<_, client_request::RequestBody>(outbound_io)
                        .await?;
                    (sender.into(), conn.into())
                }
            };

            // Return the HTTP client, as well as remote measurements
            Ok((sender, conn, measurements, remote_attestation_type))
        })
        .await
        .map_err(|_| ProxyError::SetupTimeout)?
    }

    // Handle a request from the source client to the proxy server
    async fn handle_http_request(
        req: hyper::Request<hyper::body::Incoming>,
        requests_tx: mpsc::Sender<PendingRequest>,
        options: ProxyClientOptions,
        request_slots: Arc<Semaphore>,
    ) -> Result<client_request::ProxyResponse, ProxyError> {
        let deadline = tokio::time::Instant::now() + options.request_timeout;
        let result = tokio::time::timeout_at(deadline, async {
            let permit = request_slots
                .acquire_owned()
                .await
                .expect("request semaphore is never closed");
            let (response_tx, response_rx) = oneshot::channel();
            requests_tx
                .send(PendingRequest {
                    request: req,
                    response_tx,
                    deadline,
                    permit,
                })
                .await?;
            Ok::<_, ProxyError>(response_rx.await?)
        })
        .await;
        match result {
            Ok(result) => result,
            Err(_) => Ok(gateway_timeout()),
        }
    }
}

/// Update a request/response header if we are able to encode the header value
///
/// This avoids bailing on bad header values - the headers are simply not updated
fn update_header<K>(
    headers: &mut HeaderMap,
    header_name: K,
    header_value: &str,
) -> Option<HeaderValue>
where
    K: ::http::header::IntoHeaderName + std::fmt::Display,
{
    if let Ok(value) = HeaderValue::from_str(header_value) {
        headers.insert(header_name, value)
    } else {
        error!("Failed to encode {header_name} header value: {header_value}");
        None
    }
}

/// An error when running a proxy client or server
#[derive(Error, Debug)]
pub enum ProxyError {
    #[error("Connection setup timed out")]
    SetupTimeout,
    #[error("Invalid target: {0}")]
    InvalidTarget(#[from] InvalidTarget),
    #[error("Failed to get server ceritifcate")]
    NoCertificate,
    #[error("TLS: {0}")]
    Rustls(#[from] tokio_rustls::rustls::Error),
    #[error("Verifier builder: {0}")]
    VerifierBuilder(#[from] VerifierBuilderError),
    #[error("IO: {0}")]
    Io(#[from] std::io::Error),
    #[error("Attestation: {0}")]
    Attestation(#[from] AttestationError),
    #[error("Integer conversion: {0}")]
    IntConversion(#[from] TryFromIntError),
    #[error("Bad host name: {0}")]
    BadDnsName(#[from] tokio_rustls::rustls::pki_types::InvalidDnsNameError),
    #[error("HTTP: {0}")]
    Hyper(#[from] hyper::Error),
    #[error("HTTP/2: {0}")]
    Http2(#[from] h2::Error),
    #[error("HTTP request: {0}")]
    Reqwest(#[from] reqwest::Error),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Could not forward response - sender was dropped")]
    OneShotRecv(#[from] oneshot::error::RecvError),
    #[error("Failed to send request, connection to proxy-server dropped")]
    MpscSend,
    #[error("Attested TLS: {0}")]
    AttestedTls(#[from] AttestedTlsError),
}

impl From<mpsc::error::SendError<PendingRequest>> for ProxyError {
    fn from(_err: mpsc::error::SendError<PendingRequest>) -> Self {
        Self::MpscSend
    }
}

/// Stop Hyper's spawned stream and forwarding tasks when their connection is revoked.
#[derive(Clone, Default)]
pub(crate) struct TokioExecutor {
    revoked: Option<watch::Receiver<()>>,
}

// Implement the `hyper::rt::Executor` trait for `TokioExecutor` so that it can be used to spawn
// tasks in the hyper runtime.
impl<F> hyper::rt::Executor<F> for TokioExecutor
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        if let Some(mut revoked) = self.revoked.clone() {
            tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = revoked.changed() => {},
                    _ = fut => {},
                }
            });
        } else {
            tokio::spawn(fut);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::http::{
        attestation::{CachePolicy, measurements::MeasurementPolicy},
        attested_tls::get_tls_cert_with_config,
    };
    use tokio::io::{AsyncRead, AsyncReadExt};

    use super::*;
    use test_helpers::{
        example_http_service, generate_certificate_chain, generate_tls_config,
        generate_tls_config_with_client_auth, init_tracing, mock_dcap_measurements,
    };
    use tokio_rustls::rustls::ServerConfig;

    #[test]
    fn generated_dates_follow_a_backward_clock_step() {
        use std::time::UNIX_EPOCH;
        let second = Duration::from_secs(1);
        for (now, expected) in [
            (UNIX_EPOCH + second, "Thu, 01 Jan 1970 00:00:01 GMT"),
            (UNIX_EPOCH - second, "Wed, 31 Dec 1969 23:59:59 GMT"),
        ] {
            let response = with_date(Response::new(()), || now);
            assert_eq!(response.headers()[::http::header::DATE], expected);
        }
    }

    #[test]
    fn proxy_alpn_protocols_prefer_http2() {
        let mut protocols = Vec::new();
        ensure_proxy_alpn_protocols(&mut protocols);

        assert_eq!(protocols, vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()]);
    }

    #[test]
    fn proxy_alpn_protocols_preserve_existing_order_without_duplicates() {
        let mut protocols = vec![ALPN_HTTP11.to_vec(), ALPN_H2.to_vec()];
        ensure_proxy_alpn_protocols(&mut protocols);

        assert_eq!(protocols, vec![ALPN_HTTP11.to_vec(), ALPN_H2.to_vec()]);
    }

    #[tokio::test]
    async fn http_proxy_default_constructors_work() {
        check_http_proxy(false, None).await;
    }

    #[tokio::test]
    async fn http_proxy_accepts_listed_client_key() {
        use tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer;

        let file = tempfile::NamedTempFile::new().unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = rcgen::CertificateParams::default()
            .self_signed(&key)
            .unwrap();
        std::fs::write(file.path(), hex::encode(key.public_key_raw())).unwrap();
        let auth = tls::ClientAuth::KeyAllowlist {
            path: file.path().to_owned(),
            open_when_missing: false,
        };
        let identity = TlsCertAndKey {
            cert_chain: vec![cert.der().clone()],
            key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        };
        check_http_proxy(auth, Some(identity)).await;
    }

    async fn check_http_proxy(
        auth: impl Into<tls::ClientAuth>,
        client_identity: Option<TlsCertAndKey>,
    ) {
        let target_addr = example_http_service().await;

        let (cert_chain, private_key) = generate_certificate_chain("127.0.0.1".parse().unwrap());
        let server_cert = cert_chain[0].clone();

        let proxy_server = ProxyServer::new(
            TlsCertAndKey {
                cert_chain,
                key: private_key,
            },
            "127.0.0.1:0",
            target_addr.to_string(),
            AttestationGenerator::new(AttestationType::DcapTdx, None).unwrap(),
            AttestationVerifier::expect_none(),
            auth,
        )
        .await
        .unwrap();

        let proxy_addr = proxy_server.local_addr().unwrap();

        tokio::spawn(async move {
            proxy_server.accept().await.unwrap();
        });

        let proxy_client = ProxyClient::new(
            client_identity,
            "127.0.0.1:0".to_string(),
            proxy_addr.to_string(),
            AttestationGenerator::with_no_attestation(),
            AttestationVerifier::mock(),
            Some(server_cert),
        )
        .await
        .unwrap();

        let proxy_client_addr = proxy_client.local_addr().unwrap();

        tokio::spawn(async move {
            proxy_client.accept().await.unwrap();
        });

        let res = reqwest::get(format!("http://{}", proxy_client_addr))
            .await
            .unwrap();

        let headers = res.headers();

        let attestation_type = headers
            .get(ATTESTATION_TYPE_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(attestation_type, AttestationType::DcapTdx.as_str());

        let measurements_json = headers.get(MEASUREMENT_HEADER).unwrap().to_str().unwrap();
        let measurements =
            MultiMeasurements::from_header_format(measurements_json, AttestationType::DcapTdx)
                .unwrap();
        assert_eq!(measurements, mock_dcap_measurements());

        let res_body = res.text().await.unwrap();
        assert_eq!(res_body, "No measurements");
    }

    #[tokio::test]
    async fn http_proxy_sanitizes_measurement_headers() {
        for protocol in [ALPN_HTTP11, ALPN_H2] {
            for attested in [false, true] {
                let app = axum::Router::new().route(
                    "/",
                    axum::routing::get(|headers: HeaderMap| async move {
                        let received: Vec<String> = headers
                            .get_all(MEASUREMENT_HEADER)
                            .iter()
                            .map(|value| value.to_str().unwrap().to_owned())
                            .collect();
                        let mut headers = HeaderMap::new();
                        headers.append(
                            MEASUREMENT_HEADER,
                            HeaderValue::from_static("forged-server"),
                        );
                        headers.append(
                            MEASUREMENT_HEADER,
                            HeaderValue::from_static("another-forgery"),
                        );
                        (headers, axum::Json(received))
                    }),
                );
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let target_addr = listener.local_addr().unwrap();
                let backend = tokio::spawn(async move {
                    axum::serve(listener, app).await.unwrap();
                });

                let (cert_chain, private_key) =
                    generate_certificate_chain("127.0.0.1".parse().unwrap());
                let (mut server_config, mut client_config) =
                    generate_tls_config(cert_chain.clone(), private_key);
                server_config.alpn_protocols = vec![protocol.to_vec()];
                client_config.alpn_protocols = vec![protocol.to_vec()];

                let (generator, verifier, expected) = if attested {
                    (
                        AttestationGenerator::new(AttestationType::DcapTdx, None).unwrap(),
                        AttestationVerifier::mock(),
                        vec![
                            serde_json::from_str::<serde_json::Value>(
                                mock_dcap_measurements()
                                    .to_header_format()
                                    .unwrap()
                                    .to_str()
                                    .unwrap(),
                            )
                            .unwrap(),
                        ],
                    )
                } else {
                    (
                        AttestationGenerator::with_no_attestation(),
                        AttestationVerifier::expect_none(),
                        Vec::new(),
                    )
                };
                let server = ProxyServer::new_with_tls_config(
                    cert_chain,
                    server_config,
                    "127.0.0.1:0",
                    target_addr.to_string(),
                    generator.clone(),
                    verifier.clone(),
                )
                .await
                .unwrap();
                let server_addr = server.local_addr().unwrap();
                tokio::spawn(async move { server.accept().await.unwrap() });

                let client = ProxyClient::new_with_tls_config(
                    client_config,
                    "127.0.0.1:0",
                    server_addr.to_string(),
                    generator,
                    verifier,
                    None,
                )
                .await
                .unwrap();
                let client_addr = client.local_addr().unwrap();
                tokio::spawn(async move { client.accept().await.unwrap() });

                let response = reqwest::Client::new()
                    .get(format!("http://{client_addr}/"))
                    .header(MEASUREMENT_HEADER, "forged-client")
                    .header(MEASUREMENT_HEADER, "another-forgery")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), ::http::StatusCode::OK);
                let response_measurements: Vec<_> = response
                    .headers()
                    .get_all(MEASUREMENT_HEADER)
                    .iter()
                    .map(|value| {
                        serde_json::from_str::<serde_json::Value>(value.to_str().unwrap()).unwrap()
                    })
                    .collect();
                assert_eq!(response_measurements, expected);
                let request_measurements: Vec<String> =
                    serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
                let request_measurements: Vec<_> = request_measurements
                    .iter()
                    .map(|value| serde_json::from_str::<serde_json::Value>(value).unwrap())
                    .collect();
                assert_eq!(request_measurements, expected);
                backend.abort();
            }
        }
    }

    // Server has mock DCAP, client has no attestation and no client auth
    #[tokio::test]
    async fn http_proxy_with_server_attestation() {
        let _ = tracing_subscriber::fmt::try_init();
        let target_addr = example_http_service().await;

        let (cert_chain, private_key) = generate_certificate_chain("127.0.0.1".parse().unwrap());
        let (server_config, client_config) = generate_tls_config(cert_chain.clone(), private_key);

        let proxy_server = ProxyServer::new_with_tls_config(
            cert_chain,
            server_config,
            "127.0.0.1:0",
            target_addr.to_string(),
            AttestationGenerator::new(AttestationType::DcapTdx, None).unwrap(),
            AttestationVerifier::expect_none(),
        )
        .await
        .unwrap();

        let proxy_addr = proxy_server.local_addr().unwrap();

        tokio::spawn(async move {
            proxy_server.accept().await.unwrap();
        });

        let proxy_client = ProxyClient::new_with_tls_config(
            client_config,
            "127.0.0.1:0".to_string(),
            proxy_addr.to_string(),
            AttestationGenerator::with_no_attestation(),
            AttestationVerifier::mock(),
            None,
        )
        .await
        .unwrap();

        let proxy_client_addr = proxy_client.local_addr().unwrap();

        tokio::spawn(async move {
            proxy_client.accept().await.unwrap();
        });

        let res = reqwest::get(format!("http://{}", proxy_client_addr.to_string()))
            .await
            .unwrap();

        let headers = res.headers();

        let attestation_type = headers
            .get(ATTESTATION_TYPE_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(attestation_type, AttestationType::DcapTdx.as_str());

        let measurements_json = headers.get(MEASUREMENT_HEADER).unwrap().to_str().unwrap();
        let measurements =
            MultiMeasurements::from_header_format(measurements_json, AttestationType::DcapTdx)
                .unwrap();
        assert_eq!(measurements, mock_dcap_measurements());

        let res_body = res.text().await.unwrap();
        assert_eq!(res_body, "No measurements");
    }

    // Server has no attestation, client has mock DCAP and client auth
    #[tokio::test]
    async fn http_proxy_client_attestation() {
        let target_addr = example_http_service().await;

        let (server_cert_chain, server_private_key) =
            generate_certificate_chain("127.0.0.1".parse().unwrap());
        let (client_cert_chain, client_private_key) =
            generate_certificate_chain("127.0.0.1".parse().unwrap());

        let (
            (_client_tls_server_config, client_tls_client_config),
            (server_tls_server_config, _server_tls_client_config),
        ) = generate_tls_config_with_client_auth(
            client_cert_chain.clone(),
            client_private_key,
            server_cert_chain.clone(),
            server_private_key,
        );

        let proxy_server = ProxyServer::new_with_tls_config(
            server_cert_chain,
            server_tls_server_config,
            "127.0.0.1:0",
            target_addr.to_string(),
            AttestationGenerator::with_no_attestation(),
            AttestationVerifier::mock(),
        )
        .await
        .unwrap();

        let proxy_addr = proxy_server.local_addr().unwrap();

        tokio::spawn(async move {
            // Accept one connection, then finish
            proxy_server.accept().await.unwrap();
        });

        let proxy_client = ProxyClient::new_with_tls_config(
            client_tls_client_config,
            "127.0.0.1:0",
            proxy_addr.to_string(),
            AttestationGenerator::new(AttestationType::DcapTdx, None).unwrap(),
            AttestationVerifier::expect_none(),
            Some(client_cert_chain),
        )
        .await
        .unwrap();

        let proxy_client_addr = proxy_client.local_addr().unwrap();

        tokio::spawn(async move {
            // Accept two connections, then finish
            proxy_client.accept().await.unwrap();
            proxy_client.accept().await.unwrap();
        });

        let res = reqwest::get(format!("http://{}", proxy_client_addr.to_string()))
            .await
            .unwrap();

        // We expect no measurements from the server
        let headers = res.headers();
        assert!(headers.get(MEASUREMENT_HEADER).is_none());

        let attestation_type = headers
            .get(ATTESTATION_TYPE_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(attestation_type, AttestationType::None.as_str());

        let res_body = res.text().await.unwrap();

        // The response body shows us what was in the request header (as the test http server
        // handler puts them there)
        let measurements =
            MultiMeasurements::from_header_format(&res_body, AttestationType::DcapTdx).unwrap();
        assert_eq!(measurements, mock_dcap_measurements());
    }

    // Server has no attestation, client has mock DCAP but no client auth
    #[tokio::test]
    async fn http_proxy_client_attestation_no_client_auth() {
        let target_addr = example_http_service().await;

        let (server_cert_chain, server_private_key) =
            generate_certificate_chain("127.0.0.1".parse().unwrap());
        let (server_config, client_config) =
            generate_tls_config(server_cert_chain.clone(), server_private_key);

        let proxy_server = ProxyServer::new_with_tls_config(
            server_cert_chain,
            server_config,
            "127.0.0.1:0",
            target_addr.to_string(),
            AttestationGenerator::with_no_attestation(),
            AttestationVerifier::mock(),
        )
        .await
        .unwrap();

        let proxy_addr = proxy_server.local_addr().unwrap();

        tokio::spawn(async move {
            // Accept one connection, then finish
            proxy_server.accept().await.unwrap();
        });

        let proxy_client = ProxyClient::new_with_tls_config(
            client_config,
            "127.0.0.1:0",
            proxy_addr.to_string(),
            AttestationGenerator::new(AttestationType::DcapTdx, None).unwrap(),
            AttestationVerifier::expect_none(),
            None,
        )
        .await
        .unwrap();

        let proxy_client_addr = proxy_client.local_addr().unwrap();

        tokio::spawn(async move {
            // Accept two connections, then finish
            proxy_client.accept().await.unwrap();
            proxy_client.accept().await.unwrap();
        });

        let res = reqwest::get(format!("http://{}", proxy_client_addr.to_string()))
            .await
            .unwrap();

        // We expect no measurements from the server
        let headers = res.headers();
        assert!(headers.get(MEASUREMENT_HEADER).is_none());

        let attestation_type = headers
            .get(ATTESTATION_TYPE_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(attestation_type, AttestationType::None.as_str());

        let res_body = res.text().await.unwrap();

        // The response body shows us what was in the request header (as the test http server
        // handler puts them there)
        let measurements =
            MultiMeasurements::from_header_format(&res_body, AttestationType::DcapTdx).unwrap();
        assert_eq!(measurements, mock_dcap_measurements());
    }

    // Server has mock DCAP, client has mock DCAP and client auth
    #[tokio::test]
    async fn http_proxy_mutual_attestation() {
        let target_addr = example_http_service().await;

        let (server_cert_chain, server_private_key) =
            generate_certificate_chain("127.0.0.1".parse().unwrap());
        let (client_cert_chain, client_private_key) =
            generate_certificate_chain("127.0.0.1".parse().unwrap());

        let (
            (_client_tls_server_config, client_tls_client_config),
            (server_tls_server_config, _server_tls_client_config),
        ) = generate_tls_config_with_client_auth(
            client_cert_chain.clone(),
            client_private_key,
            server_cert_chain.clone(),
            server_private_key,
        );

        let proxy_server = ProxyServer::new_with_tls_config(
            server_cert_chain,
            server_tls_server_config,
            "127.0.0.1:0",
            target_addr.to_string(),
            AttestationGenerator::new(AttestationType::DcapTdx, None).unwrap(),
            AttestationVerifier::mock(),
        )
        .await
        .unwrap();

        let proxy_addr = proxy_server.local_addr().unwrap();

        tokio::spawn(async move {
            // Accept one connection, then finish
            proxy_server.accept().await.unwrap();
        });

        let proxy_client = ProxyClient::new_with_tls_config(
            client_tls_client_config,
            "127.0.0.1:0",
            proxy_addr.to_string(),
            AttestationGenerator::new(AttestationType::DcapTdx, None).unwrap(),
            AttestationVerifier::mock(),
            Some(client_cert_chain),
        )
        .await
        .unwrap();

        let proxy_client_addr = proxy_client.local_addr().unwrap();

        tokio::spawn(async move {
            // Accept two connections, then finish
            proxy_client.accept().await.unwrap();
            proxy_client.accept().await.unwrap();
        });

        let res = reqwest::get(format!("http://{}", proxy_client_addr.to_string()))
            .await
            .unwrap();

        let headers = res.headers();
        let measurements_json = headers.get(MEASUREMENT_HEADER).unwrap().to_str().unwrap();
        let measurements =
            MultiMeasurements::from_header_format(measurements_json, AttestationType::DcapTdx)
                .unwrap();
        assert_eq!(measurements, mock_dcap_measurements());

        let attestation_type = headers
            .get(ATTESTATION_TYPE_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(attestation_type, AttestationType::DcapTdx.as_str());

        let res_body = res.text().await.unwrap();

        // The response body shows us what was in the request header (as the test http server
        // handler puts them there)
        let measurements =
            MultiMeasurements::from_header_format(&res_body, AttestationType::DcapTdx).unwrap();
        assert_eq!(measurements, mock_dcap_measurements());

        // Now do another request - to check that the connection has stayed open
        let res = reqwest::get(format!("http://{}", proxy_client_addr.to_string()))
            .await
            .unwrap();

        let headers = res.headers();
        let measurements_json = headers.get(MEASUREMENT_HEADER).unwrap().to_str().unwrap();
        let measurements =
            MultiMeasurements::from_header_format(measurements_json, AttestationType::DcapTdx)
                .unwrap();
        assert_eq!(measurements, mock_dcap_measurements());

        let attestation_type = headers
            .get(ATTESTATION_TYPE_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(attestation_type, AttestationType::DcapTdx.as_str());

        let res_body = res.text().await.unwrap();

        // The response body shows us what was in the request header (as the test http server
        // handler puts them there)
        let measurements =
            MultiMeasurements::from_header_format(&res_body, AttestationType::DcapTdx).unwrap();
        assert_eq!(measurements, mock_dcap_measurements());
    }

    // Server has mock DCAP, client no attestation - just get the server certificate
    #[tokio::test]
    async fn test_get_tls_cert() {
        let target_addr = example_http_service().await;

        let (cert_chain, private_key) = generate_certificate_chain("127.0.0.1".parse().unwrap());
        let (server_config, client_config) = generate_tls_config(cert_chain.clone(), private_key);

        let proxy_server = ProxyServer::new_with_tls_config(
            cert_chain.clone(),
            server_config,
            "127.0.0.1:0",
            target_addr.to_string(),
            AttestationGenerator::new(AttestationType::DcapTdx, None).unwrap(),
            AttestationVerifier::expect_none(),
        )
        .await
        .unwrap();

        let proxy_server_addr = proxy_server.local_addr().unwrap();

        tokio::spawn(async move {
            proxy_server.accept().await.unwrap();
        });

        let (retrieved_chain, _measurements) = get_tls_cert_with_config(
            &proxy_server_addr.to_string(),
            AttestationVerifier::mock(),
            client_config,
        )
        .await
        .unwrap();

        assert_eq!(retrieved_chain, cert_chain);
    }

    // Negative test - server does not provide attestation but client requires it
    // Server has no attestaion, client has no attestation and no client auth
    #[tokio::test]
    async fn fails_on_no_attestation_when_expected() {
        let target_addr = example_http_service().await;

        let (cert_chain, private_key) = generate_certificate_chain("127.0.0.1".parse().unwrap());
        let (server_config, client_config) = generate_tls_config(cert_chain.clone(), private_key);

        let proxy_server = ProxyServer::new_with_tls_config(
            cert_chain,
            server_config,
            "127.0.0.1:0",
            target_addr.to_string(),
            AttestationGenerator::with_no_attestation(),
            AttestationVerifier::expect_none(),
        )
        .await
        .unwrap();

        let proxy_addr = proxy_server.local_addr().unwrap();

        tokio::spawn(async move {
            proxy_server.accept().await.unwrap();
        });

        let proxy_client_result = ProxyClient::new_with_tls_config(
            client_config,
            "127.0.0.1:0".to_string(),
            proxy_addr.to_string(),
            AttestationGenerator::with_no_attestation(),
            AttestationVerifier::mock(),
            None,
        )
        .await;

        assert!(matches!(
            proxy_client_result.unwrap_err(),
            ProxyError::AttestedTls(AttestedTlsError::Attestation(
                AttestationError::AttestationTypeNotAccepted
            ))
        ));
    }

    // Negative test - server does not provide attestation but client requires it
    // Server has no attestaion, client has no attestation and no client auth
    #[tokio::test]
    async fn fails_on_bad_measurements() {
        let target_addr = example_http_service().await;

        let (cert_chain, private_key) = generate_certificate_chain("127.0.0.1".parse().unwrap());
        let (server_config, client_config) = generate_tls_config(cert_chain.clone(), private_key);

        let proxy_server = ProxyServer::new_with_tls_config(
            cert_chain,
            server_config,
            "127.0.0.1:0",
            target_addr.to_string(),
            AttestationGenerator::new(AttestationType::DcapTdx, None).unwrap(),
            AttestationVerifier::expect_none(),
        )
        .await
        .unwrap();

        let proxy_addr = proxy_server.local_addr().unwrap();

        tokio::spawn(async move {
            proxy_server.accept().await.unwrap();
        });

        let measurement_policy = MeasurementPolicy::from_json_bytes(
            br#"
            [{
                "measurement_id": "test",
                "attestation_type": "dcap-tdx",
                "measurements": {
                    "0": { "expected": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" },
                    "1": { "expected": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" },
                    "2": { "expected": "010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101" },
                    "3": { "expected": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" },
                    "4": { "expected": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" }
                }
            }]
            "#
            .to_vec(),
        )
        .unwrap();

        let attestation_verifier = AttestationVerifier::builder(measurement_policy)
            .with_cache_policy(CachePolicy::Passthrough)
            .build();

        let proxy_client_result = ProxyClient::new_with_tls_config(
            client_config,
            "127.0.0.1:0".to_string(),
            proxy_addr.to_string(),
            AttestationGenerator::with_no_attestation(),
            attestation_verifier,
            None,
        )
        .await;

        assert!(matches!(
            proxy_client_result.unwrap_err(),
            ProxyError::AttestedTls(AttestedTlsError::Attestation(
                AttestationError::MeasurementsNotAccepted
            ))
        ));
    }

    #[tokio::test]
    async fn http_proxy_client_reconnects_on_lost_connection() {
        init_tracing();

        let target_addr = example_http_service().await;

        let (cert_chain, private_key) = generate_certificate_chain("127.0.0.1".parse().unwrap());
        let (server_config, client_config) = generate_tls_config(cert_chain.clone(), private_key);

        let proxy_server = ProxyServer::new_with_tls_config(
            cert_chain,
            server_config,
            "127.0.0.1:0",
            target_addr.to_string(),
            AttestationGenerator::new(AttestationType::DcapTdx, None).unwrap(),
            AttestationVerifier::expect_none(),
        )
        .await
        .unwrap();

        let proxy_addr = proxy_server.local_addr().unwrap();

        // This is used to trigger a dropped connection to the proxy server
        let (connection_breaker_tx, connection_breaker_rx) = oneshot::channel();

        tokio::spawn(async move {
            let connection_handle = proxy_server.accept().await.unwrap();

            // Wait for a signal to simulate a dropped connection, then drop the task handling the
            // connection
            connection_breaker_rx.await.unwrap();
            connection_handle.abort();

            // Now accept another connection
            proxy_server.accept().await.unwrap();
        });

        let proxy_client = ProxyClient::new_with_tls_config(
            client_config,
            "127.0.0.1:0".to_string(),
            proxy_addr.to_string(),
            AttestationGenerator::with_no_attestation(),
            AttestationVerifier::mock(),
            None,
        )
        .await
        .unwrap();

        let proxy_client_addr = proxy_client.local_addr().unwrap();

        tokio::spawn(async move {
            proxy_client.accept().await.unwrap();
            proxy_client.accept().await.unwrap();
        });

        let _initial_response = reqwest::get(format!("http://{}", proxy_client_addr.to_string()))
            .await
            .unwrap();

        // Now break the connection
        connection_breaker_tx.send(()).unwrap();

        // Make another request
        let res = reqwest::get(format!("http://{}", proxy_client_addr.to_string()))
            .await
            .unwrap();

        let headers = res.headers();

        let attestation_type = headers
            .get(ATTESTATION_TYPE_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(attestation_type, AttestationType::DcapTdx.as_str());

        let measurements_json = headers.get(MEASUREMENT_HEADER).unwrap().to_str().unwrap();
        let measurements =
            MultiMeasurements::from_header_format(measurements_json, AttestationType::DcapTdx)
                .unwrap();
        assert_eq!(measurements, mock_dcap_measurements());

        let res_body = res.text().await.unwrap();
        assert_eq!(res_body, "No measurements");
    }

    // Use HTTP 1.1
    #[tokio::test]
    async fn http_proxy_with_http1() {
        let target_addr = example_http_service().await;

        let (cert_chain, private_key) = generate_certificate_chain("127.0.0.1".parse().unwrap());
        let (mut server_config, client_config) =
            generate_tls_config(cert_chain.clone(), private_key);

        server_config.alpn_protocols.push(ALPN_HTTP11.to_vec());

        let attested_tls_server = AttestedTlsServer::new_with_tls_config(
            cert_chain,
            server_config,
            AttestationGenerator::new(AttestationType::DcapTdx, None).unwrap(),
            AttestationVerifier::expect_none(),
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let proxy_server = ProxyServer {
            attested_tls_server,
            listener: listener.into(),
            connection_slots: Arc::new(Semaphore::new(crate::DEFAULT_MAX_CONNECTIONS.get())),
            target: ForwardTarget {
                host: target_addr.to_string(),
                addr: target_addr.to_string(),
            },
        };

        let proxy_addr = proxy_server.local_addr().unwrap();

        tokio::spawn(async move {
            proxy_server.accept().await.unwrap();
        });

        let proxy_client = ProxyClient::new_with_tls_config(
            client_config,
            "127.0.0.1:0".to_string(),
            proxy_addr.to_string(),
            AttestationGenerator::with_no_attestation(),
            AttestationVerifier::mock(),
            None,
        )
        .await
        .unwrap();

        let proxy_client_addr = proxy_client.local_addr().unwrap();

        tokio::spawn(async move {
            proxy_client.accept().await.unwrap();
        });

        let res = reqwest::get(format!("http://{}", proxy_client_addr.to_string()))
            .await
            .unwrap();

        let headers = res.headers();
        assert!(headers.contains_key(::http::header::DATE));

        let attestation_type = headers
            .get(ATTESTATION_TYPE_HEADER)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(attestation_type, AttestationType::DcapTdx.as_str());

        let measurements_json = headers.get(MEASUREMENT_HEADER).unwrap().to_str().unwrap();
        let measurements =
            MultiMeasurements::from_header_format(measurements_json, AttestationType::DcapTdx)
                .unwrap();
        assert_eq!(measurements, mock_dcap_measurements());

        let res_body = res.text().await.unwrap();
        assert_eq!(res_body, "No measurements");
    }

    fn tls_configs() -> (Vec<CertificateDer<'static>>, ServerConfig, ClientConfig) {
        let (certs, key) = generate_certificate_chain("127.0.0.1".parse().unwrap());
        let (mut server, mut client) = generate_tls_config(certs.clone(), key);
        server.alpn_protocols = vec![ALPN_H2.to_vec()];
        client.alpn_protocols = vec![ALPN_H2.to_vec()];
        (certs, server, client)
    }

    // Raw TLS peers need the wire ALPN normally added by AttestedTlsClient/Server.
    fn wire_protocols() -> Vec<Vec<u8>> {
        attested_tls::SUPPORTED_ALPN_PROTOCOL_VERSIONS
            .iter()
            .map(|version| [*version, b"+", ALPN_H2].concat())
            .collect()
    }

    async fn assert_closed(mut peer: impl AsyncRead + Unpin) {
        let mut bytes = Vec::new();
        let result = tokio::time::timeout(Duration::from_secs(2), peer.read_to_end(&mut bytes))
            .await
            .expect("timed-out setup must close its socket");
        if let Err(error) = result {
            assert!(matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof
            ));
        }
    }

    #[tokio::test]
    async fn startup_times_out_on_silent_tls_and_attestation_peers() {
        for complete_tls in [false, true] {
            let (_, mut server_config, client_config) = tls_configs();
            server_config.alpn_protocols = wire_protocols();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap().to_string();
            let startup = tokio::spawn(ProxyClient::new_with_tls_config(
                client_config,
                "127.0.0.1:0",
                target,
                AttestationGenerator::with_no_attestation(),
                AttestationVerifier::expect_none(),
                None,
            ));
            let (peer, _) = listener.accept().await.unwrap();
            // Either never answer ClientHello, or finish TLS but never send attestation.
            let peer: Box<dyn AsyncRead + Unpin> = if complete_tls {
                Box::new(
                    tokio_rustls::TlsAcceptor::from(Arc::new(server_config))
                        .accept(peer)
                        .await
                        .unwrap(),
                )
            } else {
                Box::new(peer)
            };
            assert!(!startup.is_finished());
            tokio::time::pause();
            tokio::time::advance(CONNECTION_SETUP_TIMEOUT).await;
            let error = tokio::time::timeout(Duration::from_secs(1), startup)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert!(matches!(error, ProxyError::SetupTimeout));
            tokio::time::resume();
            assert_closed(peer).await;
        }
    }

    #[tokio::test]
    async fn reconnect_retries_after_setup_timeout() {
        let (_, _, client_config) = tls_configs();
        let client = AttestedTlsClient::new_with_tls_config(
            client_config,
            AttestationGenerator::with_no_attestation(),
            AttestationVerifier::expect_none(),
            None,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap().to_string();
        let reconnect = tokio::spawn(async move {
            ProxyClient::setup_connection_with_backoff(&target, &client, false).await
        });
        let (first, _) = listener.accept().await.unwrap();
        tokio::time::pause();
        tokio::time::advance(CONNECTION_SETUP_TIMEOUT).await;
        // Let the expired attempt enter its backoff before advancing that delay.
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
        assert_closed(first).await;
        let (_second, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("reconnection must retry after a stalled attempt")
            .unwrap();
        assert!(!reconnect.is_finished());
        reconnect.abort();
        assert!(matches!(reconnect.await, Err(error) if error.is_cancelled()));
    }

    #[tokio::test(start_paused = true)]
    async fn accept_errors_back_off_until_success() {
        let mut attempts = Vec::new();
        for failures in [6, 1] {
            let mut remaining = failures;
            retry_accept(async || {
                attempts.push(tokio::time::Instant::now());
                if remaining == 0 {
                    return Ok(());
                }
                remaining -= 1;
                Err(io::Error::other("injected accept error").into())
            })
            .await;
        }
        let delays: Vec<_> = attempts
            .windows(2)
            .map(|w| (w[1] - w[0]).as_millis())
            .collect();
        assert_eq!(delays, [100, 200, 400, 800, 1000, 1000, 0, 100]);
    }

    #[tokio::test]
    async fn server_limits_connections_from_accept_through_http() {
        let (certs, server_config, mut client_config) = tls_configs();
        client_config.alpn_protocols = vec![ALPN_HTTP11.to_vec()];
        let server = ProxyServer::new_with_tls_config(
            certs,
            server_config,
            "127.0.0.1:0",
            example_http_service().await.to_string(),
            AttestationGenerator::with_no_attestation(),
            AttestationVerifier::expect_none(),
        )
        .await
        .unwrap()
        .with_max_connections(NonZeroUsize::new(2).unwrap())
        .unwrap();
        let addr = server.local_addr().unwrap();
        let client = AttestedTlsClient::new_with_tls_config(
            client_config,
            AttestationGenerator::with_no_attestation(),
            AttestationVerifier::expect_none(),
            None,
        )
        .unwrap();

        let first = TcpStream::connect(addr).await.unwrap();
        let first_handler = server.accept().await.unwrap();
        let second = TcpStream::connect(addr).await.unwrap();
        let second_handler = server.accept().await.unwrap();
        let third = TcpStream::connect(addr).await.unwrap();
        let third_accept = server.accept();
        tokio::pin!(third_accept);

        let short_wait = Duration::from_millis(50);
        assert!(
            tokio::time::timeout(short_wait, &mut third_accept)
                .await
                .is_err()
        );

        let target = addr.to_string();
        let request = async |peer| {
            let (tls, _, _) = client.connect(&target, peer).await.unwrap();
            let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .unwrap();
            tokio::spawn(connection);
            let response = sender
                .send_request(
                    ::http::Request::get("/")
                        .header(::http::header::HOST, "localhost")
                        .body(http_body_util::Empty::<Bytes>::new())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), ::http::StatusCode::OK);
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                "No measurements"
            );
            sender
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            let first = request(first).await;
            let second = request(second).await;
            assert!(
                tokio::time::timeout(short_wait, &mut third_accept)
                    .await
                    .is_err()
            );
            drop(first);
            first_handler.await.unwrap();
            let third_handler = third_accept.await.unwrap();
            drop(request(third).await);
            third_handler.await.unwrap();
            drop(second);
            second_handler.await.unwrap();
        })
        .await
        .expect("admitted connections must complete");
    }

    #[tokio::test]
    async fn server_times_out_on_silent_tls_and_attestation_peers() {
        for complete_tls in [false, true] {
            let (certs, server_config, mut client_config) = tls_configs();
            client_config.alpn_protocols = wire_protocols();
            let server = ProxyServer::new_with_tls_config(
                certs,
                server_config,
                "127.0.0.1:0",
                "127.0.0.1:1".into(),
                AttestationGenerator::with_no_attestation(),
                AttestationVerifier::expect_none(),
            )
            .await
            .unwrap();
            let peer = TcpStream::connect(server.local_addr().unwrap())
                .await
                .unwrap();
            let handler = server.accept().await.unwrap();
            let peer: Box<dyn AsyncRead + Unpin> = if complete_tls {
                let mut peer = tokio_rustls::TlsConnector::from(Arc::new(client_config))
                    .connect(
                        tokio_rustls::rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap(),
                        peer,
                    )
                    .await
                    .unwrap();
                // Wait for the server's attestation, then withhold our own.
                let length = peer.read_u32().await.unwrap();
                let mut attestation = vec![0; length as usize];
                peer.read_exact(&mut attestation).await.unwrap();
                Box::new(peer)
            } else {
                // Ensure the spawned handler has started its setup timer.
                tokio::task::yield_now().await;
                Box::new(peer)
            };
            assert!(!handler.is_finished());
            tokio::time::pause();
            tokio::time::advance(CONNECTION_SETUP_TIMEOUT).await;
            tokio::time::timeout(Duration::from_secs(1), handler)
                .await
                .unwrap()
                .unwrap();
            tokio::time::resume();
            assert_closed(peer).await;
        }
    }
}
