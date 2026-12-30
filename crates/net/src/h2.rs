// Copyright 2015-2018 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

//! TLS protocol related components for DNS over HTTPS (DoH)

use core::future::{Future, poll_fn};
use core::net::SocketAddr;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use h2::client::SendRequest;
use http::Request;
use http::response::Parts;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};

use crate::DnsRequest;
use crate::error::NetError;
use crate::http::{HttpSender, RequestContext, SetHeaders, Version, fetch_body};
use crate::runtime::iocompat::AsyncIoStdAsTokio;
use crate::runtime::{DnsTcpStream, RuntimeProvider, Spawn, TokioRuntimeProvider};
use crate::xfer::{CONNECT_TIMEOUT, DnsRequestSender, DnsResponseStream};

/// A DNS client connection for DNS-over-HTTPS
#[derive(Clone)]
#[must_use = "futures do nothing unless polled"]
pub struct HttpsClientStream {
    context: Arc<RequestContext>,
    h2: SendRequest<Bytes>,
    request_timeout: Option<Duration>,
    driver: Arc<Driver>,
}

struct Driver {
    abort: futures_util::future::AbortHandle,
    _handle: Box<dyn std::any::Any + Send + Sync>,
}

impl Drop for Driver {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

fn spawn_driver(
    mut handle: impl Spawn + Send + Sync + 'static,
    connection: impl Future<Output = Result<(), h2::Error>> + Send + 'static,
) -> Arc<Driver> {
    let (abort, registration) = futures_util::future::AbortHandle::new_pair();
    handle.spawn_bg(async move {
        if let Ok(Err(error)) = futures_util::future::Abortable::new(connection, registration).await
        {
            warn!(%error, "h2 connection failed");
        }
    });
    Arc::new(Driver {
        abort,
        _handle: Box::new(handle),
    })
}

#[derive(Debug)]
pub(crate) struct HttpsError {
    stage: &'static str,
    source: NetError,
    pub(crate) terminal: bool,
}

impl std::fmt::Display for HttpsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.stage, self.source)
    }
}

impl std::error::Error for HttpsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match &self.source {
            NetError::Io(error) => error.as_ref(),
            NetError::H2(error) => error.as_ref(),
            source => source,
        })
    }
}

fn context(stage: &'static str, source: NetError) -> NetError {
    let kind = match &source {
        NetError::Io(error) => error.kind(),
        NetError::Timeout => io::ErrorKind::TimedOut,
        NetError::H2(error) if error.is_io() => match error.get_io().unwrap().kind() {
            io::ErrorKind::InvalidData | io::ErrorKind::Other => io::ErrorKind::ConnectionAborted,
            kind => kind,
        },
        NetError::H2(error)
            if !error.is_reset() || error.reason() == Some(h2::Reason::REFUSED_STREAM) =>
        {
            io::ErrorKind::ConnectionAborted
        }
        NetError::ConnectionClosed => io::ErrorKind::ConnectionAborted,
        _ => io::ErrorKind::Other,
    };
    // Setup I/O errors may fail over; only stream-local or HTTP failures are terminal.
    let terminal = kind == io::ErrorKind::Other && !matches!(source, NetError::Io(_));
    NetError::Io(Arc::new(io::Error::new(
        kind,
        HttpsError {
            stage,
            source,
            terminal,
        },
    )))
}

impl HttpsClientStream {
    /// Constructs a new HttpsClientStreamBuilder with the associated ClientConfig
    pub fn builder<P: RuntimeProvider>(
        client_config: Arc<ClientConfig>,
        provider: P,
    ) -> HttpsClientStreamBuilder<P> {
        HttpsClientStreamBuilder {
            provider,
            client_config,
            bind_addr: None,
            post_only: false,
            set_headers: None,
            connect_timeout: CONNECT_TIMEOUT,
            request_timeout: None,
        }
    }
}

impl HttpSender for HttpsClientStream {
    async fn send_http_request(
        &mut self,
        request: Request<()>,
        body: Option<Bytes>,
    ) -> Result<(Parts, BytesMut), NetError> {
        poll_fn(|cx| self.h2.poll_ready(cx)).await?;

        // Send the request
        let (response_future, mut send_stream) = self.h2.send_request(request, body.is_none())?;
        if let Some(body) = body {
            send_stream.send_data(body, true)?;
        }

        let (parts, body) = response_future.await?.into_parts();
        // read the response body
        let body = fetch_body(body, &parts.headers).await?;

        Ok((parts, body))
    }

    fn context(&self) -> &RequestContext {
        &self.context
    }
}

impl DnsRequestSender for HttpsClientStream {
    fn send(&self, request: DnsRequest) -> DnsResponseStream {
        let mut responses = self.send_request(request);
        let limit = self.request_timeout;
        Box::pin(async move {
            let response = async move {
                responses
                    .next()
                    .await
                    .unwrap_or(Err(NetError::ConnectionClosed))
            };
            let result = match limit {
                Some(limit) => timeout(limit, response)
                    .await
                    .unwrap_or(Err(NetError::Timeout)),
                None => response.await,
            };
            result.map_err(|error| context("DoH response", error))
        })
        .into()
    }

    fn shutdown(&self) {
        self.driver.abort.abort();
    }
}

/// A HTTPS connection builder for DNS-over-HTTPS
#[derive(Clone)]
pub struct HttpsClientStreamBuilder<P> {
    provider: P,
    client_config: Arc<ClientConfig>,
    bind_addr: Option<SocketAddr>,
    post_only: bool,
    set_headers: Option<Arc<dyn SetHeaders>>,
    connect_timeout: Duration,
    request_timeout: Option<Duration>,
}

impl<P: RuntimeProvider> HttpsClientStreamBuilder<P> {
    /// Sets the address to connect from.
    pub fn bind_addr(&mut self, bind_addr: SocketAddr) {
        self.bind_addr = Some(bind_addr);
    }

    /// Set the [`SetHeaders`] trait object used to inject dynamic headers into the DoH request
    pub fn set_headers(&mut self, headers: Arc<dyn SetHeaders>) {
        self.set_headers.replace(headers);
    }

    /// Override the connect timeout (default: 2 seconds).
    ///
    /// This controls both the TCP connect and the HTTP/2 handshake timeouts.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Uses POST even when a DNS query would fit in a GET request.
    pub fn post_only(mut self, post_only: bool) -> Self {
        self.post_only = post_only;
        self
    }

    /// Bounds each complete HTTP exchange, independently of the connection deadline.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = Some(timeout);
        self
    }

    /// Creates a new HttpsStream to the specified name_server
    ///
    /// # Arguments
    ///
    /// * `name_server` - IP and Port for the remote DNS resolver
    /// * `server_name` - The DNS name associated with a certificate
    /// * `query_path` - The HTTP query path where the remote DNS resolver provides service, typically `/dns-query`
    pub fn build(
        self,
        name_server: SocketAddr,
        server_name: Arc<str>,
        query_path: Arc<str>,
    ) -> impl Future<Output = Result<HttpsClientStream, NetError>> + Send + 'static {
        let mut handle = self.provider.create_handle();
        let setup = connect_with_handle(
            self.provider.connect_tcp(name_server, self.bind_addr, None),
            self.client_config,
            name_server,
            RequestContext {
                version: Version::Http2,
                server_name,
                query_path,
                post_only: self.post_only,
                set_headers: self.set_headers,
            },
            self.connect_timeout,
            self.provider.create_handle(),
        );
        async move {
            // The runtime can retire setup while TLS or HTTP/2 is still handshaking.
            let (mut result, receive) = futures_channel::oneshot::channel();
            handle.spawn_bg(async move {
                tokio::select! {
                    biased;
                    _ = poll_fn(|cx| result.poll_canceled(cx)) => {},
                    stream = setup => { let _ = result.send(stream); },
                }
            });
            let mut stream = receive.await.map_err(|_| {
                context(
                    "DoH setup retired",
                    io::Error::from(io::ErrorKind::ConnectionAborted).into(),
                )
            })??;
            stream.request_timeout = self.request_timeout;
            Ok(stream)
        }
    }
}

/// Creates a new HttpsStream with existing connection
pub fn connect(
    tcp: impl Future<Output = Result<impl DnsTcpStream, io::Error>> + Send + 'static,
    client_config: Arc<ClientConfig>,
    name_server: SocketAddr,
    server_name: Arc<str>,
    query_path: Arc<str>,
    set_headers: Option<Arc<dyn SetHeaders>>,
    connect_timeout: Duration,
) -> impl Future<Output = Result<HttpsClientStream, NetError>> + Send + 'static {
    connect_with_handle(
        tcp,
        client_config,
        name_server,
        RequestContext {
            version: Version::Http2,
            server_name,
            query_path,
            post_only: false,
            set_headers,
        },
        connect_timeout,
        TokioRuntimeProvider::default().create_handle(),
    )
}

fn connect_with_handle(
    tcp: impl Future<Output = Result<impl DnsTcpStream, io::Error>> + Send + 'static,
    mut client_config: Arc<ClientConfig>,
    name_server: SocketAddr,
    context: RequestContext,
    connect_timeout: Duration,
    handle: impl Spawn + Send + Sync + 'static,
) -> impl Future<Output = Result<HttpsClientStream, NetError>> + Send + 'static {
    // ensure the ALPN protocol is set correctly
    if client_config.alpn_protocols.is_empty() {
        let mut client_cfg = (*client_config).clone();
        client_cfg.alpn_protocols = vec![ALPN_H2.to_vec()];

        client_config = Arc::new(client_cfg);
    }

    let context = Arc::new(context);

    async move {
        let tls_server_name = match ServerName::try_from(&*context.server_name) {
            Ok(dns_name) => dns_name.to_owned(),
            Err(err) => {
                return Err(NetError::from(format!(
                    "bad server name {:?}: {err}",
                    context.server_name
                )));
            }
        };

        let (h2, driver) = timeout(connect_timeout, async {
            let tcp = tcp
                .await
                .map_err(|e| self::context("DoH proxy setup", e.into()))?;
            let tls = TlsConnector::from(client_config)
                .connect(tls_server_name, AsyncIoStdAsTokio(tcp))
                .await
                .map_err(|e| self::context("DoH TLS handshake", e.into()))?;

            let mut handshake = h2::client::Builder::new();
            handshake.enable_push(false);
            handshake
                .handshake(tls)
                .await
                .map_err(|e| self::context("DoH H2 setup", e.into()))
        })
        .await
        .map_err(|_| self::context("DoH connection setup", NetError::Timeout))??;

        debug!("h2 connection established to: {name_server}");
        Ok(HttpsClientStream {
            h2,
            context,
            request_timeout: None,
            driver: spawn_driver(handle, driver),
        })
    }
}

const ALPN_H2: &[u8] = b"h2";

#[cfg(test)]
mod tests {
    use core::net::SocketAddr;
    use core::str::FromStr;

    use rustls::KeyLogFile;
    use test_support::subscribe;

    use super::*;
    use crate::DnsRequestOptions;
    use crate::proto::op::{Edns, Message, Query};
    use crate::proto::rr::{Name, RData, RecordType};
    use crate::runtime::TokioRuntimeProvider;
    use crate::tls::client_config;

    #[tokio::test]
    async fn active_response_survives_goaway_but_retirement_cancels_it() {
        #[derive(Clone, Copy)]
        enum Outcome {
            Drain,
            Retire,
            Timeout,
            Unavailable,
        }
        for outcome in [
            Outcome::Drain,
            Outcome::Retire,
            Outcome::Timeout,
            Outcome::Unavailable,
        ] {
            timeout(Duration::from_secs(5), async {
                let (client, server) = tokio::io::duplex(65536);
                let (client, server) =
                    tokio::join!(h2::client::handshake(client), h2::server::handshake(server));
                let (sender, connection) = client.unwrap();
                let driver = spawn_driver(TokioRuntimeProvider::default().create_handle(), connection);
                let mut server = server.unwrap();
                let (accepted, ready) = tokio::sync::oneshot::channel();
                let (release, released) = tokio::sync::oneshot::channel();
                let peer = tokio::spawn(async move {
                    let (request, mut respond) = server.accept().await.unwrap().unwrap();
                    let bytes = Version::Http2.message_from(request, "/dns-query".into(), None).await.unwrap();
                    let response = Message::from_vec(&bytes).unwrap().into_response().to_vec().unwrap();
                    let reply = tokio::spawn(async move {
                        if released.await.is_err() {
                            return;
                        }
                        let (status, body) = match outcome {
                            Outcome::Unavailable => (503, b"private diagnostics".to_vec()),
                            _ => (200, response),
                        };
                        let head = http::Response::builder()
                            .status(status)
                            .header("content-type", "application/dns-message")
                            .header("content-length", body.len())
                            .body(()).unwrap();
                        let mut send = respond.send_response(head, false).unwrap();
                        send.send_data(Bytes::from(body), true).unwrap();
                    });
                    if matches!(outcome, Outcome::Drain | Outcome::Retire) {
                        server.graceful_shutdown();
                    }
                    accepted.send(()).unwrap();
                    while server.accept().await.is_some() {}
                    reply.await.unwrap();
                });
                let stream = HttpsClientStream {
                    h2: sender,
                    context: Arc::new(RequestContext {
                        version: Version::Http2,
                        server_name: Arc::from("test.example"),
                        query_path: Arc::from("/dns-query"),
                        post_only: false,
                        set_headers: None,
                    }),
                    request_timeout: matches!(outcome, Outcome::Timeout).then_some(Duration::from_millis(100)),
                    driver,
                };
                let mut message = Message::query();
                message.add_query(Query::new(Name::from_ascii("example.com.").unwrap(), RecordType::A));
                let mut response = stream.send(message.into());
                let reader = tokio::spawn(async move { response.first_answer().await });
                ready.await.unwrap();
                match outcome {
                    Outcome::Drain => {
                        drop(stream);
                        release.send(()).unwrap();
                        reader.await.unwrap().unwrap();
                    }
                    Outcome::Retire => {
                        stream.shutdown();
                        assert!(reader.await.unwrap().is_err());
                        drop(release);
                    }
                    Outcome::Timeout => {
                        let error = reader.await.unwrap().unwrap_err();
                        assert!(matches!(&error, NetError::Io(e) if e.kind() == io::ErrorKind::TimedOut), "{error:?}");
                        drop(release);
                        drop(stream);
                    }
                    Outcome::Unavailable => {
                        release.send(()).unwrap();
                        let error = reader.await.unwrap().unwrap_err();
                        assert!(error.is_terminal_doh_error());
                        assert!(error.to_string().contains("503"));
                        assert!(!format!("{error:?}").contains("private diagnostics"));
                        drop(stream);
                    }
                }
                peer.await.unwrap();
            }).await.expect("DoH driver failed to retire");
        }
    }

    #[tokio::test]
    async fn contextual_errors_preserve_transport_and_setup_provenance() {
        use io::ErrorKind;
        struct FailedIo(ErrorKind);
        impl io::Read for FailedIo {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(self.0, "outer transport failed"))
            }
        }
        impl io::Write for FailedIo {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(self.0, "outer transport failed"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        async fn transport_error(kind: ErrorKind) -> NetError {
            let io = AsyncIoStdAsTokio(futures_util::io::AllowStdIo::new(FailedIo(kind)));
            let error = h2::client::handshake(io)
                .await
                .err()
                .expect("failed transport");
            assert!(error.is_io());
            error.into()
        }
        for (stage, source, kind, terminal) in [
            (
                "DoH proxy setup",
                NetError::from(io::Error::other("CONNECT rejected")),
                ErrorKind::Other,
                false,
            ),
            (
                "DoH TLS handshake",
                NetError::from(io::Error::other("proxy read failed")),
                ErrorKind::Other,
                false,
            ),
            (
                "DoH TLS handshake",
                NetError::from(io::Error::new(
                    ErrorKind::InvalidData,
                    "certificate rejected",
                )),
                ErrorKind::InvalidData,
                false,
            ),
            (
                "DoH response body",
                transport_error(ErrorKind::Other).await,
                ErrorKind::ConnectionAborted,
                false,
            ),
            (
                "DoH response headers",
                transport_error(ErrorKind::InvalidData).await,
                ErrorKind::ConnectionAborted,
                false,
            ),
            (
                "DoH response body",
                NetError::Timeout,
                ErrorKind::TimedOut,
                false,
            ),
            (
                "DoH response headers",
                NetError::from("HTTP status 503"),
                ErrorKind::Other,
                true,
            ),
        ] {
            let error = context(stage, source);
            assert_eq!(error.is_terminal_doh_error(), terminal, "{error:?}");
            assert_eq!(error.is_transport_error(), !terminal, "{error:?}");
            let NetError::Io(error) = error else {
                panic!("{error:?}")
            };
            assert_eq!(error.kind(), kind, "{error:?}");
            let cause = error.get_ref().unwrap();
            assert!(cause.source().is_some());
            assert!(error.to_string().contains(stage));
        }
    }

    #[cfg(any(feature = "webpki-roots", feature = "rustls-platform-verifier"))]
    #[tokio::test]
    async fn test_https_google() {
        subscribe();

        let google = SocketAddr::from(([8, 8, 8, 8], 443));
        let mut request = Message::query();
        let query = Query::new(Name::from_str("www.example.com.").unwrap(), RecordType::A);
        request.add_query(query);
        request.metadata.recursion_desired = true;
        let mut edns = Edns::new();
        edns.set_version(0);
        edns.set_max_payload(1232);
        request.edns = Some(edns);

        let request = DnsRequest::new(request, DnsRequestOptions::default());

        let mut client_config = client_config_h2();
        client_config.key_log = Arc::new(KeyLogFile::new());

        let provider = TokioRuntimeProvider::new();
        let https_builder = HttpsClientStream::builder(Arc::new(client_config), provider);
        let connect = https_builder.build(google, Arc::from("dns.google"), Arc::from("/dns-query"));

        let https = connect.await.expect("https connect failed");

        let response = https
            .send(request)
            .first_answer()
            .await
            .expect("send_message failed");

        assert!(
            response
                .answers
                .iter()
                .any(|record| matches!(record.data, RData::A(_)))
        );

        //
        // assert that the connection works for a second query
        let mut request = Message::query();
        let query = Query::new(
            Name::from_str("www.example.com.").unwrap(),
            RecordType::AAAA,
        );
        request.add_query(query);
        request.metadata.recursion_desired = true;
        let mut edns = Edns::new();
        edns.set_version(0);
        edns.set_max_payload(1232);
        request.edns = Some(edns);

        let request = DnsRequest::new(request, DnsRequestOptions::default());

        let response = https
            .send(request.clone())
            .first_answer()
            .await
            .expect("send_message failed");

        assert!(
            response
                .answers
                .iter()
                .any(|record| matches!(record.data, RData::AAAA(_)))
        );
    }

    #[cfg(any(feature = "webpki-roots", feature = "rustls-platform-verifier"))]
    #[tokio::test]
    async fn test_https_google_with_pure_ip_address_server() {
        subscribe();

        let google = SocketAddr::from(([8, 8, 8, 8], 443));
        let mut request = Message::query();
        let query = Query::new(Name::from_str("www.example.com.").unwrap(), RecordType::A);
        request.add_query(query);
        request.metadata.recursion_desired = true;
        let mut edns = Edns::new();
        edns.set_version(0);
        edns.set_max_payload(1232);
        request.edns = Some(edns);

        let request = DnsRequest::new(request, DnsRequestOptions::default());

        let mut client_config = client_config_h2();
        client_config.key_log = Arc::new(KeyLogFile::new());

        let provider = TokioRuntimeProvider::new();
        let https_builder = HttpsClientStream::builder(Arc::new(client_config), provider);
        let connect = https_builder.build(
            google,
            Arc::from(google.ip().to_string()),
            Arc::from("/dns-query"),
        );

        let https = connect.await.expect("https connect failed");

        let response = https
            .send(request)
            .first_answer()
            .await
            .expect("send_message failed");

        assert!(
            response
                .answers
                .iter()
                .any(|record| matches!(record.data, RData::A(_)))
        );

        //
        // assert that the connection works for a second query
        let mut request = Message::query();
        let query = Query::new(
            Name::from_str("www.example.com.").unwrap(),
            RecordType::AAAA,
        );
        request.add_query(query);
        request.metadata.recursion_desired = true;
        let mut edns = Edns::new();
        edns.set_version(0);
        edns.set_max_payload(1232);
        request.edns = Some(edns);

        let request = DnsRequest::new(request, DnsRequestOptions::default());

        let response = https
            .send(request.clone())
            .first_answer()
            .await
            .expect("send_message failed");

        assert!(
            response
                .answers
                .iter()
                .any(|record| matches!(record.data, RData::AAAA(_)))
        );
    }

    #[cfg(any(feature = "webpki-roots", feature = "rustls-platform-verifier"))]
    #[tokio::test]
    #[ignore = "cloudflare has been unreliable as a public test service"]
    async fn test_https_cloudflare() {
        subscribe();

        let cloudflare = SocketAddr::from(([1, 1, 1, 1], 443));
        let mut request = Message::query();
        let query = Query::new(Name::from_str("www.example.com.").unwrap(), RecordType::A);
        request.add_query(query);
        request.metadata.recursion_desired = true;
        let mut edns = Edns::new();
        edns.set_version(0);
        edns.set_max_payload(1232);
        request.edns = Some(edns);

        let request = DnsRequest::new(request, DnsRequestOptions::default());

        let client_config = client_config_h2();
        let provider = TokioRuntimeProvider::new();
        let https_builder = HttpsClientStream::builder(Arc::new(client_config), provider);
        let connect = https_builder.build(
            cloudflare,
            Arc::from("cloudflare-dns.com"),
            Arc::from("/dns-query"),
        );

        let https = connect.await.expect("https connect failed");

        let response = https
            .send(request)
            .first_answer()
            .await
            .expect("send_message failed");

        assert!(
            response
                .answers
                .iter()
                .any(|record| matches!(record.data, RData::A(_)))
        );

        //
        // assert that the connection works for a second query
        let mut request = Message::query();
        let query = Query::new(
            Name::from_str("www.example.com.").unwrap(),
            RecordType::AAAA,
        );
        request.add_query(query);
        request.metadata.recursion_desired = true;
        let mut edns = Edns::new();
        edns.set_version(0);
        edns.set_max_payload(1232);
        request.edns = Some(edns);

        let request = DnsRequest::new(request, DnsRequestOptions::default());

        let response = https
            .send(request)
            .first_answer()
            .await
            .expect("send_message failed");

        assert!(
            response
                .answers
                .iter()
                .any(|record| matches!(record.data, RData::AAAA(_)))
        );
    }

    fn client_config_h2() -> ClientConfig {
        let mut config = client_config().unwrap();
        config.alpn_protocols = vec![ALPN_H2.to_vec()];
        config
    }
}
