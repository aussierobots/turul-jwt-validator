//! The JWKS transport over turul-http, for turul-rt's native and Tokio backends.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use rustls_platform_verifier::Verifier;
use turul_http::hyper::{Client, ClientConfig};
use turul_http::tls::TlsConnector;
use turul_http::{Body, BodyError, HttpClient, Request, SendOptions, Uri};
use turul_rt_core::RuntimeHandle;
use turul_rt_core::net::Connect;

use crate::{JwksFetchErrorKind, JwksResponse, JwksTransport, JwtValidationError, TransportFuture};

/// Fetches a JWKS with turul-http, on the turul-rt runtime its sockets belong to.
///
/// By default it accepts only `https` URLs, verifies certificates as the platform does,
/// allows 10 seconds for one fetch and 1 MiB for the body. It never follows a redirect:
/// a 3xx answer is reported as
/// [`HttpStatus`](JwksFetchErrorKind::HttpStatus).
///
/// ```ignore
/// // In a turul-rt application:
/// let transport = TurulHttpTransport::new(Net::current()?)?;
/// let validator = JwtValidator::new_with_transport(jwks_uri, audience, transport);
/// ```
pub struct TurulHttpTransport {
    client: Box<dyn HttpClient>,
    runtime: RuntimeHandle,
    timeout: Duration,
    max_body_bytes: usize,
    loopback_http: bool,
}

impl TurulHttpTransport {
    /// Creates a transport that connects through `net`, such as turul-rt's `Net`.
    ///
    /// # Errors
    ///
    /// Returns an error if `net` belongs to no runtime, or the platform's certificate
    /// verifier cannot be set up.
    pub fn new(net: impl Connect) -> io::Result<Self> {
        Self::new_with_extra_roots(net, [])
    }

    /// Creates a transport that also trusts `roots`, DER-encoded CA certificates, for
    /// an issuer behind a private CA.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new), and if a certificate in `roots` is invalid.
    pub fn new_with_extra_roots(
        net: impl Connect,
        roots: impl IntoIterator<Item = Vec<u8>>,
    ) -> io::Result<Self> {
        let runtime = net.runtime().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the sockets do not say which runtime they belong to",
            )
        })?;
        // Named here, so that a process with several rustls providers does not panic.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let roots = roots.into_iter().map(CertificateDer::from);
        let verifier =
            Verifier::new_with_extra_roots(roots, provider.clone()).map_err(io::Error::other)?;
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        let client = Client::builder()
            .connector(TlsConnector::new(net, Arc::new(tls))?)
            // Fetches are too far apart to reuse a connection.
            .config(ClientConfig {
                max_idle_per_authority: 0,
                ..ClientConfig::default()
            })
            .build()?;
        Ok(Self {
            client: Box::new(client),
            runtime,
            timeout: Duration::from_secs(10),
            max_body_bytes: 1024 * 1024,
            loopback_http: false,
        })
    }

    /// Sets the longest one fetch may take, from connecting to the end of the body.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the largest response body accepted.
    pub fn with_max_body_bytes(mut self, bytes: usize) -> Self {
        self.max_body_bytes = bytes;
        self
    }

    /// Also accepts `http` for `localhost` and loopback addresses, for development and
    /// tests. `http` to any other host stays refused.
    pub fn allow_loopback_http(mut self) -> Self {
        self.loopback_http = true;
        self
    }

    fn accepts(&self, uri: &Uri) -> bool {
        match uri.scheme_str() {
            Some("https") => true,
            Some("http") => self.loopback_http && uri.host().is_some_and(is_loopback),
            _ => false,
        }
    }

    async fn get(&self, uri: Uri) -> Result<JwksResponse, JwtValidationError> {
        let request = Request::builder()
            .uri(uri)
            .header("accept", "application/json")
            .body(Body::empty())
            .map_err(transport_error)?;
        let response = self
            .client
            .send(request, SendOptions::default())
            .await
            .map_err(transport_error)?;
        let status = response.status();
        let body = if status.is_success() {
            let body = response.into_body().collect(self.max_body_bytes).await;
            body.map_err(|e| match e {
                BodyError::TooLarge { .. } => fetch_error(
                    JwksFetchErrorKind::ResponseTooLarge,
                    format!("JWKS response is over {} bytes", self.max_body_bytes),
                ),
                e => transport_error(e),
            })?
            .to_vec()
        } else {
            Vec::new()
        };
        Ok(JwksResponse {
            status: status.as_u16(),
            body,
        })
    }
}

impl JwksTransport for TurulHttpTransport {
    fn fetch<'a>(
        &'a self,
        uri: &'a str,
    ) -> TransportFuture<'a, Result<JwksResponse, JwtValidationError>> {
        Box::pin(async move {
            let uri: Uri = uri.parse().map_err(transport_error)?;
            if !self.accepts(&uri) {
                return Err(transport_error("the JWKS URL must use https"));
            }
            self.runtime
                .timeout(self.timeout, self.get(uri))
                .await
                .unwrap_or_else(|_| {
                    Err(fetch_error(
                        JwksFetchErrorKind::Timeout,
                        format!("JWKS fetch timed out after {:?}", self.timeout),
                    ))
                })
        })
    }

    fn sleep(&self, duration: Duration) -> TransportFuture<'_, ()> {
        Box::pin(self.runtime.sleep_until(self.runtime.now() + duration))
    }
}

fn is_loopback(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn fetch_error(kind: JwksFetchErrorKind, message: String) -> JwtValidationError {
    JwtValidationError::JwksFetchError { kind, message }
}

fn transport_error(error: impl std::fmt::Display) -> JwtValidationError {
    fetch_error(JwksFetchErrorKind::Transport, error.to_string())
}
