//! What [`JwtValidator`](crate::JwtValidator) needs from its environment: one HTTP
//! GET and a timer. See ADR-004.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use crate::JwtValidationError;

/// The future a [`JwksTransport`] method returns.
pub type TransportFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A JWKS endpoint's answer to one GET.
#[derive(Debug, Clone)]
pub struct JwksResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response body. Read only when `status` is 2xx, so it may be left empty otherwise.
    pub body: Vec<u8>,
}

/// Fetches a JWKS and sleeps, on whichever async runtime the application uses.
///
/// [`JwtValidator`](crate::JwtValidator) keeps the refresh rate limit, retries, the
/// retry time ceiling, caching and key selection, so an implementation makes one
/// attempt per call and caches nothing.
///
/// An implementation owns TLS trust, which URL schemes and redirects it accepts, and
/// how long and how large one response may be. Dropping a returned future must stop
/// the work it stands for.
pub trait JwksTransport: Send + Sync + 'static {
    /// Sends one GET to `uri` and reads the whole response.
    ///
    /// # Errors
    ///
    /// Returns [`JwtValidationError::JwksFetchError`] if there is no complete response.
    /// A non-2xx status is a response, not an error.
    fn fetch<'a>(
        &'a self,
        uri: &'a str,
    ) -> TransportFuture<'a, Result<JwksResponse, JwtValidationError>>;

    /// Completes once `duration` has passed.
    fn sleep(&self, duration: Duration) -> TransportFuture<'_, ()>;
}

/// Runs `work` until `sleep` completes; `None` if `sleep` wins, which drops `work`.
pub(crate) async fn until<T>(
    work: impl Future<Output = T>,
    mut sleep: TransportFuture<'_, ()>,
) -> Option<T> {
    let mut work = std::pin::pin!(work);
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(output) = work.as_mut().poll(cx) {
            return std::task::Poll::Ready(Some(output));
        }
        sleep.as_mut().poll(cx).map(|()| None)
    })
    .await
}

/// The default transport: `reqwest` and tokio's timer, on a running Tokio runtime.
#[cfg(feature = "jwks")]
pub(crate) struct ReqwestTransport(pub(crate) reqwest::Client);

#[cfg(feature = "jwks")]
impl JwksTransport for ReqwestTransport {
    fn fetch<'a>(
        &'a self,
        uri: &'a str,
    ) -> TransportFuture<'a, Result<JwksResponse, JwtValidationError>> {
        use crate::JwksFetchErrorKind;
        let error = |kind, message| JwtValidationError::JwksFetchError { kind, message };
        Box::pin(async move {
            let response = self
                .0
                .get(uri)
                .send()
                .await
                .map_err(|e| error(JwksFetchErrorKind::Transport, e.to_string()))?;
            let status = response.status();
            let body = if status.is_success() {
                // A body cut short has always been reported as invalid JSON here.
                let body = response.bytes().await.map_err(|e| {
                    error(
                        JwksFetchErrorKind::InvalidJson,
                        format!("Invalid JWKS JSON: {e}"),
                    )
                })?;
                body.into()
            } else {
                Vec::new()
            };
            Ok(JwksResponse {
                status: status.as_u16(),
                body,
            })
        })
    }

    fn sleep(&self, duration: Duration) -> TransportFuture<'_, ()> {
        Box::pin(tokio::time::sleep(duration))
    }
}
