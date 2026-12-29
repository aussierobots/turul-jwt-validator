//! `JwtValidator` on a caller-supplied transport, with no Tokio runtime anywhere:
//! futures are driven by a minimal `block_on` and timers are threads.
#![cfg(any(
    feature = "aws_lc_rs",
    feature = "rust_crypto",
    feature = "validator_aws_lc_rs",
    feature = "validator_rust_crypto"
))]

use std::collections::VecDeque;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p256::elliptic_curve::Generate;
use p256::pkcs8::EncodePrivateKey;
use serde_json::json;
use turul_jwt_validator::{
    JwksFetchErrorKind, JwksResponse, JwksTransport, JwtValidationError, JwtValidator,
    TransportFuture,
};

struct Unpark(Thread);
impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return output;
        }
        thread::park();
    }
}

enum Step {
    Reply(u16, String),
    Fail,
    Hang,
}

#[derive(Default)]
struct State {
    steps: Mutex<VecDeque<Step>>,
    fetches: AtomicUsize,
    abandoned: AtomicUsize,
}

/// Counts a fetch that is dropped before it finishes.
struct InFlight(Arc<State>);
impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.abandoned.fetch_add(1, Ordering::SeqCst);
    }
}

struct Scripted(Arc<State>);

impl JwksTransport for Scripted {
    fn fetch<'a>(
        &'a self,
        uri: &'a str,
    ) -> TransportFuture<'a, Result<JwksResponse, JwtValidationError>> {
        assert_eq!(uri, "https://issuer.example/jwks.json");
        self.0.fetches.fetch_add(1, Ordering::SeqCst);
        let step = self.0.steps.lock().unwrap().pop_front();
        let in_flight = InFlight(self.0.clone());
        Box::pin(async move {
            let result = match step.expect("an unexpected fetch") {
                Step::Reply(status, body) => Ok(JwksResponse {
                    status,
                    body: body.into_bytes(),
                }),
                Step::Fail => Err(JwtValidationError::JwksFetchError {
                    kind: JwksFetchErrorKind::Transport,
                    message: "scripted".into(),
                }),
                Step::Hang => std::future::pending().await,
            };
            std::mem::forget(in_flight);
            result
        })
    }

    fn sleep(&self, duration: Duration) -> TransportFuture<'_, ()> {
        let deadline = Instant::now() + duration;
        Box::pin(std::future::poll_fn(move |cx| {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Poll::Ready(());
            }
            let waker = cx.waker().clone();
            thread::spawn(move || {
                thread::sleep(left);
                waker.wake();
            });
            Poll::Pending
        }))
    }
}

/// A validator that will meet `steps` in order, its state, and a token it should accept.
fn setup(steps: impl FnOnce(String) -> Vec<Step>) -> (JwtValidator, Arc<State>, String) {
    let pem = p256::SecretKey::generate()
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .unwrap();
    let key = EncodingKey::from_ec_pem(pem.as_bytes()).unwrap();
    let mut jwk = jsonwebtoken::jwk::Jwk::from_encoding_key(&key, Algorithm::ES256).unwrap();
    jwk.common.key_id = Some("k".into());
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some("k".into());
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let claims = json!({ "sub": "user", "aud": "aud", "exp": now.as_secs() + 3600 });
    let token = jsonwebtoken::encode(&header, &claims, &key).unwrap();

    let state = Arc::new(State {
        steps: Mutex::new(steps(json!({ "keys": [jwk] }).to_string()).into()),
        ..State::default()
    });
    let validator = JwtValidator::new_with_transport(
        "https://issuer.example/jwks.json",
        "aud",
        Scripted(state.clone()),
    );
    (validator, state, token)
}

fn kind(
    result: Result<turul_jwt_validator::TokenClaims, JwtValidationError>,
) -> JwksFetchErrorKind {
    match result {
        Err(JwtValidationError::JwksFetchError { kind, .. }) => kind,
        other => panic!("expected JwksFetchError, got {other:?}"),
    }
}

#[test]
fn validates_and_caches_without_a_runtime() {
    let (validator, state, token) = setup(|jwks| vec![Step::Reply(200, jwks)]);
    for _ in 0..2 {
        assert_eq!(block_on(validator.validate(&token)).unwrap().sub, "user");
    }
    assert_eq!(state.fetches.load(Ordering::SeqCst), 1);
}

#[test]
fn status_and_json_are_judged_by_the_validator() {
    let (validator, _, token) = setup(|jwks| {
        vec![
            Step::Reply(503, jwks.clone()),
            Step::Reply(302, jwks),
            Step::Reply(200, "not json".into()),
        ]
    });
    let next = || kind(block_on(validator.validate(&token)));
    assert_eq!(next(), JwksFetchErrorKind::HttpStatus(503));
    assert_eq!(next(), JwksFetchErrorKind::HttpStatus(302));
    assert_eq!(next(), JwksFetchErrorKind::InvalidJson);
}

#[test]
fn retries_wait_for_the_transport_timer() {
    let (validator, state, token) =
        setup(|jwks| vec![Step::Fail, Step::Fail, Step::Reply(200, jwks)]);
    let validator = validator.with_retry(3, Duration::from_millis(40));
    let started = Instant::now();
    assert!(block_on(validator.validate(&token)).is_ok());
    assert!(started.elapsed() >= Duration::from_millis(120));
    assert_eq!(state.fetches.load(Ordering::SeqCst), 3);
}

#[test]
fn the_retry_ceiling_ends_and_drops_a_hanging_fetch() {
    let (validator, state, token) = setup(|_| vec![Step::Hang]);
    let validator = validator.with_retry(1, Duration::from_millis(50));
    let result = block_on(validator.validate(&token));
    assert_eq!(kind(result), JwksFetchErrorKind::Timeout);
    assert_eq!(state.abandoned.load(Ordering::SeqCst), 1);
}

#[test]
fn dropping_validate_drops_the_fetch_and_leaves_the_validator_usable() {
    let (validator, state, token) = setup(|jwks| vec![Step::Hang, Step::Reply(200, jwks)]);
    {
        let mut validating = pin!(validator.validate(&token));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(validating.as_mut().poll(&mut cx).is_pending());
        assert_eq!(state.abandoned.load(Ordering::SeqCst), 0);
    }
    assert_eq!(state.abandoned.load(Ordering::SeqCst), 1);
    assert!(block_on(validator.validate(&token)).is_ok());
}
