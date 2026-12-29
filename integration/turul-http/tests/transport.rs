//! `TurulHttpTransport` against real sockets, each test on both turul-rt backends.
//! The servers are plain threads, so nothing here lends the client a runtime.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p256::elliptic_curve::Generate;
use p256::pkcs8::EncodePrivateKey;
use serde_json::json;
use turul_jwt_validator::{
    JwksFetchErrorKind, JwtValidationError, JwtValidator, TokenClaims, TurulHttpTransport,
};
use turul_rt::Runtime;
use turul_rt::net::Net;

type Outcome = Result<TokenClaims, JwtValidationError>;

/// Runs `test` on the native and then the Tokio backend.
fn on_both<F: Future<Output = ()>>(test: impl Fn() -> F) {
    for backend in ["native", "tokio"] {
        println!("backend: {backend}");
        let runtime = Runtime::builder()
            .backend(backend)
            .worker_threads(2)
            .build()
            .unwrap();
        runtime.block_on(test());
    }
}

/// An ES256 key's JWKS, and a token signed with it.
fn issue() -> (String, String) {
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
    (
        json!({ "keys": [jwk] }).to_string(),
        jsonwebtoken::encode(&header, &claims, &key).unwrap(),
    )
}

fn reply(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nlocation: /elsewhere\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn answer(mut io: impl Read + Write, head_and_body: &str) {
    let mut request = Vec::new();
    let mut byte = [0];
    while !request.ends_with(b"\r\n\r\n") {
        match io.read(&mut byte) {
            Ok(1) => request.push(byte[0]),
            _ => return,
        }
    }
    let _ = io.write_all(head_and_body.as_bytes());
    let _ = io.flush();
    // Holds the connection until the client closes it.
    let _ = io.read(&mut byte);
}

struct Server {
    port: u16,
    hits: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
}

/// Serves `response` to every connection, over TLS when given a configuration.
fn serve(response: String, tls: Option<Arc<rustls::ServerConfig>>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server {
        port: listener.local_addr().unwrap().port(),
        hits: Arc::default(),
        closed: Arc::default(),
    };
    let (hits, closed) = (server.hits.clone(), server.closed.clone());
    thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            hits.fetch_add(1, Ordering::SeqCst);
            let (response, tls, closed) = (response.clone(), tls.clone(), closed.clone());
            thread::spawn(move || {
                match tls {
                    Some(tls) => {
                        let session = rustls::ServerConnection::new(tls).unwrap();
                        answer(rustls::StreamOwned::new(session, socket), &response);
                    }
                    None => answer(socket, &response),
                }
                closed.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    server
}

fn transport() -> TurulHttpTransport {
    TurulHttpTransport::new(Net::current().unwrap())
        .unwrap()
        .allow_loopback_http()
}

fn validator(server: &Server, transport: TurulHttpTransport) -> JwtValidator {
    let uri = format!("http://127.0.0.1:{}/jwks.json", server.port);
    JwtValidator::new_with_transport(uri, "aud", transport)
}

#[track_caller]
fn kind(outcome: Outcome) -> JwksFetchErrorKind {
    match outcome {
        Err(JwtValidationError::JwksFetchError { kind, .. }) => kind,
        other => panic!("expected JwksFetchError, got {other:?}"),
    }
}

#[test]
fn fetches_once_and_caches_for_two_validators_in_one_process() {
    on_both(|| async {
        let (jwks, token) = issue();
        let server = serve(reply("200 OK", &jwks), None);
        // As when turul-a2a and turul-mcp share an application.
        for hits in 1..=2 {
            let validator = validator(&server, transport());
            for _ in 0..3 {
                assert_eq!(validator.validate(&token).await.unwrap().sub, "user");
            }
            assert_eq!(server.hits.load(Ordering::SeqCst), hits);
        }
    });
}

#[test]
fn works_in_a_spawned_task() {
    on_both(|| async {
        let (jwks, token) = issue();
        let server = serve(reply("200 OK", &jwks), None);
        let validator = validator(&server, transport());
        let task = turul_rt::RuntimeHandle::current()
            .spawn(async move { validator.validate(&token).await.is_ok() });
        assert!(task.await.unwrap());
    });
}

#[test]
fn refuses_http_unless_loopback_is_allowed() {
    on_both(|| async {
        let (jwks, token) = issue();
        let server = serve(reply("200 OK", &jwks), None);
        let strict = TurulHttpTransport::new(Net::current().unwrap()).unwrap();
        let outcome = validator(&server, strict).validate(&token).await;
        assert_eq!(kind(outcome), JwksFetchErrorKind::Transport);
        assert_eq!(server.hits.load(Ordering::SeqCst), 0);

        for host in ["192.0.2.1", "localhost.example", "127.0.0.1.example"] {
            let uri = format!("http://{host}/jwks.json");
            let outcome = JwtValidator::new_with_transport(uri, "aud", transport())
                .validate(&token)
                .await;
            let Err(JwtValidationError::JwksFetchError { message, .. }) = outcome else {
                panic!("{host}: {outcome:?}");
            };
            assert!(message.contains("must use https"), "{host}: {message}");
        }
    });
}

#[test]
fn a_redirect_is_reported_and_not_followed() {
    on_both(|| async {
        let (jwks, token) = issue();
        let server = serve(reply("302 Found", &jwks), None);
        let outcome = validator(&server, transport()).validate(&token).await;
        assert_eq!(kind(outcome), JwksFetchErrorKind::HttpStatus(302));
        assert_eq!(server.hits.load(Ordering::SeqCst), 1);
    });
}

#[test]
fn the_body_limit_is_exact() {
    on_both(|| async {
        let (jwks, token) = issue();
        let server = serve(reply("200 OK", &jwks), None);
        let exact = validator(&server, transport().with_max_body_bytes(jwks.len()));
        assert!(exact.validate(&token).await.is_ok());
        let short = validator(&server, transport().with_max_body_bytes(jwks.len() - 1));
        let outcome = short.validate(&token).await;
        assert_eq!(kind(outcome), JwksFetchErrorKind::ResponseTooLarge);
    });
}

#[test]
fn the_timeout_covers_a_body_that_stops_and_closes_the_connection() {
    on_both(|| async {
        let (_, token) = issue();
        let stalled = "HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{";
        let server = serve(stalled.into(), None);
        let limit = Duration::from_millis(200);
        let validator = validator(&server, transport().with_timeout(limit));
        let started = Instant::now();
        assert_eq!(
            kind(validator.validate(&token).await),
            JwksFetchErrorKind::Timeout
        );
        assert!((limit..limit * 10).contains(&started.elapsed()));
        closes(&server).await;
    });
}

#[test]
fn dropping_validate_closes_the_connection() {
    on_both(|| async {
        let (_, token) = issue();
        let stalled = "HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{";
        let server = serve(stalled.into(), None);
        let validator = validator(&server, transport());
        let runtime = turul_rt::RuntimeHandle::current();
        let dropped = runtime
            .timeout(Duration::from_millis(200), validator.validate(&token))
            .await;
        assert!(dropped.is_err());
        assert_eq!(server.hits.load(Ordering::SeqCst), 1);
        closes(&server).await;
    });
}

async fn closes(server: &Server) {
    let runtime = turul_rt::RuntimeHandle::current();
    let deadline = runtime.now() + Duration::from_secs(5);
    while server.closed.load(Ordering::SeqCst) == 0 {
        assert!(runtime.now() < deadline, "the connection stayed open");
        runtime
            .sleep_until(runtime.now() + Duration::from_millis(10))
            .await;
    }
}

#[test]
fn retries_back_off_on_the_runtimes_timer() {
    on_both(|| async {
        let (_, token) = issue();
        let server = serve(reply("503 Service Unavailable", ""), None);
        let validator = validator(&server, transport()).with_retry(3, Duration::from_millis(50));
        let started = Instant::now();
        assert_eq!(
            kind(validator.validate(&token).await),
            JwksFetchErrorKind::HttpStatus(503)
        );
        assert!(started.elapsed() >= Duration::from_millis(150));
        assert_eq!(server.hits.load(Ordering::SeqCst), 3);
    });
}

#[test]
fn https_needs_a_trusted_certificate_for_the_host() {
    let certified = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let root = certified.cert.der().to_vec();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into()),
        )
        .unwrap();
    let tls = Arc::new(tls);
    on_both(|| async {
        let (jwks, token) = issue();
        let server = serve(reply("200 OK", &jwks), Some(tls.clone()));
        let net = || Net::current().unwrap();
        let trusting = || TurulHttpTransport::new_with_extra_roots(net(), [root.clone()]).unwrap();
        let validate = async |host: &str, transport| {
            let uri = format!("https://{host}:{}/jwks.json", server.port);
            let validator = JwtValidator::new_with_transport(uri, "aud", transport);
            validator.validate(&token).await
        };

        let trusted = validate("localhost", trusting()).await;
        assert_eq!(trusted.unwrap().sub, "user");
        let untrusted = validate("localhost", TurulHttpTransport::new(net()).unwrap()).await;
        assert_eq!(kind(untrusted), JwksFetchErrorKind::Transport);
        let wrong_name = validate("127.0.0.1", trusting()).await;
        assert_eq!(kind(wrong_name), JwksFetchErrorKind::Transport);
    });
}

/// `JwtValidator::new` needs a Tokio runtime; turul-rt's Tokio backend is one.
#[test]
fn the_reqwest_transport_works_on_turul_rts_tokio_backend() {
    let runtime = Runtime::builder().backend("tokio").build().unwrap();
    runtime.block_on(async {
        let (jwks, token) = issue();
        let server = serve(reply("200 OK", &jwks), None);
        let uri = format!("http://127.0.0.1:{}/jwks.json", server.port);
        let validator = JwtValidator::new(uri, "aud").with_retry(2, Duration::from_millis(500));
        assert_eq!(validator.validate(&token).await.unwrap().sub, "user");
    });
}
