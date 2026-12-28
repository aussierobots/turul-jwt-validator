//! JwtValidator E2E tests with real signed tokens and mock JWKS server.
//!
//! Uses wiremock to serve JWKS, jsonwebtoken to sign RS256 tokens,
//! and rsa to generate keypairs.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rsa::pkcs1::EncodeRsaPrivateKey;
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use turul_jwt_validator::JwtValidator;

/// Generates an RSA keypair and returns `(private_key_pem, jwks_json)` with the given kid.
fn generate_rsa_keypair(kid: &str) -> (String, serde_json::Value) {
    use rsa::RsaPrivateKey;

    // rsa 0.9 uses rand_core 0.6's CryptoRngCore; the workspace-level rand 0.10
    // is not compatible. Use rsa's re-exported OsRng to avoid version skew.
    let mut rng = rsa::rand_core::OsRng;
    let private_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let private_pem = private_key
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .unwrap();

    let public_key = private_key.to_public_key();

    // We need n and e as base64url for JWKS. Extract from the public key.
    let n = rsa::traits::PublicKeyParts::n(&public_key);
    let e = rsa::traits::PublicKeyParts::e(&public_key);

    let n_bytes = n.to_bytes_be();
    let e_bytes = e.to_bytes_be();

    use base64::Engine;
    let n_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&n_bytes);
    let e_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&e_bytes);

    let jwks = json!({
        "keys": [{
            "kty": "RSA",
            "kid": kid,
            "alg": "RS256",
            "n": n_b64,
            "e": e_b64,
        }]
    });

    (private_pem.to_string(), jwks)
}

/// Signs a JWT with the given claims using the private key.
fn sign_token(private_pem: &str, kid: &str, claims: &serde_json::Value) -> String {
    let encoding_key = EncodingKey::from_rsa_pem(private_pem.as_bytes()).unwrap();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_string());
    jsonwebtoken::encode(&header, claims, &encoding_key).unwrap()
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn setup_jwks_server(jwks: &serde_json::Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.well-known/jwks.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks))
        .mount(&server)
        .await;
    server
}

// =========================================================
// Valid token → claims extracted
// =========================================================

#[tokio::test]
async fn valid_token_returns_claims() {
    let (pem, jwks) = generate_rsa_keypair("key-1");
    let server = setup_jwks_server(&jwks).await;

    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "test-audience",
    )
    .with_issuer("test-issuer")
    .with_refresh_interval(Duration::from_millis(100));

    let claims = json!({
        "sub": "user-123",
        "iss": "test-issuer",
        "aud": "test-audience",
        "exp": now_epoch() + 3600,
        "iat": now_epoch(),
    });

    let token = sign_token(&pem, "key-1", &claims);
    let result = validator.validate(&token).await.unwrap();

    assert_eq!(result.sub, "user-123");
    assert_eq!(result.iss, "test-issuer");
}

// =========================================================
// Expired token → rejected
// =========================================================

#[tokio::test]
async fn expired_token_rejected() {
    let (pem, jwks) = generate_rsa_keypair("key-2");
    let server = setup_jwks_server(&jwks).await;

    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "test-audience",
    )
    .with_refresh_interval(Duration::from_millis(100));

    let claims = json!({
        "sub": "user-expired",
        "aud": "test-audience",
        "exp": now_epoch() - 3600, // expired 1 hour ago
        "iat": now_epoch() - 7200,
    });

    let token = sign_token(&pem, "key-2", &claims);
    let err = validator.validate(&token).await.unwrap_err();
    assert!(
        matches!(err, turul_jwt_validator::JwtValidationError::TokenExpired),
        "Expected TokenExpired, got: {err:?}"
    );
}

// =========================================================
// Wrong audience → rejected
// =========================================================

#[tokio::test]
async fn wrong_audience_rejected() {
    let (pem, jwks) = generate_rsa_keypair("key-3");
    let server = setup_jwks_server(&jwks).await;

    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "expected-audience",
    )
    .with_refresh_interval(Duration::from_millis(100));

    let claims = json!({
        "sub": "user",
        "aud": "wrong-audience",
        "exp": now_epoch() + 3600,
    });

    let token = sign_token(&pem, "key-3", &claims);
    let err = validator.validate(&token).await.unwrap_err();
    assert!(
        matches!(
            err,
            turul_jwt_validator::JwtValidationError::InvalidAudience
        ),
        "Expected InvalidAudience, got: {err:?}"
    );
}

// =========================================================
// Wrong issuer → rejected
// =========================================================

#[tokio::test]
async fn wrong_issuer_rejected() {
    let (pem, jwks) = generate_rsa_keypair("key-4");
    let server = setup_jwks_server(&jwks).await;

    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "test-audience",
    )
    .with_issuer("expected-issuer")
    .with_refresh_interval(Duration::from_millis(100));

    let claims = json!({
        "sub": "user",
        "iss": "wrong-issuer",
        "aud": "test-audience",
        "exp": now_epoch() + 3600,
    });

    let token = sign_token(&pem, "key-4", &claims);
    let err = validator.validate(&token).await.unwrap_err();
    assert!(
        matches!(err, turul_jwt_validator::JwtValidationError::InvalidIssuer),
        "Expected InvalidIssuer, got: {err:?}"
    );
}

// =========================================================
// Kid-miss → JWKS refetch → success
// =========================================================

#[tokio::test]
async fn kid_miss_triggers_refetch() {
    // Generate a keypair for "key-new" — the validator won't have this cached initially
    let (pem_new, jwks_new) = generate_rsa_keypair("key-new");

    // Serve JWKS with key-new — the validator starts with empty cache,
    // first request with kid="key-new" triggers initial fetch
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.well-known/jwks.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&jwks_new))
        .mount(&server)
        .await;

    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "test-audience",
    )
    .with_refresh_interval(Duration::from_millis(10)); // fast refetch for testing

    let claims = json!({
        "sub": "user-refetch",
        "aud": "test-audience",
        "exp": now_epoch() + 3600,
    });

    // Sign with key-new — validator doesn't have it cached yet, triggers refetch
    let token = sign_token(&pem_new, "key-new", &claims);
    let result = validator.validate(&token).await.unwrap();
    assert_eq!(result.sub, "user-refetch");
}

// =========================================================
// Scope claim extracted
// =========================================================

#[tokio::test]
async fn scope_claim_extracted() {
    let (pem, jwks) = generate_rsa_keypair("key-scope");
    let server = setup_jwks_server(&jwks).await;

    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "test-audience",
    )
    .with_refresh_interval(Duration::from_millis(100));

    let claims = json!({
        "sub": "user-scoped",
        "aud": "test-audience",
        "exp": now_epoch() + 3600,
        "scope": "a2a:read a2a:write",
    });

    let token = sign_token(&pem, "key-scope", &claims);
    let result = validator.validate(&token).await.unwrap();
    assert_eq!(result.scope.as_deref(), Some("a2a:read a2a:write"));
}

// =========================================================
// Extra claims captured
// =========================================================

#[tokio::test]
async fn extra_claims_captured() {
    let (pem, jwks) = generate_rsa_keypair("key-extra");
    let server = setup_jwks_server(&jwks).await;

    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "test-audience",
    )
    .with_refresh_interval(Duration::from_millis(100));

    let claims = json!({
        "sub": "user-extra",
        "aud": "test-audience",
        "exp": now_epoch() + 3600,
        "custom_field": "custom_value",
        "role": "admin",
    });

    let token = sign_token(&pem, "key-extra", &claims);
    let result = validator.validate(&token).await.unwrap();
    assert_eq!(result.extra.get("custom_field").unwrap(), "custom_value");
    assert_eq!(result.extra.get("role").unwrap(), "admin");
}

// =========================================================
// ES256 happy path — exercises the EC (P-256) branch of the
// JWKS parser and jsonwebtoken's ECDSA verification path.
// =========================================================

fn generate_ec_keypair(kid: &str) -> (String, serde_json::Value) {
    use p256::SecretKey;
    use p256::elliptic_curve::Generate;
    use p256::elliptic_curve::sec1::ToSec1Point;
    use p256::pkcs8::{EncodePrivateKey, LineEnding};

    // `SecretKey::random` is deprecated in favour of `Generate`, whose
    // `generate()` draws from the system's ambient CSPRNG directly —
    // no rng plumbing (and no rand_core version skew with rsa) needed.
    let secret = SecretKey::generate();

    let pem = secret
        .to_pkcs8_pem(LineEnding::LF)
        .expect("encode PKCS#8 PEM")
        .to_string();

    // Uncompressed SEC1 encoding: 0x04 || X (32 bytes) || Y (32 bytes).
    let encoded = secret.public_key().to_sec1_point(false);
    let bytes = encoded.as_bytes();
    assert_eq!(bytes[0], 0x04, "expected uncompressed point prefix");
    assert_eq!(bytes.len(), 65, "expected 65-byte uncompressed P-256 point");
    let x = &bytes[1..33];
    let y = &bytes[33..65];

    use base64::Engine;
    let x_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(x);
    let y_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(y);

    let jwks = json!({
        "keys": [{
            "kty": "EC",
            "kid": kid,
            "alg": "ES256",
            "crv": "P-256",
            "x": x_b64,
            "y": y_b64,
        }]
    });

    (pem, jwks)
}

fn sign_ec_token(private_pem: &str, kid: &str, claims: &serde_json::Value) -> String {
    let encoding_key = EncodingKey::from_ec_pem(private_pem.as_bytes()).unwrap();
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(kid.to_string());
    jsonwebtoken::encode(&header, claims, &encoding_key).unwrap()
}

#[tokio::test]
async fn valid_es256_token_returns_claims() {
    let (pem, jwks) = generate_ec_keypair("ec-key-1");
    let server = setup_jwks_server(&jwks).await;

    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "test-audience",
    )
    .with_refresh_interval(Duration::from_millis(100));

    let claims = json!({
        "sub": "user-ec",
        "aud": "test-audience",
        "exp": now_epoch() + 3600,
    });

    let token = sign_ec_token(&pem, "ec-key-1", &claims);
    let result = validator.validate(&token).await.unwrap();
    assert_eq!(result.sub, "user-ec");
}

// =========================================================
// Mixed key-type JWKS array — RSA and EC keys in the same
// `keys` response must both deserialize and both validate.
// A JWK schema that made `n`/`e` (or `x`/`y`/`crv`) required
// `String` fields instead of `Option<String>` would fail to
// deserialize the *whole* response the moment a non-matching
// key type appears anywhere in the array.
// =========================================================

#[tokio::test]
async fn mixed_rsa_and_ec_keys_in_one_jwks_both_validate() {
    let (rsa_pem, rsa_jwks) = generate_rsa_keypair("mixed-rsa-key");
    let (ec_pem, ec_jwks) = generate_ec_keypair("mixed-ec-key");

    let mut rsa_keys = rsa_jwks["keys"].as_array().unwrap().clone();
    let ec_keys = ec_jwks["keys"].as_array().unwrap().clone();
    rsa_keys.extend(ec_keys);
    let combined_jwks = json!({ "keys": rsa_keys });

    let server = setup_jwks_server(&combined_jwks).await;

    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "test-audience",
    )
    .with_refresh_interval(Duration::from_millis(100));

    let rsa_claims = json!({
        "sub": "user-rsa",
        "aud": "test-audience",
        "exp": now_epoch() + 3600,
    });
    let rsa_token = sign_token(&rsa_pem, "mixed-rsa-key", &rsa_claims);
    let rsa_result = validator.validate(&rsa_token).await.unwrap();
    assert_eq!(rsa_result.sub, "user-rsa");

    let ec_claims = json!({
        "sub": "user-ec",
        "aud": "test-audience",
        "exp": now_epoch() + 3600,
    });
    let ec_token = sign_ec_token(&ec_pem, "mixed-ec-key", &ec_claims);
    let ec_result = validator.validate(&ec_token).await.unwrap();
    assert_eq!(ec_result.sub, "user-ec");
}

// =========================================================
// HS256 (symmetric) → UnsupportedAlgorithm. Defends against
// algorithm-confusion attacks where an attacker submits an
// HS256-signed token using a public key as the HMAC secret.
// =========================================================

#[tokio::test]
async fn unsupported_algorithm_rejected() {
    let (_pem, jwks) = generate_rsa_keypair("any-kid");
    let server = setup_jwks_server(&jwks).await;

    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "test-audience",
    );

    // Craft an HS256 token — not in the default allowlist [RS256, ES256].
    let hs_key = EncodingKey::from_secret(b"any-secret").unwrap();
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("any-kid".into());
    let claims = json!({
        "sub": "attacker",
        "aud": "test-audience",
        "exp": now_epoch() + 3600,
    });
    let token = jsonwebtoken::encode(&header, &claims, &hs_key).unwrap();

    let err = validator.validate(&token).await.unwrap_err();
    assert!(
        matches!(
            err,
            turul_jwt_validator::JwtValidationError::UnsupportedAlgorithm(_)
        ),
        "Expected UnsupportedAlgorithm, got: {err:?}"
    );
}

// =========================================================
// Missing audience claim → rejected (configured audience must be present)
// =========================================================

#[tokio::test]
async fn missing_audience_claim_rejected() {
    let (pem, jwks) = generate_rsa_keypair("key-missing-aud");
    let server = setup_jwks_server(&jwks).await;

    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "expected-audience",
    )
    .with_refresh_interval(Duration::from_millis(100));

    // Valid signature and exp, but no `aud` claim at all.
    let claims = json!({
        "sub": "user",
        "exp": now_epoch() + 3600,
    });

    let token = sign_token(&pem, "key-missing-aud", &claims);
    let err = validator.validate(&token).await.unwrap_err();
    assert!(
        matches!(
            err,
            turul_jwt_validator::JwtValidationError::InvalidAudience
        ),
        "Expected InvalidAudience for missing aud, got: {err:?}"
    );
}

// =========================================================
// Missing issuer claim → rejected (configured issuer must be present)
// =========================================================

#[tokio::test]
async fn missing_issuer_claim_rejected() {
    let (pem, jwks) = generate_rsa_keypair("key-missing-iss");
    let server = setup_jwks_server(&jwks).await;

    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "expected-audience",
    )
    .with_issuer("https://expected-issuer.example")
    .with_refresh_interval(Duration::from_millis(100));

    // Correct audience and exp, but no `iss` claim at all.
    let claims = json!({
        "sub": "user",
        "aud": "expected-audience",
        "exp": now_epoch() + 3600,
    });

    let token = sign_token(&pem, "key-missing-iss", &claims);
    let err = validator.validate(&token).await.unwrap_err();
    assert!(
        matches!(err, turul_jwt_validator::JwtValidationError::InvalidIssuer),
        "Expected InvalidIssuer for missing iss, got: {err:?}"
    );
}

// =========================================================
// Wrongly typed audience claim → rejected
// =========================================================

#[tokio::test]
async fn non_string_audience_claim_rejected() {
    let (pem, jwks) = generate_rsa_keypair("key-bad-aud");
    let server = setup_jwks_server(&jwks).await;

    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "expected-audience",
    )
    .with_refresh_interval(Duration::from_millis(100));

    // Valid signature and exp, but `aud` is neither a string nor an array of strings.
    let claims = json!({
        "sub": "user",
        "aud": 1234,
        "exp": now_epoch() + 3600,
    });

    let token = sign_token(&pem, "key-bad-aud", &claims);
    let err = validator.validate(&token).await.unwrap_err();
    assert!(
        matches!(
            err,
            turul_jwt_validator::JwtValidationError::InvalidAudience
        ),
        "Expected InvalidAudience for non-string aud, got: {err:?}"
    );
}

// =========================================================
// Audience array: accepted only when it contains the configured audience
// =========================================================

#[tokio::test]
async fn audience_array_must_contain_configured_audience() {
    let (pem, jwks) = generate_rsa_keypair("key-aud-array");
    let server = setup_jwks_server(&jwks).await;
    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "expected-audience",
    );

    let token = |aud: serde_json::Value| {
        let claims = json!({ "sub": "user", "aud": aud, "exp": now_epoch() + 3600 });
        sign_token(&pem, "key-aud-array", &claims)
    };

    let accepted = token(json!(["other", "expected-audience"]));
    assert_eq!(validator.validate(&accepted).await.unwrap().sub, "user");

    for aud in [json!(["other"]), json!([])] {
        let err = validator.validate(&token(aud.clone())).await.unwrap_err();
        assert!(
            matches!(
                err,
                turul_jwt_validator::JwtValidationError::InvalidAudience
            ),
            "Expected InvalidAudience for aud {aud}, got: {err:?}"
        );
    }
}

// =========================================================
// `crit` and `b64` header parameters (RFC 7515 §4.1.11, RFC 7797)
// =========================================================

/// Signs `claims` under an RS256 header with `params` merged in, bypassing
/// `jsonwebtoken::Header` so malformed parameters can be produced.
fn sign_with_header_params(
    private_pem: &str,
    kid: &str,
    params: &serde_json::Value,
    claims: &serde_json::Value,
) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};

    let mut header = json!({ "alg": "RS256", "typ": "JWT", "kid": kid });
    for (name, value) in params.as_object().unwrap() {
        header[name] = value.clone();
    }
    let input = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(claims.to_string())
    );
    let key = EncodingKey::from_rsa_pem(private_pem.as_bytes()).unwrap();
    let signature = jsonwebtoken::crypto::sign(input.as_bytes(), &key, Algorithm::RS256).unwrap();
    format!("{input}.{signature}")
}

#[tokio::test]
async fn crit_and_b64_header_params_enforced() {
    use turul_jwt_validator::JwtValidationError::{DecodingError, InvalidToken};

    let (pem, jwks) = generate_rsa_keypair("key-crit");
    let server = setup_jwks_server(&jwks).await;
    let validator = JwtValidator::new(
        format!("{}/{}", server.uri(), ".well-known/jwks.json"),
        "expected-audience",
    );
    let claims = json!({
        "sub": "user",
        "aud": "expected-audience",
        "exp": now_epoch() + 3600,
    });
    let token =
        |params: &serde_json::Value| sign_with_header_params(&pem, "key-crit", params, &claims);

    // `b64: true` is the RFC 7797 default, so it changes nothing.
    for params in [
        json!({}),
        json!({ "b64": true }),
        json!({ "b64": true, "crit": ["b64"] }),
        // Names no extension; jsonwebtoken parses it as an absent `crit`.
        json!({ "crit": null }),
    ] {
        let result = validator.validate(&token(&params)).await;
        assert!(result.is_ok(), "{params} should be accepted: {result:?}");
    }

    for params in [
        json!({ "crit": ["unknown"], "unknown": 1 }),
        json!({ "crit": ["b64", "unknown"], "b64": true, "unknown": 1 }),
        json!({ "crit": [] }),
        json!({ "crit": ["b64"] }),
        json!({ "crit": ["b64", "b64"], "b64": true }),
        json!({ "b64": false }),
        json!({ "b64": false, "crit": ["b64"] }),
        json!({ "b64": "true" }),
    ] {
        let err = validator.validate(&token(&params)).await.unwrap_err();
        assert!(matches!(err, InvalidToken(_)), "{params}: got {err:?}");
    }

    // A `crit` that is not an array of strings fails header decoding.
    for params in [json!({ "crit": "b64" }), json!({ "crit": [1] })] {
        let err = validator.validate(&token(&params)).await.unwrap_err();
        assert!(matches!(err, DecodingError(_)), "{params}: got {err:?}");
    }
}

// =========================================================
// Every supported algorithm validates once allowed
// =========================================================

#[tokio::test]
async fn opt_in_algorithms_validate_only_when_allowed() {
    use p384::elliptic_curve::Generate;
    use p384::pkcs8::EncodePrivateKey;
    use turul_jwt_validator::Algorithm as Allowed;

    let (rsa_pem, _) = generate_rsa_keypair("unused");
    let ec_pem = p384::SecretKey::generate()
        .to_pkcs8_pem(p384::pkcs8::LineEnding::LF)
        .unwrap();
    let rsa_key = EncodingKey::from_rsa_pem(rsa_pem.as_bytes()).unwrap();
    let ec_key = EncodingKey::from_ec_pem(ec_pem.as_bytes()).unwrap();

    for (alg, allowed, key) in [
        (Algorithm::RS384, Allowed::RS384, &rsa_key),
        (Algorithm::RS512, Allowed::RS512, &rsa_key),
        (Algorithm::ES384, Allowed::ES384, &ec_key),
    ] {
        let mut jwk = jsonwebtoken::jwk::Jwk::from_encoding_key(key, alg).unwrap();
        jwk.common.key_id = Some("key-opt-in".into());
        let server = setup_jwks_server(&json!({ "keys": [jwk] })).await;
        let uri = format!("{}/{}", server.uri(), ".well-known/jwks.json");

        let mut header = Header::new(alg);
        header.kid = Some("key-opt-in".into());
        let claims = json!({ "sub": "user", "aud": "aud", "exp": now_epoch() + 3600 });
        let token = jsonwebtoken::encode(&header, &claims, key).unwrap();

        let err = JwtValidator::new(&uri, "aud")
            .validate(&token)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                turul_jwt_validator::JwtValidationError::UnsupportedAlgorithm(_)
            ),
            "{alg:?} under the default allowlist: got {err:?}"
        );

        let result = JwtValidator::new(&uri, "aud")
            .with_algorithms(vec![allowed])
            .validate(&token)
            .await;
        assert!(result.is_ok(), "{alg:?} when allowed: {result:?}");
    }
}

// =========================================================
// JWKS `alg` metadata: absent → key-type default; unsupported or
// inconsistent → the key is not used (RFC 8725 §3.1)
// =========================================================

#[tokio::test]
async fn jwks_key_with_incompatible_alg_is_not_used() {
    let claims = json!({ "sub": "user", "aud": "aud", "exp": now_epoch() + 3600 });
    let (rsa_pem, rsa_jwks) = generate_rsa_keypair("key-alg");
    let (ec_pem, ec_jwks) = generate_ec_keypair("key-alg");
    let rsa_token = sign_token(&rsa_pem, "key-alg", &claims);
    let ec_token = sign_ec_token(&ec_pem, "key-alg", &claims);

    for (jwks, token, alg, usable) in [
        (&rsa_jwks, &rsa_token, None, true),
        (&rsa_jwks, &rsa_token, Some("PS256"), false),
        (&rsa_jwks, &rsa_token, Some("RSA-OAEP"), false),
        (&ec_jwks, &ec_token, None, true),
        (&ec_jwks, &ec_token, Some("ES384"), false),
    ] {
        let mut jwks = jwks.clone();
        match alg {
            Some(alg) => jwks["keys"][0]["alg"] = json!(alg),
            None => {
                jwks["keys"][0].as_object_mut().unwrap().remove("alg");
            }
        }
        let server = setup_jwks_server(&jwks).await;
        let validator = JwtValidator::new(
            format!("{}/{}", server.uri(), ".well-known/jwks.json"),
            "aud",
        );
        let result = validator.validate(token).await;
        if usable {
            assert!(result.is_ok(), "alg {alg:?}: {result:?}");
        } else {
            assert!(
                matches!(
                    result,
                    Err(turul_jwt_validator::JwtValidationError::JwksFetchError {
                        kind: turul_jwt_validator::JwksFetchErrorKind::NoSigningKeys,
                        ..
                    })
                ),
                "alg {alg:?}: {result:?}"
            );
        }
    }
}
