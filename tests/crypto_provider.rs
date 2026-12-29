//! Behaviour when jsonwebtoken cannot choose a crypto provider: both of its
//! backends are compiled in, as when Cargo unifies two dependents' features.
//! One test, because the provider is installed once per process.
#![cfg(all(feature = "aws_lc_rs", feature = "rust_crypto"))]

use turul_jwt_validator::{JwtValidationError, JwtValidator};

#[tokio::test]
async fn missing_crypto_provider_is_an_error_until_one_is_installed() {
    // {"alg":"RS256","kid":"k"} . {} . (invalid signature)
    let token = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.e30.AA";
    // Nothing listens on port 1, so reaching the fetch gives `JwksFetchError`.
    let validator = JwtValidator::new("http://127.0.0.1:1/jwks.json", "aud");

    let err = validator.validate(token).await.unwrap_err();
    assert!(
        matches!(err, JwtValidationError::CryptoProviderUnavailable),
        "got {err:?}"
    );

    jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER
        .install_default()
        .unwrap();
    let err = validator.validate(token).await.unwrap_err();
    assert!(
        matches!(err, JwtValidationError::JwksFetchError { .. }),
        "got {err:?}"
    );
}
