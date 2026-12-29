# Changelog

All notable changes to this crate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `TurulHttpTransport` (feature `turul_http`, Rust 1.94): a ready-made transport for
  turul-rt's native and Tokio backends. Accepts `https` only, with an option for
  loopback `http`; 10 s and 1 MiB limits, both configurable; follows no redirects.
- `JwksFetchErrorKind::ResponseTooLarge`.

## [0.4.2] — 2026-12-29

0.4.1 was not published; its fix is included here.

### Added

- `JwtValidator::new_with_transport` and the `JwksTransport` trait: supply the JWKS
  fetch and the timer yourself, so that no Tokio runtime is needed (ADR-004). Rate
  limits, retries, the retry ceiling, caching and key checks stay in `JwtValidator`.
- Features `validator_aws_lc_rs` and `validator_rust_crypto`: `JwtValidator` without
  `reqwest`. `JwtValidator::new`, the default features and the `reqwest` transport are
  unchanged.

### Fixed

- `JwtValidator::validate` and the `detached` functions that sign or verify return the
  new `CryptoProviderUnavailable` error where `jsonwebtoken` panicked: when both of its
  crypto backends are compiled in, for example because two dependencies each enable
  one, and no provider is installed. To fix such a build, enable one backend, or call
  `jsonwebtoken`'s `CryptoProvider::install_default()` at startup. Builds with one
  backend are unaffected.

## [0.4.0] — 2026-12-29

### Changed

- **Breaking:** `JwtValidator::with_algorithms` takes this crate's new `Algorithm`
  enum instead of `jsonwebtoken::Algorithm`. No public item uses a `jsonwebtoken`
  type any more, so its major versions stop being breaking changes here (ADR-002).
- `jsonwebtoken` `11` → `12`.
- **Breaking:** `rust-version` is now 1.88 (was 1.85). `jsonwebtoken` 11.1 already
  required 1.88, so the previous value was wrong.
- **Security:** `JwtValidator` rejects a signed token whose header names an unknown
  `crit` extension; 0.3.6 accepted it. A malformed `crit`, `b64: false` and a
  non-boolean `b64` are rejected too. These return `InvalidToken`, or
  `DecodingError` when `crit` is not an array of strings. `crit: null` names no
  extension and is treated as absent. The `detached` API already rejected every
  `crit` and `b64`.
- **Security:** a JWKS key whose `alg` is unsupported, or contradicts its `kty` or
  `crv`, is skipped. Before, an RSA key marked `PS256` or `RSA-OAEP` was used as
  RS256, and an EC key's `alg` was ignored. A key with no `alg` still gets the
  default for its type.

### Added

- `Algorithm`: `RS256`, `RS384`, `RS512`, `ES256`, `ES384`; `#[non_exhaustive]`.
- Integration coverage for `RS384`, `RS512` and `ES384`.
- CI: tests on Rust 1.88 for each backend feature, plus clippy, rustfmt and rustdoc.

### Migrating from 0.3.x

1. Use Rust 1.88 or later.
2. Set `turul-jwt-validator = "0.4"`.
3. If you call `with_algorithms`, replace `jsonwebtoken::Algorithm` with
   `turul_jwt_validator::Algorithm`. If that was your only use of `jsonwebtoken`,
   remove the dependency.
4. If you use `jsonwebtoken` directly, for example to sign test tokens, move it to
   `"12"` to avoid two copies. Its `EncodingKey::from_secret` and
   `DecodingKey::from_secret` now return a `Result` and reject empty secrets.
5. If your issuer sends `crit` or `b64: false`, those tokens are now rejected.
6. Check your issuer's JWKS: each signing key's `alg` must be absent, or match the
   key type and the algorithm it signs with. Otherwise the key is skipped, and
   validation fails with `KeyNotFound`, or `JwksFetchError` (`NoSigningKeys`) if no
   usable key is left.

## [0.3.7] — 2026-12-29

Released from the `0.3.x` branch (ADR-003).

### Fixed

- **Security:** `JwtValidator` rejects a signed token whose header has a `crit` array;
  0.3.6 accepted it. No API change; `jsonwebtoken` stays on `11`.
- `rust-version` corrected to 1.88.

## [0.3.6] — 2026-11-18

### Changed

- Documentation only; no code or behaviour change. Doc comments brought to rustdoc
  and Rust API Guidelines standards: every public item documented, `# Errors` on
  every fallible public function in code order, `# Panics` on `JwtValidator::new`,
  third-person summary lines, `# Examples` heading, and why-not-what inline
  comments. Corrected claims: `exp` has jsonwebtoken's 60-second leeway, a refresh
  can be skipped by the rate limit, and the `jwks` feature also pulls in `tracing`.
- docs.rs now builds with `aws_lc_rs` and `detached_aws_lc_rs`, so the `detached`
  module is rendered alongside `JwtValidator`.

## [0.3.5] — 2026-11-18

### Fixed

- **Security:** `JwtValidator` accepted a token with no `aud` or no `iss` claim when an
  audience or issuer was configured. jsonwebtoken only checks those claims when
  present, so a validly signed, unexpired token without them passed. A missing
  `aud` now returns `InvalidAudience` and a missing `iss` returns `InvalidIssuer`.
  Tokens without those claims that were previously accepted are now rejected.
  Regression tests: `missing_audience_claim_rejected`, `missing_issuer_claim_rejected`.

## [0.3.4] — 2026-11-17

### Added

- `detached` module: detached compact JWS (`header..signature`) sign and verify
  for ES256, with no JWT claims, no JWKS and no network access. Enabled by the
  new `detached_rust_crypto` and `detached_aws_lc_rs` features, which pull in
  neither `reqwest` nor `tokio`.
  - `check_public_jwk(&[u8])`: public P-256 JWK check (EC, P-256, 32-byte
    on-curve `x`/`y`, no `d`; `alg`, `use` and `key_ops` checked if present).
  - `inspect_detached`: the same structure and header checks as
    `verify_detached`, in the same order with the same errors, without a key and
    without the signature check. `verify_detached` calls the same check path.
  - `verify_detached`: policy of exact `typ`, `alg` allowlist, `none`, `b64`,
    `crit` and caller-named forbidden parameters, one error variant per rule.
    Returns the protected header; never reads `aud`, `exp` or other claims.
    Duplicate top-level header members are rejected. High-S signatures are
    accepted.
  - `sign_detached_es256`: PKCS#8 DER key, header `{alg, typ, kid}`.
- `jwks` feature (default): `JwtValidator`, with `reqwest`, `tokio` and
  `tracing`. `aws_lc_rs` and `rust_crypto` each imply it, so every existing
  build, including `default-features = false, features = ["rust_crypto"]`,
  is unchanged.
- Optional dependencies `p256` and `base64`, present only under a `detached_*`
  feature.
- A `detached_*` feature combined with the other crypto backend is now a build
  error (jsonwebtoken panics at runtime when both backends are on). Use
  `default-features = false` and one backend feature.

### Changed

- `JwtValidator` moved to `src/validator.rs`, unchanged; public paths are the same.
- `tests/jwt_e2e.rs`, `tests/jwks_resilience.rs` and `examples/validate-token.rs`
  now declare `required-features = ["jwks"]`.

## [0.3.3] — 2026-11-11

### Changed

- Point package homepages and project links to Aussie Robots; add explicit API documentation links and review discovery metadata.
- Rewrite the crate-level docs (docs.rs front page): state the default `RS256`/`ES256` allowlist accurately, add a short example and feature table. Version 0.3.3 (patch; docs only, no API change).


## [0.3.2] — 2026-08-02

### Added
- `aws_lc_rs` and `rust_crypto` Cargo features, mirroring
  `jsonwebtoken` 11's own crypto-backend feature names and forwarding
  to them directly. `aws_lc_rs` remains the default, so existing
  consumers see zero change. Select the pure-Rust backend instead with
  `default-features = false, features = ["rust_crypto"]`.

### Fixed
- Previously the `jsonwebtoken` dependency hardcoded `features =
  ["aws_lc_rs"]` without disabling jsonwebtoken's default features,
  forcing that backend on every consumer. Because Cargo unifies a
  dependency's enabled features across an entire workspace lockfile,
  any workspace where another member also depends on `jsonwebtoken`
  with `rust_crypto` got both backends' features unified into one
  `Cargo.lock` — silently affecting every workspace member that
  depends on `jsonwebtoken` transitively, including ones with no
  relationship to this crate at all. Making the backend selectable
  (and no longer forced) removes that cross-workspace contamination.

## [0.3.1] — 2026-08-02

### Added
- `.with_max_age(Duration)` — revocation safety-net. On a `kid`-hit, if
  the cached key is older than `max_age` (measured from the last
  successful fetch), it's treated the same as a cache miss: a refresh
  is attempted before the key is returned, instead of trusting a
  cached key with a matching `kid` indefinitely. Independent of
  `refresh_interval` (which rate-limits how often a refetch attempt
  may fire, not how long a key may be trusted) and unaffected by
  `stale_window` (which only governs what happens when a refresh
  attempt fails). A max-age-triggered refresh that gets skipped by the
  `refresh_interval` cooldown still serves the cached key rather than
  erroring — the same outcome a kid-miss-triggered refresh already
  produces when rate-limited — and, if `.with_retry(...)` is
  configured, goes through the same retry/backoff/timeout path as any
  other refresh. Defaults to unset — cached keys are trusted
  indefinitely on a `kid`-hit, matching pre-existing behavior — so
  existing consumers see no change unless they opt in.

## [0.3.0] — 2026-08-02

### Added
- `.with_stale_window(Duration)` — stale-while-revalidate. If a JWKS
  refresh fails and a cached JWKS exists within this window (measured
  from the last successful fetch), the stale cache is served instead of
  propagating the error (a `tracing::warn!` event is emitted so it's
  observable). Defaults to `Duration::ZERO` — no stale-serve — so
  existing consumers see no change unless they opt in.
- `.with_retry(attempts, base_delay)` — bounded retry with exponential
  backoff for JWKS fetches. The whole retry loop is wrapped in an
  overall timeout ceiling derived from `attempts`/`base_delay`, so a
  slow or hung JWKS endpoint can't block a fetch indefinitely. Defaults
  to `None` (a single attempt, no backoff, no ceiling), matching
  pre-existing behavior.
- `JwksFetchErrorKind` — a `#[non_exhaustive]` categorized-cause enum
  (`Timeout` / `Transport` / `HttpStatus(u16)` / `InvalidJson` /
  `NoSigningKeys`) so consumers can build log/alert filters without
  string-matching `JwtValidationError`'s `Display` output.
- Integration test proving a JWKS response containing both an RSA and
  an EC key in the same `keys` array deserializes and validates
  correctly — guards against a JWK schema regression where `n`/`e` (or
  `x`/`y`/`crv`) become required `String` fields instead of
  `Option<String>`, which would break deserialization of the *entire*
  response the moment a non-matching key type appears anywhere in the
  array.

### Changed
- **Breaking:** `JwtValidationError::JwksFetchError` changed from a
  tuple variant (`JwksFetchError(String)`) to a struct variant
  (`JwksFetchError { kind: JwksFetchErrorKind, message: String }`).
  The `Display` text (`"JWKS fetch error: {message}"`) is unchanged for
  the pre-existing transport-failure and invalid-JSON-body paths, so
  `err.to_string()` output is stable for those cases; code that
  destructures the old tuple shape needs updating.
- JWKS fetch failures are now categorized more precisely on *all* fetch
  paths (not just when `.with_retry` is configured): a non-2xx HTTP
  response is now `HttpStatus(code)` instead of being misreported as
  `InvalidJson` (its body previously failed JSON parsing), and a JWKS
  response with an empty/all-unusable `keys` array is now
  `NoSigningKeys` instead of silently caching zero keys (which
  previously surfaced as `KeyNotFound` on the next lookup instead of a
  fetch error). Both were already failure paths before this change —
  this only fixes which error variant and message they produce.

## [0.2.1] — 2026-08-02

### Changed
- Updated `jsonwebtoken` to `11`, `p256` (dev-dependency) to `0.14`, and
  `base64` (dev-dependency) to `0.23`. No API changes; adopters do not
  need to change any code.
- `rsa` (dev-dependency) stays on `0.9` — `0.10` has no stable release
  on crates.io yet (only release candidates), so the bump is deferred
  until a stable `0.10` lands.

### Fixed
- Updated the ES256 test's P-256 keypair generation for `p256` 0.14's
  API changes: `SecretKey::random` is deprecated in favour of the
  `Generate` trait's `generate()`, and `ToEncodedPoint` was renamed to
  `ToSec1Point`.

## [0.2.0] — 2026-04-23

### Changed
- Version bumped to **0.2.0** to establish this standalone repository as
  the canonical publish origin. The `0.1.x` line on crates.io
  (`0.1.3`–`0.1.9`) was published from the `turul-a2a` workspace's
  embedded copy prior to this extraction; `0.1.0` was an
  incorrectly-ordered publish from the fresh standalone repo and has
  been yanked. `0.2.0` is the first release where the crate name on
  crates.io tracks the standalone repository exclusively.

No API changes between `0.1.9` (the content of the last embedded
publish) and `0.2.0` (this release) beyond the polish items below —
adopters moving the dep from `"0.1"` to `"0.2"` get identical runtime
behaviour.

### Added
- Generic JWT validator with JWKS caching and `kid`-miss refresh.
- Signature verification via `jsonwebtoken` with the `aws_lc_rs` backend.
  Default allowlist is `RS256` + `ES256`; `RS384` / `RS512` / `ES384`
  are opt-in via `JwtValidator::with_algorithms(...)`.
- Audience, issuer, and expiration (`exp`) enforcement.
- Extra-claims capture via `serde_json::Value`.
- Algorithm cross-check between token header `alg` and JWKS-advertised
  `alg` for the matching `kid`, defending against algorithm-confusion.
- End-to-end integration tests using `wiremock`, covering RS256 happy
  path, expired / wrong-audience / wrong-issuer rejection, `kid`-miss
  refetch, scope extraction, extra claims (via `rsa`); ES256 happy path
  exercising the JWKS EC (P-256) branch (via `p256`); and
  `UnsupportedAlgorithm` rejection for HS256 tokens under the default
  allowlist.
- Runnable example `examples/validate-token.rs` that reads a JWKS URL,
  audience, and token from environment variables and prints the parsed
  claims.

## [0.1.0] — 2026-04-23 — YANKED

Incorrectly published as `0.1.0` from the standalone repository when the
`turul-jwt-validator` crate name already had `0.1.3`–`0.1.9` on
crates.io from the embedded copy in `turul-a2a`. Yanked in favour of
`0.2.0`.

[0.3.2]: https://github.com/aussierobots/turul-jwt-validator/releases/tag/v0.3.2
[0.3.1]: https://github.com/aussierobots/turul-jwt-validator/releases/tag/v0.3.1
[0.3.0]: https://github.com/aussierobots/turul-jwt-validator/releases/tag/v0.3.0
[0.2.1]: https://github.com/aussierobots/turul-jwt-validator/releases/tag/v0.2.1
[0.2.0]: https://github.com/aussierobots/turul-jwt-validator/releases/tag/v0.2.0
[0.1.0]: https://github.com/aussierobots/turul-jwt-validator/releases/tag/v0.1.0
