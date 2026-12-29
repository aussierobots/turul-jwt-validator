[Project website](https://aussierobots.com.au/turul-jwt.html) · [Turul family](https://aussierobots.com.au/turul.html)

# turul-jwt-validator

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/turul/logo-dark.png">
  <img src="docs/assets/turul/logo-light.png" alt="Turul JWT" width="600">
</picture>


Generic JWT validator with JWKS caching and `kid`-miss refresh. No
protocol-specific dependencies — use it from any async Rust project that
needs to verify bearer tokens against a JWKS endpoint.

## Features

- Signature verification via [`jsonwebtoken`], with a selectable crypto
  backend — mirrors `jsonwebtoken`'s own `aws_lc_rs` / `rust_crypto`
  Cargo features so this crate doesn't force a backend choice (and its
  lockfile-unifying `Cargo.lock` features) onto every workspace member,
  including ones that don't even depend on it.
  - **`aws_lc_rs`** (default) — the AWS-LC backend.
  - **`rust_crypto`** — the pure-Rust (RustCrypto) backend instead.
    Select it with `default-features = false, features =
    ["rust_crypto"]`. Both backends build and pass the full test suite
    (`cargo test --no-default-features --features rust_crypto`).
  - **Default allowlist:** `RS256`, `ES256`. Both exercised by the
    integration suite under both backends.
  - **Opt-in via `.with_algorithms(...)`:** `RS384`, `RS512`, `ES384`, named
    by this crate's own `Algorithm` enum. Covered by the integration suite
    under both backends.
- JWKS fetched over HTTPS with an in-memory cache, a configurable
  refresh interval, and automatic refetch on `kid` cache miss.
- Audience and issuer claim enforcement.
- Expiration (`exp`) validation.
- Rejection of unknown critical header extensions (`crit`, RFC 7515) and of
  unencoded payloads (`b64: false`, RFC 7797).
- Extra-claims extraction via `serde_json::Value`.
- Cross-check: the token's `alg` header must match the
  JWKS-advertised `alg` for the matching `kid`. This blocks
  algorithm-confusion attacks where a caller submits an HS256
  token using a public key as the HMAC secret.
- JWKS keys whose `alg` is unsupported, or contradicts `kty` or `crv`, are
  skipped. A key with no `alg` gets the default for its type: `RS256` for RSA,
  `ES256` for P-256, `ES384` for P-384.

### Without Tokio or reqwest (opt-in)

`JwtValidator::new` fetches with `reqwest` and needs a running Tokio runtime. To run on
another runtime, implement `JwksTransport` (one GET and a timer) and pass it to
`JwtValidator::new_with_transport`. Select a backend that leaves `reqwest` out:

```toml
turul-jwt-validator = { version = "0.4.2", default-features = false, features = ["validator_aws_lc_rs"] }
```

Or use `validator_rust_crypto`. On [turul-rt](https://github.com/aussierobots/turul-rt),
add the feature `turul_http` (Rust 1.94) and use the transport it provides, on the native
or the Tokio backend:

```rust
let transport = TurulHttpTransport::new(Net::current()?)?;
let validator = JwtValidator::new_with_transport(jwks_uri, audience, transport);
```

It accepts `https` only, takes at most 10 seconds and 1 MiB per fetch, and follows no
redirects. Change that with `with_timeout`, `with_max_body_bytes`,
`allow_loopback_http` and `new_with_extra_roots`. See the
[example](integration/turul-http/examples/validate-token-native.rs).

Its TLS always uses AWS-LC, which needs a C compiler. `validator_rust_crypto` changes only
the backend that checks token signatures.

A transport of your own decides TLS trust, accepted schemes,
redirects, and time and size limits; everything else stays in `JwtValidator`.

### Resilience (opt-in)

These are off by default — existing behavior is unchanged unless you
call the corresponding builder method:

- **`.with_stale_window(Duration)`** — if a JWKS refresh fails, keep
  serving the existing cached keys for up to this long (measured from
  the last successful fetch) instead of propagating the error. Defaults
  to `Duration::ZERO` (never stale-serve).
- **`.with_retry(attempts, base_delay)`** — retry a failed JWKS fetch up
  to `attempts` times, with exponential backoff starting at
  `base_delay`. The whole retry loop is bounded by an overall timeout
  ceiling derived from `attempts`/`base_delay`, so a hung endpoint can't
  block indefinitely. Defaults to a single attempt with no backoff or
  ceiling.
- **`JwksFetchErrorKind`** — `JwtValidationError::JwksFetchError` now
  carries a `#[non_exhaustive]` `kind` (`Timeout` / `Transport` /
  `HttpStatus(u16)` / `InvalidJson` / `NoSigningKeys`) alongside the
  `message`, so callers can build log/alert filters without
  string-matching.
- **`.with_max_age(Duration)`** — revocation safety-net. Even on a
  `kid`-hit, if the cached key is older than this, treat it like a
  cache miss and attempt a refresh before serving it (subject to the
  existing `refresh_interval` rate limit — a refresh skipped by that
  cooldown still serves the cached key rather than erroring). Defaults
  to unset: a cached key with a matching `kid` is trusted indefinitely,
  matching pre-existing behavior.

## Usage

```rust
use std::time::Duration;
use turul_jwt_validator::JwtValidator;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let validator = JwtValidator::new(
        "https://auth.example.com/.well-known/jwks.json",
        "my-audience",
    )
    .with_issuer("https://auth.example.com")
    .with_refresh_interval(Duration::from_secs(60));

    let claims = validator.validate("eyJhbGc...").await?;
    println!("subject: {}", claims.sub);
    Ok(())
}
```

A runnable version lives at
[`examples/validate-token.rs`](./examples/validate-token.rs) and reads
the JWKS URL, audience, and token from environment variables:

```sh
TURUL_JWKS=https://auth.example.com/.well-known/jwks.json \
TURUL_AUDIENCE=my-audience \
TURUL_TOKEN='eyJhbGc...' \
cargo run --example validate-token
```

## AWS Lambda builds — Zig version pin

This crate enables `jsonwebtoken`'s `aws_lc_rs` backend, which links
`aws-lc-sys` (C code built via `cc-rs`). `cargo lambda build` delegates
to `cargo-zigbuild`, whose `ar` shim currently **requires Zig 0.15.x** —
Zig 0.16 broke it, and every `cc-rs`-built crate (`aws-lc-sys`, `ring`,
…) fails to archive. This is a Zig-version issue, not a platform issue:
macOS and Linux are both affected if Zig 0.16+ is first on `PATH`.

Until `cargo-zigbuild` ships Zig 0.16 support, put Zig 0.15 ahead of any
newer Zig on your build host's `PATH`:

```sh
# macOS (Homebrew):
brew install zig@0.15
export PATH="/opt/homebrew/opt/zig@0.15/bin:$PATH"

# Linux: install Zig 0.15.x from a distro package, an upstream
# tarball, or asdf, and ensure it resolves first on PATH.

cargo lambda build --release -p your-lambda-crate
```

If Zig 0.15.x is the only Zig on your host, no action needed. Remove
the pin once `cargo-zigbuild` announces 0.16 compatibility.

## Compatibility

- **MSRV**: Rust 1.88 (`rust-version` in `Cargo.toml`).
- **Edition**: 2024.
- **`jsonwebtoken`**: an internal dependency; no public item uses its types, so
  you need it only if you use it directly. Upgrading from 0.3.x: see the
  [migration steps](CHANGELOG.md#migrating-from-03x).
- **Semver policy**: this is a `0.x` crate. Minor bumps (`0.1.x` →
  `0.2.0`) may introduce breaking changes; patch bumps are additive or
  bug-fix only.

## See also

- [`turul-a2a-auth`](https://crates.io/crates/turul-a2a-auth) — A2A
  bearer/JWT middleware built on this validator.
- [`turul-a2a`](https://github.com/aussierobots/turul-a2a) — A2A
  (Agent-to-Agent) Protocol framework, first adopter of this crate.

## License

Dual-licensed under [MIT](./LICENSE-MIT) OR [Apache
2.0](./LICENSE-APACHE) at your option.

## Brand artwork

Turul brand artwork is © 2026 Toast Technology Pty Ltd, all rights reserved,
and is excluded from the software licence. See the [artwork notice](docs/assets/turul/ARTWORK-NOTICE.md) and [master assets](https://github.com/aussierobots/turul-brand).

[Project icons and artwork](docs/assets/turul/README.md).
