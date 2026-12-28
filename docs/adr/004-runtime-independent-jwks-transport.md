# ADR-004: Runtime-Independent JWKS Transport

**Status**: Proposed (Accepted when released)
**Date**: 2026-12-29
**Requested by**: turul-a2a and turul-mcp-framework, which are moving to turul-rt and
turul-http

## Context

Up to 0.4.0, `JwtValidator` fetches the JWKS with `reqwest` and sleeps with
`tokio::time`. Both panic outside a running Tokio runtime. turul-rt's default backend is
native, not Tokio, so bearer authentication cannot work there.

turul-http and turul-rt are not on crates.io yet, need Rust 1.94, and refer to each other
by sibling path.

## Decision

### Boundary

`JwksTransport` (`src/transport.rs`) is the only thing `JwtValidator` needs from its
environment:

- `fetch(uri)`: one GET, returning the status and the body.
- `sleep(duration)`: a timer.

Everything else stays in `JwtValidator`, once, for every transport: the refresh rate limit,
retries and backoff, the retry time ceiling, the stale window, key max age, JWKS parsing
and key selection. The ceiling is enforced by racing the retry loop against
`sleep`; the loop is dropped when it loses. Dropping the future returned by `validate`
drops the fetch in progress, as before.

The trait names only this crate's types and `std` types, for the reason in ADR-002.

### Implementations

| Transport | Feature | Runtime |
|---|---|---|
| private, over `reqwest` and `tokio::time` | `jwks` | Tokio |
| `TurulHttpTransport` | `turul_http` | the current turul-rt runtime, native or Tokio |

`JwtValidator::new` keeps the first. `JwtValidator::new_with_transport` takes any.

`TurulHttpTransport` is the one turul-http integration for both frameworks. It lives here,
so that turul-http has no JWT dependency and no framework writes an adapter. It finds the
runtime when a fetch starts, so a validator can be built before the runtime starts. Outside
a turul-rt runtime a fetch returns an error; it does not panic.

### Defaults of `TurulHttpTransport`

| Setting | Default | Override |
|---|---|---|
| Scheme | `https` only | `allow_http` |
| Time for one fetch, body included | 10 s | `with_timeout` |
| Body size | 1 MiB | `with_max_body_bytes` |
| Trusted roots | the platform's verifier | `with_extra_root` adds one |
| Redirects | not followed; reported as the HTTP status | none |

The `reqwest` transport is unchanged: it has no time or size limit of its own, allows
`http`, and follows redirects.

TLS always uses rustls with aws-lc-rs, given explicitly, so it does not depend on the
process-wide rustls provider. This is also what `reqwest` uses here. The JWT signature
backend is a separate choice.

### Features

- `validator`: `JwtValidator` and `JwksTransport`, with tokio's `sync` feature only. That
  part of tokio needs no runtime.
- `jwks`: `validator` plus the `reqwest` transport. `aws_lc_rs` and `rust_crypto` still
  imply it, so existing builds do not change.
- `turul_http`: `validator` plus `TurulHttpTransport`.
- `turul_http_aws_lc_rs`, `turul_http_rust_crypto`: `turul_http` plus a signature backend,
  without `reqwest`.

`turul_http` needs Rust 1.94. Everything else stays at 1.88.

### Missing crypto provider

`jsonwebtoken` panics when it needs a crypto provider and both of its backends are compiled
in. Cargo's feature unification can cause that without any crate asking for both.
`JwtValidator::validate` and the `detached` functions that sign or verify check first and
return `CryptoProviderUnavailable`. The library does not choose a provider: that is the
application's decision, and it is made once per process.

## Consequences

- Positive: authentication runs on turul-rt's native backend, with no `reqwest` and no
  Tokio runtime.
- Negative: a checkout of this repository needs sibling checkouts of turul-http and
  turul-rt to build. CI pins their revisions in `ci/`.
- Negative: this crate cannot be published until turul-http, turul-rt and the crates they
  need are on crates.io, because a published crate cannot have a path dependency.

## Gates

- Fetching, caching, retries, the ceiling, cancellation, size and time limits, `http`
  refusal, and TLS trust, on the native and the Tokio backend.
- The existing `reqwest` tests pass unchanged.
- `cargo tree -e normal` for `turul_http_aws_lc_rs` and `turul_http_rust_crypto`: no
  `reqwest`, and tokio with `sync` only.
- `tests/crypto_provider.rs`, with both signature backends compiled in.

## Revision log

- 2026-12-29 — Proposed.
