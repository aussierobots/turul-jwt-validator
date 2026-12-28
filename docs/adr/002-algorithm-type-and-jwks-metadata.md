# ADR-002: Crate-Owned Algorithm Type and JWKS Algorithm Metadata

**Status**: Accepted
**Date**: 2026-12-29

## Context

1. Up to 0.3.6, `JwtValidator::with_algorithms` took `jsonwebtoken::Algorithm`.
   Every `jsonwebtoken` major version was therefore a breaking change here, and
   callers had to depend on the same major version to call the method.
2. That enum also lists algorithms this crate can never verify, such as HS256.
3. The JWKS parser replaced an unrecognised RSA `alg` with RS256 and ignored `alg`
   on EC keys. RFC 8725 §3.1 requires each key to be used with exactly one
   algorithm.

## Decision

### Algorithm type

`turul_jwt_validator::Algorithm` (`src/validator.rs`) is the only algorithm type in
the `JwtValidator` API: `RS256`, `RS384`, `RS512`, `ES256`, `ES384`,
`#[non_exhaustive]`. The default allowlist stays RS256 and ES256.

No public item names a `jsonwebtoken` type. The conversion is the private function
`Algorithm::from_header`, not a `From` impl, because a trait impl would be public.

`detached::JwsAlg` (ADR-001) stays separate. It lists what the detached API accepts,
which is ES256 only, and is available without the `jwks` feature.

### JWKS key algorithm

`JwkKey::algorithm` (private, `src/validator.rs`) is the only place a JWKS key gets
its algorithm:

| `kty` | `crv` | `alg` absent | `alg` accepted |
|---|---|---|---|
| `RSA` | — | RS256 | RS256, RS384, RS512 |
| `EC` | `P-256` | ES256 | ES256 |
| `EC` | `P-384` | ES384 | ES384 |

Any other combination makes the key unusable: it is skipped with a warning, and the
other keys in the set still load. Names are case-sensitive (RFC 7518 §3.1).

## Consequences

- Positive: `jsonwebtoken` major versions no longer break callers.
- Positive: an unsupported algorithm cannot be put on the allowlist.
- Negative: an issuer that publishes a wrong `alg` on a signing key stops working
  until it corrects its JWKS.

## Gates

- `jwk_algorithm_never_overrides_explicit_metadata`: one case per table entry, plus
  unsupported and contradictory metadata.
- `jwks_key_with_incompatible_alg_is_not_used`: the same rule through `validate`.
- `opt_in_algorithms_validate_only_when_allowed`: RS384, RS512 and ES384.
- All feature configurations pass on Rust 1.88 in CI.

## Revision log

- 2026-12-29 — Proposed. Implemented in 0.4.0.
- 2026-12-29 — Accepted for release in 0.4.0.
