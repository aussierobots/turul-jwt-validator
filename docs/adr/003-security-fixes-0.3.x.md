# ADR-003: Security Fixes and the 0.3.x Line

**Status**: Accepted
**Date**: 2026-12-29

## Context

0.4.0 fixes two validation defects that 0.3.6 has:

1. **`crit` is ignored.** RFC 7515 §4.1.11 requires a JWS with an unsupported
   critical extension to be rejected. The issuer's signature does not make this
   safe: an issuer uses `crit` to say that a token must not be accepted without
   enforcing some restriction. 0.3.6 accepts it without that restriction, so a
   stolen token could be replayed where the restriction would have stopped it. The
   attacker does not need to forge or alter anything.
2. **Explicit JWKS `alg` metadata is overridden** (ADR-002). No exploit is known. An
   attacker still needs a signature that verifies under a key the issuer published.

Defect 1 has an effect only if the issuer emits `crit`. Defect 2 has an effect only
if the JWKS holds a key whose `alg` is unsupported or inconsistent.

Both can be fixed on 0.3.x without an API change, on `jsonwebtoken` 11.

## Decision

Release 0.3.7 from the `0.3.x` branch with the fix for defect 1 only.

- It rejects every token whose header has a `crit` array, with `InvalidToken`. This
  crate implements no critical extension. In both releases a `crit` of any other type
  is a `DecodingError`, except `null`, which names no extension and is treated as absent.
  0.4.0 differs in one case: it accepts `crit: ["b64"]` with `b64: true`, which changes
  nothing about the token.
- The public API is unchanged and `jsonwebtoken` stays on 11.
- Defect 2 is fixed in 0.4.0 only. It has no known exploit, and in a patch release the
  fix could stop consumers whose issuer publishes a wrong `alg`.
- Actively maintained consumers move to 0.4.0. 0.3.7 is for users of already published
  crates that require `"0.3"`, who receive it through `cargo update`.

Rejected: no backport. This is a published library, and its users' issuers are not known.

## Gates

- `critical_header_rejected` on the `0.3.x` branch: fails on 0.3.6, passes on 0.3.7.
- All four feature configurations pass on the `0.3.x` branch.

## Revision log

- 2026-12-29 — Proposed, without a backport.
- 2026-12-29 — Accepted, with a `crit`-only 0.3.7.
