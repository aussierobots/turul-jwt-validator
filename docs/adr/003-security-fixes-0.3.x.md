# ADR-003: Security Fixes and the 0.3.x Line

**Status**: Proposed (awaiting the maintainer's decision)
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

## Options

- **A. No backport.** Fix in 0.4.0 only, and move consumers to it. A consumer that
  stays on 0.3.x stays exposed.
- **B. Release 0.3.7** with both fixes. `"0.3"` requirements receive it through
  `cargo update`. Costs a maintenance branch and a second release. The JWKS change
  could also stop a consumer whose issuer publishes a wrong `alg`, in a patch release.

## Proposed decision

Option A, while every known consumer can move to 0.4.0. Choose B, at least for
defect 1, if a consumer has to stay on 0.3.x or its issuer emits `crit`.

## Revision log

- 2026-12-29 — Proposed.
