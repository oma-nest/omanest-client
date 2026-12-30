# Fizzy #240: authenticated input, no access grant

`omanest-input-verifier` is a separate library, disconnected from the Hub preview,
user cache, probe IPC and account resolver. It verifies signed structure against
explicit configuration pins. It does not establish current authorization, network
authentication, authenticated Linux login, durable freshness or enforcement.
Existing core `Trusted*` types still have no production constructors.

## Trust boundary

The caller supplies device identity and **two separate authorities** through
`Verifier::from_protected_configuration`: each has a signer identifier, positive
key epoch and 32-byte Ed25519 public key. Both signer identifiers and keys must
differ. Invalid/weak keys fail closed. These inputs must come from protected
service configuration, never an unsigned response, child-controlled configuration
or user-owned cache. The verifier itself provides no deserializer, key discovery, provisioning,
rotation endpoint or HTTP integration; the constructor name cannot prove caller
provenance. The separate bounded Linux service loader described below checks
protected configuration files and process identity without adding provisioning.

The runtime only verifies. It uses `ed25519-dalek = 2.2.0` with default features
disabled and `std` enabled, calling the library's
[`verify_strict`](https://docs.rs/ed25519-dalek/2.2.0/ed25519_dalek/struct.VerifyingKey.html#method.verify_strict).
There is no custom cryptography, signer executable or production secret. The only
signing calls and deterministic fictional seeds live in test-only modules and
integration-test targets.
No random key generation feature is enabled. Cargo.lock pins dependencies.

## Version 1 wire contract

Maximum envelope size: 262,144 bytes. UTF-8 JSON only. Objects contain **all and
only** the fields below, in the listed order. No whitespace outside strings,
trailing newline, BOM, duplicate keys, null/default/optional fields or alternate
number spelling is accepted. Integers use unsigned base-10 JSON notation, no
leading zeroes, exponent or decimal point. Strings use serde_json compact escaping:
quotes/backslashes escaped; backspace/tab/newline/form-feed/carriage-return use
their short escapes; other U+0000–001F use lowercase `\u00xx`; other Unicode is
literal UTF-8. Slash is unescaped. No Unicode normalization is performed. Arrays
are ordered and are never sorted or normalized. This is a closed v1 encoding,
**not RFC 8785/JCS**. Changing serialization requires a contract version decision;
golden encoding tests guard field order and escaping.

| Object | Required fields, in canonical order |
| --- | --- |
| Envelope | `policy`, `approvals` (both signed documents) |
| Signed document | `payload` (JSON string containing exact canonical document bytes), `signature` (array of exactly 64 byte integers) |
| Policy payload | `kind`, `version`, `signer`, `key_epoch`, `device_id`, `issued_at`, `expires_at`, `policy` |
| Approval payload | `kind`, `version`, `signer`, `key_epoch`, `device_id`, `issued_at`, `expires_at`, `revision`, `approved`, `complete`, `policy_revision`, `signed_policy`, `mappings` |
| Policy | `schemaVersion`, `deviceId`, `revision`, `profiles` |
| Profile | `id`, `revision`, `name`, `layout`, `dailyMinutes`, `paused`, `allowedApps`, `allowedHosts` |
| Mapping | `uid`, `profile_id`, `profile_revision` |

The policy kind is `omanest.policy`, approval kind is
`omanest.parent-approvals`; both versions are exactly integer `1`. The signed
`kind` and `version` distinguish roles and this format from preview JSON.
Signature input is **exactly the UTF-8 bytes of payload**, without a prefix,
prehash or reserialization. Each signature is checked against its role's configured
key, never a key named or supplied by the input. The verified payload is then
parsed directly into closed structs and reserialized for exact byte comparison.
There is no intermediate JSON map that could erase duplicate keys. The outer
envelope must also match its canonical serialization.

Device identity, signer and epoch must exactly match configuration. Both signed
windows require `0 < issued_at <= now < expires_at` (UTC Unix seconds). There is no
clock skew allowance. Missing/unknown time, explicitly suspect time, zero time,
future issuance, invalid windows and expiration deny. `ClockAssessment::Known`
is a caller assertion requiring future protected time handling; this library
does not detect clock rollback or read the host clock itself.

The nested policy retains schema 1 structural validation; signed envelope version
1 is distinct from that schema. Device/policy/profile revisions must be positive.
Approval revision must be positive; `approved` and `complete` must both be true.
`signed_policy` must equal the envelope's **entire** signed policy: exact payload
and signature, including signer, epoch, device, lifetime and policy contents.
`policy_revision` must also match. Matching revision numbers alone are insufficient.

The complete mapping set must be a bijection over all policy profiles: one unique
nonzero UID per unique profile, with exact profile revision equality. UID
`4294967295` is rejected as Linux's invalid UID sentinel. Empty, partial,
duplicate, foreign and stale/mismatched sets deny in their entirety, including
an invalid mapping for the other fictional account. A numeric UID is **not** an
authenticated account incarnation; the library does not select or authorize it.

Only after all checks does the library return immutable `VerifiedStructure`,
retaining exact input bytes and both configured public-key provenance pins.
It has no public constructor/deserializer and cannot convert into `Trusted*`.
Its `access_granted()` is always false. Inspection exposes the policy, mapping
count, exact bytes and authority pins, with no selection or enforcement method.

## Rollback/restore remains blocked

There is **no independently protected monotonic freshness anchor** in the verifier alone.
Do not treat success as offline authorization, a new trusted baseline or proof of
the latest revision/revocation. Within a valid time window, a whole co-restored
old policy and approval snapshot can still have valid signatures. The test
`co_restored_valid_old_signed_snapshot_still_has_no_access_without_independent_anchor`
explicitly verifies this on the same verifier and a newly constructed verifier
after inspecting a newer snapshot. Both old and new structures return
`ProtectedFreshnessAnchorAndLocalAccountRequired`; neither grants access.

An included revoked approval is rejected, but signatures cannot reveal a later
revocation omitted by a restore. Before any trusted result/offline use, a future
service needs an independent protected monotonic anchor for policy, retained
profile and approval history, exact bytes/provenance and revocations, including
restart/restore and atomic update handling. A sidecar restored with the policy,
unsigned revision number, in-memory maximum or local clock is insufficient.
Protected account incarnation/privilege checks, counters, separate offline parent
recovery and real-login tests remain separate blockers. No physical disposable
Linux target is available; no login/isolation/recovery/uninstall support is claimed.

## Separate local synthetic persistence experiment

The later [freshness-store slice](../freshness-store/README.md) reuses this unchanged
verifier and its exact bytes/provenance in a bounded Linux production inspection
library. Its separate loader checks explicit protected configuration, service identity
and roots; updates take `VerifiedStructure` and reverify it with that configuration
and the current caller time assertion. Fixture seeding remains test-only. There is
no production bootstrap, trusted-time source or `Trusted*` adapter. The verifier-only
rollback test above remains valid and unchanged. Store success is still inspect-only;
co-restoring both roots remains undetectable. The linked contract records the newer
boundary, its unsupported cases and separate evidence. Earlier evidence below is
historical and does not establish this component's production support.

## Reproduce local evidence

```sh
cargo fmt --all --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
PYTHONDONTWRITEBYTECODE=1 python3 tests/service-boundary/test_run.py
PYTHONDONTWRITEBYTECODE=1 python3 tests/service-boundary/run.py \
  --client-source /absolute/path/to/omanest-client-service-240 \
  --report target/authenticated-input-linux-report.json
git diff --check
```

The existing ordinary local Docker harness stages current allowlisted source,
including the new workspace crate. Its build runs the verifier tests alongside
the unchanged probe tests, workspace formatting/clippy and both release builds;
then its original synthetic boundary scenarios run. It retains its local-endpoint
preflight, no host mounts/ports/privileged mode, bounded execution, random project
and project-scoped cleanup checks. No test keys are copied to the runtime image.

Test-first evidence: the fail-closed scaffold ran 13 tests with **11 failures /
2 passes**; implementation then passed all 13. Added encoding and compile-fail
API checks supplement that vertical RED→GREEN. Tests mutate every scalar signed
field recursively (including both siblings and the exact-policy signature pin),
array shapes and each actual signer independently. Signed malformed inputs also
exercise structural checks without relying on signature failure alone.

Observed on 2026-12-29: local Cargo 1.101.0 passed formatting, 59 workspace tests
plus 2 compile-fail doctests, and warning-denied workspace clippy. The verifier
accounts for 14 of those tests and both doctests. All 7 harness safety tests
passed. The local Docker build (Rust 1.100.1) passed verifier/probe tests,
workspace formatting/clippy and release builds; all 13 boundary scenario/cleanup
checks passed, including actual monotonic expiry. Project resource readback was
empty after cleanup. The staged source SHA-256 was
`689e35e067cf7f15c26e357b233a813acacf75a1f5c84f648b656a05e5b2d048`.
Local logs and the Linux JSON report are under `target/authenticated-input-*`;
the report's limits describe the unchanged synthetic probe, which does not use
this verifier. `git diff --check` passed. No real-login or privileged host test,
installation, VM, remote target, commit, push, PR or Fizzy write was performed.
