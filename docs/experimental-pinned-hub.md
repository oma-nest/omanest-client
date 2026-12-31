# Experimental loopback pinned HTTPS — client #237

**Default off; library only; no production onboarding or enforcement.**

This implements the client transport slice of the
[provider's local-pairing-v2 contract](https://github.com/oma-nest/omanest-server/blob/a74c9b650e10050cdefaa9b67a333b26b8585e07/docs/local-pairing-v2.md),
from [draft provider PR #6](https://github.com/oma-nest/omanest-server/pull/6),
SHA `a74c9b650e10050cdefaa9b67a333b26b8585e07`. Contract version 2 does **not**
mean policy schema 2 or an API/wire-format change. The provider executable still
serves its unchanged loopback HTTP preview; it has no HTTPS enrollment listener.
The Rust fixture tests exercise the matching wire contract, not a deployed Hub
or an end-to-end Go/Rust HTTPS integration.

## API and trust inputs

Enable `omanest-api/experimental-pinned-hub` explicitly. The only public addition
is `omanest_api::PinnedHub`, with these blocking methods:

```rust,ignore
PinnedHub::new(port: u16, trusted_der: &[u8], leaf_sha256: &[u8]) -> Result<PinnedHub, Error>
PinnedHub::enroll(&self, invite: &str) -> Result<Credentials, Error>
PinnedHub::policy(&self, token: &str) -> Result<omanest_core::Policy, Error>
```

The constructor performs no network I/O. Call it outside an async runtime, as
required by reqwest's blocking client. Callers must supply all inputs through an
independently authenticated channel **before** enrollment:

- A nonzero port. The only representable origin is `https://127.0.0.1:<port>`;
  there is no URL, host, scheme, path, proxy or fallback parameter. Plain HTTP,
  alternate IPs, DNS names, userinfo and nonloopback origins are unrepresentable.
- Exactly one trusted DER certificate: a root CA or the synthetic self-signed
  server certificate. It is the sole trust anchor; no system/root-bundle discovery.
- Exactly 32 raw bytes containing SHA256 of the **complete leaf certificate DER**.
  Not PEM text, SPKI, the root's hash (unless the root is itself the leaf), a bearer
  digest or a text pin. No pin parser, bundle loader, discovery or TOFU is provided.
  A well-shaped but wrong pin fails the handshake; wrong length fails construction.

The private rustls verifier first calls `WebPkiServerVerifier` for normal chain,
validity and IP-SAN verification, then compares the leaf DER digest. Both TLS 1.2
and 1.3 signature verification methods delegate to that same standard verifier.
Rustls's `dangerous()` custom-verifier hook installs this **additional** check;
there is no acceptance assertion replacing standard verification. The pin is
checked on the connection that carries HTTP, never a preflight/reconnect check.
TLS requires 1.2 or 1.3; early data and session resumption are disabled.

Reqwest uses that preconfigured rustls client with an explicit AWS-LC provider,
HTTP/1.1 only, HTTPS only, no proxy discovery, no redirects and no request retries.
Connection pooling is disabled, so every request performs a fresh verified
handshake and cannot trigger a stale pooled-connection retry. Each request has a
five-second timeout including response reads. Success bodies are capped at 1 MiB.
No client credential is attached to TLS; the device credential remains a bearer.
There is no extra connection, HTTP downgrade, alternate-origin attempt or fallback
client after failure. Enabling the feature adds reqwest/rustls/SHA256 dependencies;
the existing ureq HTTP preview stays unchanged.

`POST /api/enroll` sends only `{"invite":...}` and accepts the existing
`{"deviceId":...,"token":...}` shape, checking both returned credentials.
`GET /api/policy` uses the existing bearer header and schema-1 `Policy` type.
Input secrets retain the preview's 43-character base64url-shaped validation.
There are no query selectors, applied ACKs, parent operations or approval API.
The caller must still perform semantic/device/revision validation with
`Policy::accepts`; a successful fetch does not establish freshness or enforcement.

Errors retain the existing `Error` type: malformed configuration/input/body and
redirects are `Invalid`; 401/403 are `Denied`; connection/TLS failures and 5xx are
`Offline`. Errors contain no credentials or response bodies. There is no automatic
retry even when a failed response might have followed successful redemption: that
case remains ambiguous and requires parent-side revocation/new invitation through
the existing preview procedure. A failed TLS handshake sends no invitation.

## Synthetic verification and RED/GREEN evidence

All listeners bind `127.0.0.1:0`. Certificates and keys are generated in memory,
with short fixture validity windows (two hours for valid fixtures, shifted for
expiry/future denial cases).
IDs, invitation and bearer values are fictional. Fixtures count accepted sockets
and decrypted HTTP bytes without logging request contents. Each listener has one
joined worker, a 30-second overall accept deadline, a two-second absolute connection deadline
covering all TLS reads/writes, and a four-second observation timeout. The proxy subprocess has a 15-second deadline
and is killed/reaped if exceeded. No process-global environment mutation occurs.

The first two tests were written against an explicit unimplemented `PinnedHub`
stub. This command was **RED: 0 passed, 2 failed** (matching enrollment returned
`Offline`; the wrong-pin test timed out waiting for the stub to connect):

```sh
cargo test -p omanest-api --locked --features experimental-pinned-hub --test pinned_hub
```

After implementation and an explicit blocking-mode fix for accepted fixture
sockets on macOS, the same tests were **GREEN: 2 passed**. Additional boundary
cases were then added and passed; they are not claimed as prior vulnerability
REDs. The suite checks:

- Matching trust/pin enrollment, schema-1 bearer policy and invitation replay denial.
- Wrong pin, untrusted certificate, incorrect IP SAN, DNS-only `localhost` SAN,
  expired and not-yet-valid certificate: no decrypted HTTP bytes for enrollment
  or policy, then successful redemption of the same unused invitation after
  correcting inputs/certificate on the same listener.
- CA-signed leaf success; a root-DER hash cannot substitute for the leaf pin.
- Invalid real handshake signatures under TLS 1.2 and TLS 1.3: no HTTP; the same
  invitation succeeds once the server uses the correct signing key.
- One connection per operation; a changed certificate on a later policy
  connection denies before any token-bearing HTTP, and restoring it works.
- 301/302/303/307/308 to another trusted TLS port, plaintext HTTP, `localhost`,
  another same-origin path and a relative path: no follow/replay; alternate
  listeners get zero connections. Both enrollment and policy are tested.
- Uppercase/lowercase HTTP/HTTPS/ALL proxy variables with empty NO_PROXY in a
  separate process: direct enrollment/policy still work and denial remains closed;
  the proxy listener receives zero connections.
- Invalid pin lengths, empty/malformed trust, port zero and invalid secrets before
  any connection; disconnects/5xx without retries; auth/status/malformed credential
  handling and the response size cap.

Local validation on macOS with Rust 1.101.0: all six commands below passed.
The feature suite passed all 12 test entries, including its proxy subprocess
entry point. The response-cap case was additionally strengthened and rerun:
valid credential JSON at exactly 1 MiB succeeds, while oversized valid JSON denies.
Feature commands include the entire workspace.

```sh
cargo fmt --all --check
cargo test --workspace --locked
cargo test --workspace --locked --features omanest-api/experimental-pinned-hub
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --locked --features omanest-api/experimental-pinned-hub -- -D warnings
git diff --check
```

CI is configured to run default **and feature-enabled** workspace tests and clippy;
passing default-only tests would not exercise this API. CI execution itself is
not claimed by local results; Linux-specific checks were not executed on this
macOS host. No privilege, VM, LAN publication or deployment is
needed or performed by these tests.

## Exact absent capabilities and production blockers

- No trusted bundle delivery, authenticated installer/update channel, trust
  bootstrap, certificate rotation or pin replacement protocol.
- **No parent phrase approval or human identity confirmation flow.**
- **No device key generation/provisioning or device certificate issuance;** the
  existing device credential remains a bearer token, not mTLS or key possession.
- **No active Hub HTTPS listener, production HTTPS configuration, real certificate,
  LAN publication or proxy deployment support.**
- **No rollback authority, external freshness anchor or recovery design.** Whole
  database restores can resurrect earlier invitations, tokens, sessions, policy
  revisions and approvals. TLS does not repair that inherited blocker.
- No trusted time source beyond the host clock, certificate revocation service,
  protected trust configuration storage or service-owned persistence is supplied.
- No cancellation guarantee for an already-authorized in-flight read, recall of
  downloaded data, client enforcement or rollback-proof offline policy.

`Hub::new(port)`, production agent/CLI enrollment, state schema and wire schema
remain unchanged. No service installation, local account identity or privilege
boundary, restrictions, counters, offline expiry, parent recovery or uninstall
support is established. The shared-computer VM plan has not been run for this
slice. Production #237 onboarding remains incomplete.
