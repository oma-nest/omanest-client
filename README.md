# OmaNest Client

[Full OmaNest plan](PLAN.md) · Release 1 scope, architecture, rollout and acceptance tests.

A Rust command-line preview for testing [OmaNest Hub](https://github.com/oma-nest/omanest-server) on the **same Linux machine**. Enroll once, download a computer's assigned profiles, then watch changes without modifying the desktop.

**No restrictions are enforced.** This is not an installed system service. It does not create accounts, track usage, filter apps or websites, lock sessions, start at boot or call `/api/ack`. The dashboard should continue to show **Pending**. Downloading a policy is not proof that it was applied.

## Try it locally

Use a trusted development host with Rust and Cargo (tested on Linux with Rust 1.100.1) and a running Hub preview. Use fictional profiles. Do not run as root. From this checkout:

```sh
cargo build --locked
./target/debug/omanest doctor
```

1. In the Hub at `http://127.0.0.1:8787`, create two test profiles and assign them to one test computer. Choose **Create invitation** for that computer.
2. Run `./target/debug/omanest enroll`. Paste the **one-time invitation**, not the parent key, at the hidden prompt. Do not pass it on the command line. The command also accepts one line on standard input. For a different local port, use `enroll --port 18787` instead.
3. Start `./target/debug/omanest watch 5`. In the dashboard, pause one profile or edit its daily allowance. After the watcher prints a new revision, run `./target/debug/omanest profiles` in a second terminal. Check that the other profile is unchanged.
4. Press Ctrl+C to stop polling. To disconnect, revoke the test computer in the Hub, then run `./target/debug/omanest sync` once. The expected access-denied response removes the local enrollment and snapshot. A new invitation is required to pair again.

| Command | Behavior |
| --- | --- |
| `enroll [--port PORT]` | Exchange the invitation for the device credential, save it and fetch the first snapshot. Refuse to overwrite an existing enrollment. |
| `status` | Show local enrollment, cached device revision, profile count and age of the last successful sync. No network check. |
| `profiles` | Show cached names, layouts, requested pause state, minutes and allowed apps/sites. Treat output as private. |
| `account-preview` | Fetch policy and complete UID approvals online; print only the effective UID’s selected profile/rules with **PREVIEW NOT ENFORCED**. No identity arguments or offline fallback. |
| `sync` | Fetch once. Exit unsuccessfully on a rejected policy, connectivity failure, access denial or storage error. |
| `sync-website-mode` | Opt in once to the #238 `website-mode-v1` envelope. Require explicit `approved-only` semantics; reject incompatible or legacy responses without fallback. |
| `watch [SECONDS]` | Poll immediately, then every 15 seconds by default (1–3600). Back off on connectivity and policy errors. Stop on local errors or denied access. |
| `doctor` | Check local state access and `/healthz` on the saved port, or 8787 before enrollment. This does not authenticate the device. |
| `version` | Print the build version. |

## Boundaries and recovery

- The client contacts only `127.0.0.1` over HTTP. Proxy discovery and redirects are disabled. The local service is **not authenticated**: do not use an untrusted machine, expose the port, or point it at another service. HTTPS and per-device certificates are future work.
- The device token and snapshot are stored together in plaintext in `state.json` under `$XDG_STATE_HOME/omanest` (default `~/.local/state/omanest`). Use `OMANEST_STATE_DIR` for a dedicated, trusted, absolute path. The directory and file must belong to the current user and be private (normally `0700` and `0600`). Never share, commit or copy this file between clients. This does not protect against the same user or an administrator.
- A writer locks the state directory and replaces the file atomically. The client checks the device ID, schema, assignments, app and hostname formats, limits, and device and retained-profile revisions. Responses over 1 MiB are rejected. Older or conflicting snapshots do not replace the cache.
- During outages, `status` and `profiles` still work. Revocation is observable only on the next authenticated request. A policy response of 401 or 403 clears the cache and device credential. If initial sync failed after enrollment, retry `sync`; if the Hub paired but the credential was lost, revoke there and issue a fresh invitation.

## Development

The workspace separates `omanest-core` (policy validation and an isolated account-binding model), `omanest-api` (local HTTP), `omanest-agent` (storage and sync) and `omanest-cli` (commands and foreground polling). The separate `omanest-boundary-probe` executable is exclusively a synthetic Linux container test; it is not part of enrollment or the desktop client.

### Fizzy #249 — Arch recipe and read-only package preflight

The [pinned preview recipe and offline CLI](packaging/arch/README.md) inspect real
package bytes without extracting them and emit blocked install, upgrade, rollback
and uninstall plans. No signature authority, parent authorization or privileged
executor is supplied. Local tests use fictional archives and staging files; actual
Arch builds, installation and the VM lifecycle matrix remain **UNRUN**.

The [candidate workflow source](.github/workflows/client-candidate.yml) builds an
**unsigned, nonrelease Linux x86_64 CLI** after a push to `main`, including a merge.
It checks the pushed SHA, runs focused Python tests and Rust checks, and retains
only the binary and an adjacent JSON manifest as a seven-day Actions artifact.
It does not build an Arch package or installer, sign, tag, publish a GitHub Release
or deploy. The [PR job](.github/workflows/ci.yml) runs 28 focused Arch recipe,
preflight and candidate tests with Python 3.14.11 and full history for the pinned
source test. Both workflows explicitly run the eight candidate regression checks;
the main-only workflow calls the [fixed-scope generator](packaging/arch/candidate_manifest.py).
These workflow changes have **local source validation only; hosted execution is
UNRUN**. See the [exact evidence and limits](tests/arch-installer/README.md).

Client candidate identity is `0.1.0-preview.<run>.<attempt>-<12-character-sha>` in
the filenames and manifest, which also records the full source SHA, toolchain and
binary SHA256. Cargo and `omanest version` retain `0.1.0`; keep the adjacent
manifest to identify a candidate. Client and server versions advance separately;
neither is the shared wire-contract version. Policy `schemaVersion: 1` and the
opt-in website envelope's `wireVersion: 1` are unchanged. Artifact metadata is
unsigned build information, not trusted release or installation authority.

### Fizzy #246 — offline distribution feasibility

The [local feasibility assessment](docs/offline-distribution-feasibility.md)
audits dependencies and CI, proposes an isolated Arch x86_64 build boundary, and
records 47 passing synthetic plan tests. Signature authority, parent approval,
protected state and trusted time remain caller assumptions. Arch builds,
packaging, installation, rollback, recovery and uninstall remain **UNRUN**.

### Fizzy #244 — synthetic child desktop preview

The [local-file Guided/Standard preview](tests/child-ui/README.md) displays
fictional time, restrictions and request states. Focused Node tests exercise an
immutable fixture decision; no real service, enforcement, approval or Omarchy
integration is supplied. Independent read-only local-file headless Chromium review
reported Guided and Standard at 320, 640, 768 and 1280 CSS pixels without horizontal
overflow; skip-link focus and loading/error worked; request status updated; close/reopen focus worked, with no
remote requests or page errors. Separately, earlier parent-captured Guided
screenshots at 1280×1800 and 500×1500 showed timer, restriction and offline status.
The old requested 390×1500 Chrome CLI capture cropped a minimum 500 CSS-pixel
viewport and is **not proof at 390**; that separate crop is superseded by the new
CDP 390 captures linked below. The independent review remains separate evidence.

Review images for #244 / PR #14 — **synthetic local-file preview, not real
Omarchy/enforcement**:

- [Guided desktop (1280×1405 PNG)](tests/child-ui/screenshots/synthetic-guided-desktop.png) — synthetic local-file preview, not real Omarchy/enforcement.
- [Standard desktop (1280×1453 PNG)](tests/child-ui/screenshots/synthetic-standard-desktop.png) — synthetic local-file preview, not real Omarchy/enforcement.
- [Guided mobile (390×2061 PNG)](tests/child-ui/screenshots/synthetic-guided-mobile-390.png) — synthetic local-file preview, not real Omarchy/enforcement.
- [Standard mobile (390×2002 PNG)](tests/child-ui/screenshots/synthetic-standard-mobile-390.png) — synthetic local-file preview, not real Omarchy/enforcement.

The supplied browser captures used CDP Emulation at 1280 and 390 CSS-pixel widths,
with `document.documentElement.scrollWidth == window.innerWidth` in each and
`captureBeyondViewport` for full-page PNGs. They show the default offline scenario
and fixture-only text; timers vary between `04:29` and `04:30` as the illustrative
clock ticks. This is bounded evidence at the stated widths, not arbitrary-width
or browser certification. Screen readers, real Omarchy, service survival and
unsaved-work expiry preservation remain **UNRUN**. See the linked preview notes
for the separate evidence and limitations.

### Fizzy #243 — local website restriction feasibility

The [synthetic website tests](tests/website-restriction/README.md) classify
fictional hosts and supplied redirect chains per device, account and profile.
Paired assertions compare managed denial with zero evaluator calls for
fixture-selected alternate browser and webview routes; no real browser bypass
was observed. The `.example`-only grammar, 16-rule cap,
`Exact`/`HostAndDescendants` and `BlockedSites` are test-only and neither describe
nor validate #238 schema-1 `allowedHosts` (up to 100 host entries, no matching
implementation or blocked-sites adapter).
**Strict website coverage remains NO-GO.** No browser, DNS or network enforcement
is implemented. The #238 approved-only preview is unchanged.

### Fizzy #242: local application-restriction counterexamples

The [executable feasibility repro](tests/app-restriction/README.md) demonstrates
direct native execution, synthetic file-handler/open-with dispatch, launches from
an allowed native app, shell/interpreter execution and alternate path/replacement
bypasses of launcher-only filtering. It uses disposable fictional programs and
does not change the client or desktop. **Strict app-only access remains NO-GO.**
The assessment defines a narrow future catalog identity, required service/kernel
boundaries and unverified Omarchy/VM gates; no real app is certified or restricted.

### Fizzy #241: local synthetic time-accounting model

The [test-only accounting model](tests/time-accounting/README.md) exercises active,
unlocked elapsed time, inactive exclusions, journal reopen, duplicate events,
per-profile/per-device daily counters, household midnight and DST, and persistent
clock-suspect blocking with synthetic recovery. It is compiled only for agent unit
tests and uses disposable files; caller timestamps, recovery enums and its separate
test witness establish no real authority or protected storage. Unknown active crash
tails conservatively exhaust affected daily budgets without inventing usage totals.
Initial creation requires an independently retained, one-use synthetic bootstrap
decision; missing journals never justify a fresh allowance on their own. Co-restored
journal/witness bytes can still expose old allowance after a new epoch, equal forged
timestamps evade clock checks, and forged recovery enums clear suspicion. Tests
demonstrate these unsolved limits; the bootstrap input itself is not protected.
There is no OS integration, enforcement, access grant or applied ACK. The HTTP
preview, CLI/state format, verified-policy and account-binding APIs are unchanged.

### Fizzy #238: opt-in website-mode wire preview

After ordinary enrollment, `omanest sync-website-mode` requests exactly
`GET /api/policy?format=website-mode-v1`. `Hub::policy_website_mode` strictly decodes
`{"wireVersion":1,"websiteMode":"approved-only","policy":{...}}`; the agent
then validates the schema-1 policy against the enrolled device and cached
device/profile revisions before replacing the snapshot. Unknown/missing versions
or modes, duplicate/unknown envelope fields, wrong devices, stale/conflicting
rules and a plain legacy response are rejected. There is no silent downgrade or
second fetch. Auth denial clears enrollment and cache as in default sync; other
failures preserve them. The 1 MiB limit, loopback authority, disabled proxies and
redirects, five-second HTTP timeout and single-writer storage remain in use.

This is the smallest missing policy field: it explicitly names the approved-only
meaning of existing `allowedHosts`. Each entry is a lowercase hostname; an empty
list has zero approved entries. The mode does not turn the list into a blocklist
or grant unrestricted browsing. Host/subdomain matching, redirects and browser
restrictions are not implemented here. Layouts, allowances, app lists and pause
remain requested rules, not enforced permissions.

`wireVersion` versions the envelope; `policy.schemaVersion` stays 1, independently
of device/profile edit revisions. Only the validated policy body is saved in the
existing state shape. Opening an old cache does not rewrite it. The mode is an
invariant of this wire version, not a new stored field or persistent enrollment
option. Default enrollment, `sync`, `watch` and `account-preview` retain their
legacy endpoints. Every opt-in invocation requires the versioned response.

The shared design fixture, signed verifier/fixtures, account-binding types and
service probes are unchanged. Blocked-sites mode, schedules and grants remain
missing. A future mode changing rule meaning requires explicit policy/cache
migration and legacy-client compatibility decisions. This unsigned HTTP preview
adds no authenticated delivery, protected rollback resistance, trusted account
binding, applied ACK, access grant or enforcement.

Verification uses two distinct layers:

- `cargo test -p omanest-agent --locked website_mode -- --nocapture` tests the
  opt-in path with bounded synthetic loopback HTTP responses, including malformed
  envelopes, wrong-device and stale/conflict rejection, byte-preserved state on
  rejection, empty lists, default-sync compatibility and denial cleanup.
- The companion Hub's `TestWebsiteModeClientIntegration` uses its actual handler
  and this worktree's built CLI, with fictional profiles, an ephemeral loopback
  listener and disposable storage. Build with `cargo build -p omanest-cli --locked`,
  then in the Hub worktree run
  `OMANEST_238_CLIENT_BIN=/absolute/path/to/omanest-client-238/target/debug/omanest go test -race ./... -run TestWebsiteMode -count=1 -timeout=90s -v`.
  It checks legacy enrollment, opt-in fetching, latest-state convergence after two
  edits, sibling isolation, empty lists, repeat reads, revocation and absence of
  ACK/fallback. It is skipped when the explicit binary path is absent.

Local RED→GREEN on 2026-12-31: the focused client test failed for the missing
opt-in method, and the actual-Hub integration failed for the missing command;
both then passed. These checks establish desired-rule download/cache behavior
only. No Docker/VM deployment, privileged host action or enforcement was tested.

### Fizzy #237: experimental pinned HTTPS API

The default-off `omanest-api/experimental-pinned-hub` feature exposes a separate
[`PinnedHub` Rust API](docs/experimental-pinned-hub.md) for enrollment and policy
at a fixed loopback HTTPS origin. It requires independently supplied trust DER
and an exact leaf-DER SHA256 pin. Standard TLS verification precedes the pin
inside the same handshake, before invitation or token HTTP bytes. Real synthetic
TLS tests cover acceptance and denial; CI runs both default and feature checks.

This is a library experiment compatible with provider trust contract v2, not a
production enrollment switch. `Hub::new(port)`, CLI/agent state and schema 1 are
unchanged. The Hub still serves its HTTP preview. Trusted bootstrap, parent
phrase approval, device key/certificate issuance, production HTTPS and rollback
authority remain absent. See the contract for exact evidence and limitations.

### Fizzy #240: test-only service boundary

[The service-boundary probe](tests/service-boundary/README.md) runs a Rust service in its own ordinary local Docker container and a separate unprivileged client. The service owns private synthetic fixtures and account-generation configuration; the UI mounts the protected Unix socket directory and disposable account database read-only. It checks `SO_PEERCRED`, `SO_PEERGROUPS`, a kernel peer pidfd and process privilege state. Root, unknown or unexpected-group callers and invalid mappings deny selection. Synthetic approvals pin a live process incarnation, not just a reusable numeric UID.

Volatile generation and policy history advance together only after complete validation, before writing a selection response. Rejected fixtures do not consume a generation: a corrected fixture at that generation can be accepted without restart. Rollback and changed bytes at a previously accepted generation still deny. These memory-only checks do not establish authentic provenance or durable freshness.

Two fixed workers reserve one in-flight request for each kernel-authenticated synthetic UID. A stalled UID 1001 request no longer occupies UID 1002's worker; excess requests fail closed without waiting in an application queue. History checks and updates share a mutex, outside request reads and socket writes; final protected-input rereads occur under that mutex. This is bounded isolation from a stalled reader, not a general starvation guarantee: same-UID callers can deny each other, and connection floods, kernel scheduling and protected-file I/O remain limitations.

This is **TEST ONLY — NOT ENFORCED**. A fixture is not authentic policy or parent authority. The two-minute probe returns a selected profile for inspection with `access_granted:false` and `applied:false`; it never grants access or sends an ACK. It does not construct `Trusted*` wrappers, consume the HTTP preview/cache, install a service or implement login integration, restrictions, durable anti-rollback or parent recovery. Run only through the documented local Docker harness, which builds the current worktree bytes and verifies project-scoped cleanup.

### Fizzy #240: separate test-only host component

[`omanest-host-probe-240`](tests/service-boundary/HOST-MODE.md) is a separate
foreground host service/client experiment for two fixed fictional OS accounts.
Its narrow `0555` root and `files systemd` / `[SUCCESS=merge] systemd` NSS
contract uses fixed project paths, descriptor checks, targeted source inspection
and strict live process pins. Local home aliases and unresolved homes deny;
unqueried systemd homes remain unknown, not enumerated. Existing Docker runtime
behavior and its source allowlist remain unchanged. Unprivileged Linux container
tests exercise kernel API checks and denials; they do not provision accounts. Every selection still has `access_granted:false` and
`applied:false`; no `Trusted*` promotion, actual login or enforcement is supplied.
Provisioning, a confined-process launcher, VM execution and physical-host use
remain separate reviewed work, not actions performed by this component.

The [test-only lifecycle model](tests/service-boundary/HOST-LIFECYCLE.md) exercises
a synchronized temporary-file journal, fault cuts and conservative recovery for
exactly two synthetic accounts. It is compiled only into tests; no root helper or
host setup/cleanup command exists. Complete systemd vacancy, mutation fencing and
real creation receipts remain explicit provisioning blockers.

The separate [disposable VM launcher](tests/host-vm/README.md#reported-target-proof-after-package-fix-2026-12-30)
has a parent-reported `verify --test-only` pass at initial launcher revision
`25cd248` (not rerun at `4c19606`), followed by preparation, the KVM probe and
UEFI boot with guest SSH at `4c19606` with unchanged base pins. Verification and
the probe/boot `stage_base` rehashes established the base hash; independent
read-only follow-up confirmed cleanup, receipt binding and base size, without
rehashing the base. Its result is `uefi_ssh_proven_lifecycle_unverified`, with
`lifecycle_supported:false`. This establishes no real account protection, root
helper, reboot persistence/recovery, offline expiry, parent recovery or uninstall
support.

### Fizzy #240: authenticated-input verifier

The separate [`omanest-input-verifier` contract and tests](tests/authenticated-input/README.md) verify a versioned canonical policy and complete parent-approval envelope using Ed25519 and two independent public-key authorities supplied by protected-service configuration. Approval pins the exact signed policy bytes and signature, with exact device/policy/profile revisions, signer/key epochs and explicit expiry. Runtime code only verifies; deterministic fictional signing fixtures exist only in tests. The verifier is disconnected from Hub HTTP, the user cache, probe IPC and the existing `Trusted*` types.

Success returns **verified structure only, NO ACCESS GRANT**. The verifier alone supplies no protected configuration loader, trusted time source or independent monotonic freshness anchor. The bounded Linux inspection component below adds protected file loading and an externally provisioned independent head; it still supplies no trusted clock. A valid co-restored old snapshot remains an explicit rollback/restore blocker, even while both signatures are unexpired. Real login, account incarnation, durable counters, offline recovery and uninstall remain unverified; no disposable physical Linux target is available. Validation is source plus ordinary local Docker only.

### Fizzy #240: bounded Linux freshness inspection

The [freshness-store contract and evidence](tests/freshness-store/README.md) describe
`omanest_input_verifier::service::InspectionStore`, a Linux-only production library
component reusing the tested journal core. It loads explicit protected configuration,
requires a root service process and separate nonnested root-owned roots, and refuses
missing/corrupt heads, unsafe paths, mount aliases and unsupported configurations.
No installed service, production bootstrap, implicit head creation, network endpoint,
application access decision or `Trusted*` adapter is supplied.

`inspect` requires a current independent head and a protected caller time assertion;
`update` additionally requires verified structure and an exact expected CAS token.
Signatures, pins and expiry are checked again. Every returned structure still has
`access_granted=false`. A caller assertion is **not a trusted clock**. Independent
restore policy is an external precondition; privileged whole-host restore, root
compromise and rollback of both roots remain outside the model. Fictional seeding
and fault injection stay test-only. This is not production account/login, offline
authorization, counters, parent recovery or uninstall support.

### Fizzy #240: bounded local-account inspection

The [local-account contract](tests/service-boundary/ACCOUNT-IDENTITY.md) extends only
the test-only Linux probe. Kernel socket credentials, pidfds, bounded procfs
credential/session facts and protected local passwd/group records must match
service-owned account pins and an explicit external account-generation registry.
Root, unexpected active or configured groups, missing/reused/mismatched accounts,
stale generations, revoked records and unsafe configuration deny synthetic selection.
The process fixture must also pin that same generation. Inputs are reread each call;
service restart does not bypass a currently revoked or mismatched registry.

Passwd and procfs cannot prove account incarnation after identical deletion and
recreation. An external protected lifecycle authority must invalidate old process
pins and advance a never-reused generation; none is implemented here. The fictional
Docker helper only exercises this contract. Its `non_admin` assertion also requires
an external assessment of privileges beyond group membership. Docker user identities
and process/audit session IDs are **not Omarchy login sessions**.

The signed approval v1 format contains only a UID and profile/revision mapping, so
there is no provable signed account-generation binding. The verifier and
`InspectionStore` remain disconnected: every response explicitly denies that binding,
reports `independent_head_inspected:false`, `access_granted:false` and `applied:false`.
No `Trusted*`, applied ACK, login grant or policy enforcement is introduced. Trusted
time, configuration deployment, whole-root rollback and parent recovery stay out of
scope. The actual two-minute networkless test covers probe expiry only.

### Fizzy #240: trusted model and separate online preview

`omanest_core::account_binding` remains an isolated pure model for a future service. Its trust-bearing types have private fields, no production constructors and no deserializers. Synthetic unit tests assert trusted inputs; they do not establish real account or parent authority. The model rejects missing inputs, duplicate UID/profile mappings, foreign devices/profiles, mismatched revisions, malformed policy, root, admin accounts and unknown privilege status. Its original RED→GREEN evidence was 11 failures / 1 pass, then 12 passes. **This trusted resolver remains disconnected from HTTP, storage and the CLI.**

The distinct `omanest account-preview` command consumes the sibling, uncommitted Hub #240 preview API. It reads the kernel effective UID with `geteuid`, rejects root, loads the existing private enrollment and makes fresh device-bearer requests to `/api/policy` and `/api/uid-approvals` through the existing fixed `127.0.0.1` HTTP transport. It takes no UID, username or identity environment override. The Hub requires a local parent claim, current device enrollment and CLI-approved asserted mappings; see its exact `bindings-approve` contract.

The preview validates both device IDs, schema, policy against the existing cached-policy baseline, exact device/profile revision pins and the **entire** approval set before selecting one profile. Missing, false/revoked, empty, duplicate, foreign and stale/mismatched assignments fail closed, including invalid mappings for another UID. The selected profile retains its requested pause state and rules. Every call requires both online responses. The preview never uses an offline approval cache, saves approvals, changes the existing state snapshot, modifies OS settings or sends an applied-policy ACK. Schema 1 and the existing commands remain unchanged; `profiles` can still show cached rules offline and `sync` retains its existing revocation cleanup behavior.

**PREVIEW NOT ENFORCED.** This is unprivileged display selection, not a protected service or access grant. User-owned state and unsigned, server-unauthenticated loopback HTTP do not supply trusted provenance. The two responses can race: mismatched pins deny selection, but matching responses do **not** prove a linearizable decision or cancel an overlapping revocation. Approval revisions are validated as positive bounded numbers, not used as a protected freshness anchor. A replay or whole-Hub-database restore can roll back policy, mappings and revocations together. Preview reads do not advance the saved policy baseline. No durable anti-rollback, non-admin checks, UID-reuse protection, session isolation, enforcement, counters, offline expiry or parent recovery is claimed.

Still required for the trusted service: an OS-authenticated account/session source with current privilege checks; protected current parent approvals; authentic policy delivery; protected service-owned persistent policy/counters and a separately recoverable parent route. The preview deliberately supplies none of these trust-bearing inputs.

### Reproduce the Docker-only preview

Use ordinary local Docker containers and fictional data. The runner builds **the explicit current source paths, including uncommitted bytes**, rather than Git HEAD or a prebuilt Hub. It stages allowlisted source into temporary contexts, reports SHA-256 source fingerprints, creates a random project and cleans only that project's containers, volumes, network and image tags. It has a 900-second overall build/scenario budget, per-command timeouts and bounded cleanup.

Replace the example source paths below with absolute paths to your client and Hub #240 checkouts.

```sh
cargo fmt --all --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
git diff --check
python3 tests/account-preview/run.py \
  --client-source /absolute/path/to/omanest-client-240 \
  --hub-source /absolute/path/to/omanest-server-240 \
  --report target/account-preview-report.json
```

The harness uses a Hub and two synthetic desktop containers on an internal network, without host ports, host bind mounts, Docker socket mounts, privileged mode or added capabilities. Runtime filesystems are read-only except disposable state volumes. A fixed, container-local `127.0.0.1:8787` relay forwards to the isolated Hub. Fictional accounts 1001/1002 exist only in the image. To test one enrolled device from both private user directories, the harness copies **only its synthetic enrollment** between those directories over stdin; this is test plumbing, not a supported multi-user credential provisioning design. No host accounts or household services are used. Dependency/image downloads may occur during builds; runtime networking is internal.

See [the runner notes](tests/account-preview/README.md) for checks, evidence and limits. Existing `tests/hub_smoke.py` remains the older Stage 0 test; it was not substituted for this account-preview integration.

## License

[MIT](LICENSE) © 2026 OmaNest contributors.
