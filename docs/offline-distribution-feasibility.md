# Fizzy #246 — local offline-distribution feasibility

**Synthetic validation is implemented; distribution support remains unproven.**
No Arch build, package, installer, signature, key, enrollment, upgrade, rollback,
recovery or uninstall was produced or executed for this work. This is a local,
uncommitted MIT-licensed assessment and executable test model, not a release or
production security claim. No supported host/client matrix is established.

## Baseline and current-state audit

The initial clean client checkout was
[`c937d8b1c7547e814887df2b74178f909aa2423b`](https://github.com/oma-nest/omanest-client/tree/c937d8b1c7547e814887df2b74178f909aa2423b),
on `feat/isolated-installer-feasibility-246`. Read-only local references were:

- [Hub PLAN §3: installation and enrollment](https://github.com/oma-nest/omanest-server/blob/c7fde48de973be7e8b14b01de1799b49df5502dc/PLAN.md#3-installation-and-enrollment),
  [§7: privacy, security and recovery](https://github.com/oma-nest/omanest-server/blob/c7fde48de973be7e8b14b01de1799b49df5502dc/PLAN.md#7-privacy-security-and-recovery),
  and [§8: release gates](https://github.com/oma-nest/omanest-server/blob/c7fde48de973be7e8b14b01de1799b49df5502dc/PLAN.md#8-delivery-plan-and-acceptance-criteria).
- [Shared-computer acceptance plan](https://github.com/oma-nest/omanest/blob/04b42c28ed79b6de287a714f7a01dcef0f7ce265/docs/shared-computer.md).
- Client [README](https://github.com/oma-nest/omanest-client/blob/c937d8b1c7547e814887df2b74178f909aa2423b/README.md),
  [CI](https://github.com/oma-nest/omanest-client/blob/c937d8b1c7547e814887df2b74178f909aa2423b/.github/workflows/ci.yml),
  [host-VM evidence](https://github.com/oma-nest/omanest-client/blob/c937d8b1c7547e814887df2b74178f909aa2423b/tests/host-vm/README.md),
  [pinned HTTPS experiment](https://github.com/oma-nest/omanest-client/blob/c937d8b1c7547e814887df2b74178f909aa2423b/docs/experimental-pinned-hub.md),
  [lifecycle blockers](https://github.com/oma-nest/omanest-client/blob/c937d8b1c7547e814887df2b74178f909aa2423b/tests/service-boundary/HOST-LIFECYCLE.md)
  and [listener exclusions](https://github.com/oma-nest/omanest-client/blob/c937d8b1c7547e814887df2b74178f909aa2423b/tests/child-ui/README.md).

These immutable URLs are citations; no fetching was performed. The client is an
unprivileged loopback HTTP desired-policy preview, not an installed enforcing
service. Experimental pinned HTTPS is a default-off library API, without trusted
production bootstrap, pairing approval, device certificates or rollback authority.
The lifecycle model supplies no root installer: complete account vacancy, mutation
fencing and durable creation receipts remain unresolved. Desktop layouts confer
no permissions; a future system service must stay separate from the interface,
with each child bound to an authenticated non-admin local account.

All eight Cargo manifests and the lockfile were read. Seven workspace crates
(version 0.1.0, MIT, unpublished) are `omanest-core`, `omanest-api`, `omanest-agent`,
`omanest-cli`, `omanest-boundary-probe`, `omanest-host-probe-240` and
`omanest-input-verifier`. Local source/path dependencies are separate from registry
packages and require an independently reviewed source revision. There is no Rust
toolchain pin, PKGBUILD, installer or Arch packaging recipe in this baseline.

`Cargo.lock` format v4 has 192 package records: seven workspace records and 185
checksummed crates.io records. Its SHA256 is
`2ebc225c8b24fccfd6aa248113c6132daabbee3d9e87b6764f9ce4e78f709451`.
All direct external manifest requirements and resolved versions are:

| Dependency | Manifest requirement | Lock version | Scope notes |
| --- | --- | --- | --- |
| serde | `1` | 1.0.230 | Shared; derive enabled |
| serde_json | `1` | 1.0.157 | Shared runtime/test uses |
| tempfile | `3` | 3.27.0 | Shared runtime/test uses |
| rustix | `1` | 1.1.7 | Process/fs features vary; some Linux-only |
| ureq | `3.6` | 3.6.0 | API, default features disabled |
| reqwest | `0.12.24` | 0.12.28 | Optional pinned HTTPS |
| rustls | `0.23` | 0.23.49 | Optional pinned HTTPS |
| sha2 | `0.10`; `=0.10.9` | 0.10.9 | Optional API; exact verifier Linux/test requirement |
| rcgen | `0.14` | 0.14.12 | API dev dependency |
| time | `0.3` | 0.3.55 | API dev dependency |
| libc | `0.2` | 0.2.192 | Host probe and Linux boundary probe |
| rpassword | `7.5` | 7.5.5 | CLI |
| ed25519-dalek | `=2.2.0` | 2.2.0 | Verifier |

Plain requirements above are Cargo compatibility ranges, not exact pins. `=`
requirements constrain exact versions. The lock records a concrete dependency
resolution and registry checksums; `--locked` refuses resolution changes. Neither
lock checksums nor source pins prove trusted release authority, offline availability
or reproducible output. Toolchain, system libraries and build environment also
influence the result.

CI is PR-only on `ubuntu-24.04`. It pins actions/checkout to
`3d3c42e5aac5ba805825da76410c181273ba90b1`, installs floating Rust `stable`, and
uses `--locked` without `--offline`. It runs default and opt-in pinned-HTTPS tests
and Clippy. Integration pins the Hub source to
`3d28f4eb07aabdac86c41d20bf12dfa0498b1646`, builds a local
`omanest-server-hub:latest` image and runs the smoke test. That mutable local tag
is not an immutable builder pin. No package signing, publishing or reproducibility
job exists. CI execution is not claimed by this assessment.

Local inspection reported `uname -srm`: `Darwin 25.6.0 arm64`; Homebrew rustc
`1.101.0 (4fe83d837 2026-12-22)`, host `aarch64-apple-darwin`, LLVM `23.1.8`;
Cargo `1.101.0 (6b5fa4792 2026-12-16)`; Python `3.15.3`. This is native macOS ARM
context, not an Arch x86_64 build or emulation test.

## Proposed isolated build boundary — NOT RUN

Use an independent opt-in worker away from the Hub/dashboard in a disposable,
isolated Arch Linux x86_64 environment, targeting `x86_64-unknown-linux-gnu`.
No family volumes, household credentials, private signing keys, host Docker socket
or privileged host access belong in that worker. Supply reviewed source read-only
and verified offline dependencies; bound CPU, memory, time, disk and disposable
outputs. These are design requirements, not a supplied sandbox or build recipe.

The immutable builder digest/snapshot, Arch package inventory and checksums,
Arch signature trust, and Rust/linker/C toolchain pins are **TO SELECT**. No
invented pins stand in for provenance. Dependency preparation must be a separate,
reviewed step; the actual build runs with networking disabled. Cargo offline mode
alone does not sandbox build scripts or prevent sockets. Audit native build tools,
transitive dependencies and build-script execution as part of that boundary.

Proposed outputs are an **unsigned `.pkg.tar.zst`** and a separate build manifest
listing the exact source commit plus any reviewed patch digest, `Cargo.lock` hash,
Arch snapshot/base digest and package inventory, rustc/Cargo/linker versions,
target triple, selected feature set, build recipe hash, artifact size/SHA256 and
test results. Never put family or enrollment secrets in the package or metadata.
These are proposed outputs only; none were created. Separate signed release
metadata belongs to the future independent approval/signing stage. Production
packaging would also require an explicit file allowlist excluding test-only probes
and must never replace `/usr/share/omarchy`. No recipe or manifest is supplied
that pretends the missing pins have been selected.

Treat package bytes and build metadata as untrusted outputs until independent
release verification. Real SHA256 checks integrity against an expected digest;
authenticated signature authority must separately bind release, target and digest
metadata. Neither mechanism supplies safe key custody. Trust bootstrap, rotation,
revocation and independent anti-rollback authority are unresolved. Keys must never
enter the builder or dashboard; separate release approval and signing are future
work, with none performed here.

Reproducibility requires independently clean repeated builds with controlled
source, dependencies, timestamps, environment, archive construction and toolchain,
followed by byte and metadata comparison. The lockfile alone is not proof. An
Apple Silicon worker running x86_64 emulation needs its own observed compatibility
and resource results. Unsupported builders must offer an independently verified
compatible prebuilt only after that prebuilt exists and is tested.

## Executable synthetic contract

[`model.py`](../tests/offline-distribution/model.py) and
[`test_model.py`](../tests/offline-distribution/test_model.py) require **Python >=3.10**
for evaluated union annotations such as `str | None`. They use only Python's
standard library and in-memory fictional data. Frozen dataclasses are convenience,
not protection. `validate(plan, assumptions)` returns `()` on synthetic acceptance
or a one-element tuple containing a fixed first-failure reason. There is no parser,
I/O, executor, path execution, package extraction or production integration.

Checks run in this order: known action; package target, checksum, supplied signature
evidence and floor; enrollment; lifecycle direction; lifecycle prerequisites.
Uninstall needs no package. Install requires an enrollment bundle and no installed
release; other actions require an installed release. A supplied bundle is checked
for device, exact current generation, `issued_at <= now < expires_at`, and a
non-consumed fictional invitation marker. Validation does not redeem or consume
anything: repeated calls with unchanged assumptions do not establish single use.

Package manifests are separate from expiring bundles. SHA256 is actually computed
using `hashlib` over fictional non-executable bytes and compared with a required
64-character lowercase hexadecimal digest. Signature presence, validity, signer
membership in a supplied trust set, and evidence bound to that artifact digest
are separate checks. There is no signature generation or verification. Metadata
provenance, signature validity and authority, parent approval, protected state and
trusted time all remain caller assumptions. Supplied matching OS/architecture
strings prove no host compatibility. Release integers are synthetic ordering
markers, not Arch version semantics or authenticated release metadata.

All actions require synthetic parent authorization, backup, compatibility, atomic
transaction, offline parent recovery and preservation assertions. Upgrade must
increase the release; rollback must decrease it without crossing the caller's
security floor. Both require retention of verified policy, counters and freshness.
Uninstall additionally requires restoration of prior setup. These booleans prove
no transaction, durable state, file ownership, recovery or authorization. Uninstall
has no removal executor; package fields are irrelevant to that action. Inputs are
trusted typed test fixtures, not arbitrary hostile objects or a complete parser.

The 47 tests cover five positive cases (install, upgrade, explicitly authorized
compatible rollback, preserving uninstall, and bundle renewal reusing identical
package/evidence) and 42 single-risk negative cases, each checking a valid baseline
first. Denials cover target mismatches, digest absence/shape/mismatch/tampering,
signature evidence, stale/future/expired/replayed/foreign enrollment, unsafe version
direction, absent lifecycle prerequisites, state loss, rollback floor/authorization,
uninstall preservation and unknown actions. Passing tests show these conditional
model decisions only. They do not establish all malformed-input behavior or actual
protected state across reboot.

## Enrollment and lifecycle requirements — NOT EXECUTED

Build once, enroll many: reuse a cached signed package, renewing short-lived,
single-use enrollment independently when it expires. USB/offline distribution is
not offline enrollment. Authoritative redemption, protected trusted time and replay
state are still necessary; generating device keys on the device is future work.
Bundles must contain no parent credential or reusable device secret. Invitations
must never appear in logs. This model contains only nonsecret fictional markers.

Independent offline parent recovery, usable without the original Hub, is a
prerequisite. Encrypted backup restoration and credential rotation are untested.
Upgrades and explicitly parent-authorized compatible rollbacks must retain verified
policy, counters, freshness and security-floor state across reboot. Restoring an
old binary or settings backup must not restore stale authority or reset allowances.
A package signature alone cannot authorize rollback or establish compatibility.

Parent-only uninstall must restore prior settings, remove only resources with
proven ownership, and preserve personal files and `/usr/share/omarchy`. Atomic
failure handling and recovery must preserve unsaved work. No filesystem transaction,
backup, service installation, resource ownership proof or removal is supplied.

## Evidence and remaining matrix

| Environment or route | Evidence in this task | Remaining gate |
| --- | --- | --- |
| Native macOS ARM | Synthetic Python checks; local Rust checks below | No Arch/package support |
| Linux x86_64 Arch builder and packages | UNRUN | Pinned toolchain, actual builds, independent verification |
| Fresh/existing Omarchy x86_64 install | UNRUN | Target checks, isolation, install and persistence |
| Apple Silicon x86_64 emulation | UNRUN | Builder/emulator compatibility and resource limits |
| Windows/Linux/macOS distribution hosts | UNRUN | Download/USB workflows and trust bootstrap |
| Hub ARM64/x86_64 images | UNRUN here; separate concern | Independently tested image matrix |
| Real upgrade/rollback/recovery/uninstall | UNRUN | Crash/fault/reboot and independent offline recovery |

Shared-computer A→B→A switching, alternate login, UI closure, reboot/offline expiry,
clock rollback, dedicated-machine behavior, upgrades/OS updates and fault recovery
remain gaps. Stop a future disposable-target trial on isolation or recovery failure.
The earlier #240 parent-reported UEFI/SSH boot proves neither packaging nor lifecycle
support and does not close any of these gates.

## Local verification record

Initial RED is preserved in `target/offline-distribution-246-red.log`: **47 tests,
42 assertion failures, five passes, zero errors, exit 1**, independently observed
before implementation. It used the deliberately accept-all stub. After implementing the
validator, the identical unchanged test suite passed **47 tests, zero failures or
errors, exit 0**, recorded completely in
`target/offline-distribution-246-green.log`. The earlier record described both runs
with `python3 -B -m unittest discover -s tests/offline-distribution -p 'test_*.py' -v`.
That command name does not pin an interpreter or establish that the host default
`python3` can run the model.

Each run redirected stdout and stderr to its separate log and appended
`EXIT_STATUS=<actual status>`. Logs are ignored local evidence under `target/`.
No initial RED evidence was rewritten and no extra tests were added after RED.

The earlier coordinating session reported a separate focused rerun with **47
passed, exit 0**, and `git diff --check` passing. Independent reviewer #246 then
observed the host default `python3` resolve to **3.9.6**: the documented command
failed on import at `str | None` with `TypeError`, before the 47 model tests could
run. The reviewer explicitly selected Python **3.15** and observed **47 passed,
exit 0**. The earlier GREEN log is separate evidence, not a successful run under
that 3.9.6 default.

From the repository root, explicitly select an already available Python >=3.10.
For example, with `python3.15` on `PATH`, use this version preflight and focused
test command in the same shell; stop if selection or the preflight fails:

```sh
OMANEST_TEST_PYTHON="$(command -v python3.15)" &&
"$OMANEST_TEST_PYTHON" -B -c 'import sys; print(sys.version); sys.exit(0 if sys.version_info >= (3, 10) else "Python >=3.10 required")' &&
"$OMANEST_TEST_PYTHON" -B -m unittest discover -s tests/offline-distribution -p 'test_*.py' -v
```

This documentation correction reran that selected-interpreter example with Python
**3.15.3**: **47 passed, exit 0**. In this correction's shell, `python3` also resolved
to 3.15.3; that does not invalidate the reviewer's separate 3.9.6 failure. Rust
checks were not rerun for this documentation-only correction.

The following local checks ran before model implementation on unchanged Rust
sources, all exit 0; these were not rerun during GREEN. Formatting and Clippy passed. Workspace tests
passed **139 tests, eight filtered**, recorded in
`target/offline-distribution-246-workspace.log`. The exact commands were:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --exclude omanest-input-verifier --locked --offline -- \
  --skip preview::tests::online_preview_uses_kernel_euid_bearer_and_both_reads_without_mutating_old_state \
  --skip preview::tests::online_preview_rejects_racing_policy_and_revoked_complete_set \
  --skip preview::tests::online_preview_denies_auth_errors_invalid_json_redirects_and_outages_at_either_read \
  --skip preview::tests::online_preview_never_uses_offline_user_owned_cache_or_missing_enrollment \
  --skip preview::tests::website_mode_sync_preserves_schema_one_and_rejects_incompatible_envelopes \
  --skip preview::tests::website_mode_empty_approved_list_and_legacy_sync_remain_distinct \
  --skip preview::tests::website_mode_denial_cleans_enrollment_and_other_errors_preserve_it \
  --skip tests::refuses_redirects_and_distinguishes_auth_from_outages
```

The eight skips exclude loopback listeners, including the offline-cache fixture.
The additional crate exclusion prevents execution of verifier `src/tests.rs` and
freshness tests that construct `SigningKey` and call `sign()`, honoring the
no-signing constraint. Clippy compiles tests; it does not execute those signing
fixtures. These were default-feature checks only. Opt-in TLS tests generate keys
and bind listeners and were NOT run; Linux-only tests were not exercised.
`--offline` prevents Cargo fetching, not sockets. Unfiltered workspace and feature
tests were not run for this task.

Earlier local GREEN reported `git diff --check` and an in-memory syntax and
whitespace check passing. This correction also passed `git diff --check` and the
check below using the same selected interpreter and version preflight (exit 0).
This compiles Python source without writing bytecode; compilation alone does not
evaluate annotations or prove import compatibility, so the focused tests above
are required too:

```sh
OMANEST_TEST_PYTHON="$(command -v python3.15)" &&
"$OMANEST_TEST_PYTHON" -B -c 'import sys; print(sys.version); sys.exit(0 if sys.version_info >= (3, 10) else "Python >=3.10 required")' &&
"$OMANEST_TEST_PYTHON" -B - <<'PY'
from pathlib import Path
paths = [Path('README.md'), Path('docs/offline-distribution-feasibility.md')]
paths += sorted(Path('tests/offline-distribution').glob('*.py'))
for path in paths:
    text = path.read_text()
    assert text.endswith('\n'), path
    assert all(line == line.rstrip() for line in text.splitlines()), path
    if path.suffix == '.py':
        compile(text, str(path), 'exec')
print('Syntax and whitespace OK')
PY
```

Only the synthetic test directory, this assessment and a small root README pointer
were changed. No production code, manifests, lockfile, workflow or sibling checkout
was changed. No installation, fetching, signing/keys, VM/container/socket access,
listener, privileged command, real family data, external service action, commit,
push, PR or deployment occurred. Release feasibility remains conditional on the
unrun matrix and unresolved authority/recovery boundaries above.
