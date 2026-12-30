# Fizzy #240: bounded local-account inspection

**TEST ONLY — NOT ENFORCED.** This extends the existing service probe, not the
desktop client, signed verifier or production `InspectionStore`. Docker local
users are real kernel UIDs with local passwd entries; they are **not Omarchy
login sessions**. No PAM, logind, desktop login, actual account-incarnation
authority, installation or production enforcement is implemented.

## External lifecycle precondition

Passwd UID/name/home and procfs cannot distinguish deletion and recreation of an
account with identical records. Neither password-file timestamps, process start
ticks, kernel boot ID nor audit session IDs solve this. The probe does not infer
an account generation from any of them.

An external protected account-lifecycle authority would have to:

1. Maintain a current, never-reused account generation, changing it on account
   creation/recreation or changes to UID, name, home, primary group or privilege.
2. Deactivate the registry entry before lifecycle changes; invalidate old process
   pins and quiesce surviving processes before enabling a replacement account.
3. Assess administrator privileges, including direct sudo/polkit or equivalent
   grants, and refuse an unknown assessment. Group checks alone are insufficient.
4. Protect the registry from stale deployment/restore and keep the expected pins
   separate from its current lifecycle record. Updating one does not update the
   other or authorize existing process fixtures.

This authority and its deployment are **not supplied**. Required JSON assertions
are preconditions, not proof that such a lifecycle was followed. The root-only
Docker helper models it with explicitly fictional tokens. It is not an installer
or production provisioner. Never use this helper as an account-incarnation source.
Missing configuration or a missing/false external-generation assertion denies.

`identical_passwd_recreation_is_not_proof_of_account_incarnation` deliberately
shows the limit: identical passwd/proc inputs with an unchanged external token
cannot reveal recreation. An advanced current token rejects the old pins even
with identical account records. Co-restoring pins, registry and process fixtures
is not detected. Whole-root rollback remains outside the model.

## Bounded contract

Fixed `/state/accounts.json` holds expected account pins:

```json
{"version":1,"test_only":true,"accounts":[{"uid":1001,"gid":2400,"name":"fiction-a","home":"/home/fiction-a","generation":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}
```

Fixed `/state/account-generations.json` holds current external lifecycle records:

```json
{"version":1,"external_generation":true,"accounts":[{"pin":{"uid":1001,"gid":2400,"name":"fiction-a","home":"/home/fiction-a","generation":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"active":true,"non_admin":true}]}
```

Both must be root:root `0600`, regular, single-link and at most 64 KiB under
root:root `0700` `/state`. No defaults, environment paths, IPC registration,
automatic generation, cached fallback or service write API exist. Closed serde
structures reject missing, duplicate and unknown fields. Generations are exactly
32 lowercase hex digits, nonzero. They are opaque external tokens, not timestamps
or locally proven monotonic counters.

This test-only scope admits one or two unique pins, only UIDs 1001/1002, primary
GID 2400 named `probe`, lowercase ASCII/digit/hyphen account names of at most 32
bytes and exact `/home/<name>` homes. Every configured pin must have one exact
active, non-admin current record. Every synthetic profile/process mapping must
pin the same generation. The complete configured account set is checked even
when the requesting UID is only one member.

The service reads `/etc/passwd`, `/etc/group` and `/etc/nsswitch.conf` itself,
requiring root:root `0644` files and root:root `0755` `/etc` and `/`. Account files
must be bounded, regular and single-link. Descriptor-relative `openat2` refuses
symlinks and mount crossings below the explicit `/state` and `/etc` roots; those
two roots may be test volumes. FIFOs, hard links, writable files, unsafe parent
modes, missing files and malformed bytes deny. `/etc` here is a disposable named
volume shared read-only with callers, never the host's account database.

Only NSS `passwd: files`, `group: files`, and absent or `files`-only `initgroups`
are supported. External NSS backends deny. Passwd UID/name/GID/home must exactly
match, with unambiguous numeric IDs and names. Every configured group membership
outside GID 2400 denies, including membership absent from the live peer's group
list. The registry's `non_admin` assertion remains necessary for privilege
sources beyond these local group checks.

`SO_PEERCRED`, `SO_PEERGROUPS` and `SO_PEERPIDFD` authenticate the connecting
process. The existing PID/start-ticks/boot pin remains required. Procfs reads are
bounded and require actual procfs; remapped UID/GID namespaces deny. All four
real/effective/saved/filesystem UIDs/GIDs and connection groups must match, all
capability sets must be zero, no-new-privileges and seccomp filtering must be set,
and tracing or multiple threads deny. These tests do not prove a seccomp policy.

The fixture also pins process session ID, audit login UID and audit session ID.
An audit login UID must equal the peer UID or be the explicit unset `u32::MAX`
value typical in Docker. Unset audit fields convey **no authenticated login**.
All mapped peers are checked, retained through pidfds and rechecked before
returning. Account inputs and fixture bytes are reread and compared under the
history mutex before final process/expiry checks. These observations are not an
atomic transaction with Linux account management or a cancellation mechanism for
overlapping revocation. Descriptor transfer, same-UID injection and privileged
writers remain outside this narrow connection-inspection claim.

## Explicit disconnected result

The existing signed approval schema binds UID/profile/revision only. It does not
sign an account-generation token. Matching that UID to the new local record
cannot objectively prove the parent approved this incarnation. No schema change,
signer, signing credential, verifier adapter or `InspectionStore` connection is
added. A previous inspection token would also not prove a head remained current
at a later peer inspection.

Every response reports `signed_binding:false`, `independent_head_inspected:false`
and `binding_denial:"signed_account_generation_and_head_binding_unavailable"`.
Successful **synthetic** selection adds
`identity_inspection:"matched_external_generation"`; denial uses `"denied"`.
Both retain `access_granted:false`, `applied:false` and `test_only:true`.
`Trusted*` is unchanged and disconnected; no applied ACK exists.

The monotonic two-minute window still limits each probe process. Restart resets
that window but reloads current configuration on every request; revoked/mismatched
registry data still denies after restart. This is networkless inspection expiry,
not signed offline authorization, trusted time or durable account history.
Protected clock handling, configuration deployment, external lifecycle/currentness,
whole-root rollback, actual Omarchy account switching, recovery and uninstall are
outside this slice. No production support is claimed.

## Validation

The deny-all account scaffold produced 2 failures / 2 passes; implementing the
contract passed all four initial cases. A separate traced-process regression
failed before the stricter status check. The Linux integration first observed
`unexpected profile selection` with a valid old fixture but absent account
configuration, before adding the Linux account gate. That RED project cleaned up
successfully; no success report was emitted. A preceding scaffolding build was
rejected by formatting and was also cleaned up. A Rust JSON test literal needed
an explicit `u32` suffix during development; it was corrected before GREEN.

The final scenario mutates actual container passwd records, verifies the replacement
UID's name/home through Python's passwd lookup, and exercises missing/reused accounts,
generation mismatch, stale process generations after account-pin refresh, registry
revocation across service restart, unsafe files, inactive admin membership,
unsupported NSS and spoofed identity/session inputs. Original process-restart,
history/correction, fairness, root/admin and real two-minute expiry cases remain.
Safety tests require the exact project account volume read-only in caller containers.

The pre-PR regression also advances the fictional account generation after registry
revocation and service restart. Both refreshed protected account records still deny
the old process fixture. An explicitly refreshed process fixture then selects A/B,
including after another restart, always with `access_granted:false` and `applied:false`.
Reintroducing the old account generation at a **newer fixture revision** still denies
both callers; correcting that same revision selects again. This tests the generation
contract without relying on the fixture-history rollback check or adding an authority.

Reproduction and final command results are recorded below. Prior source evidence
in the parent README and `target/` is preserved; fingerprints identify each run.

Host checks used `TMPDIR=$HOME/.hermes/cache/scratch` and
`CARGO_NET_OFFLINE=true` for Cargo:

```sh
cargo fmt --all --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
python3 -B -m unittest discover -s tests/account-preview -p 'test_*.py' -v
python3 -B -m unittest discover -s tests/service-boundary -p 'test_*.py' -v
TMPDIR=$HOME/.hermes/cache/scratch python3 -B tests/service-boundary/run.py \
  --client-source "$HOME/examples/omanest-client-service-240" \
  --report target/account-identity-final-report.json
git diff --check
```

The Linux Dockerfile runs `cargo test --workspace --locked` as an unprivileged
fictional build user, then explicitly runs
`cargo test --locked -p omanest-input-verifier service -- --ignored --nocapture`
as container root. An intermediate full-workspace root invocation failed three
existing online-preview tests because preview deliberately rejects root before
making HTTP requests. Running ordinary tests as an unprivileged user corrected
the test context; no preview code or tests were changed. All containers, volumes
and image tags for that failed build were cleaned up too.

### Final results — 2026-12-29

Host Rust/Cargo 1.101.0, Python 3.15.3; Linux build Rust 1.100.1.
All final commands exited 0.

| Check | Result |
| --- | --- |
| Host `cargo fmt --all --check` | PASS |
| Host `cargo test --workspace --locked` | 82 tests + 2 compile-fail doctests passed |
| Host `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS |
| Python account-preview safety discovery | 20 passed |
| Python service-boundary safety discovery | 8 passed |
| Linux `cargo test --workspace --locked` as UID 1001 | 86 tests + 2 compile-fail doctests passed; 10 protected-service tests intentionally ignored here |
| Explicit Linux protected-service invocation as container root | 9 internal API tests + 1 external consumer test passed; both spawned unprivileged denial checks passed |
| Linux workspace formatting, warning-denied all-target Clippy, release builds | PASS |
| Actual local Docker scenario | All 15 scenario/isolation/cleanup phases passed, including real two-minute expiry |
| Python AST, Compose JSON and pinned Compose config validation | PASS |
| `git diff --check` and separate whitespace/final-newline scan including untracked files | PASS |
| Independent source/cleanup readback | Fingerprint matched; all five turn-specific projects had zero containers/volumes/networks and no exact image tag or staging directory |

Final project: `omanest-boundary-240-c6c991d19c96`.
Pinned endpoint: a verified local Unix socket (operator path omitted).
Final allowlisted source SHA-256:
`39f37a915d289e8997a1cb3028bd314dc6c4b05185ccbb67ed1888df0067f1cb`.
Documentation is outside the source fingerprint. The final stalled-peer check
selected UID 1002 in 0.291 seconds while UID 1001 was stalled, below the existing
1.5-second regression threshold. This remains bounded isolation, not general
starvation resistance or a hard real-time guarantee.

Evidence under `target/`:

- `account-identity-red.log`, `account-process-red.log`: unit RED evidence.
- `account-identity-linux-red.log`, `account-identity-linux-red2.log`: formatting
  scaffold failure and actual missing-generation-configuration RED, respectively.
- `account-identity-linux.log`, `account-identity-linux-report.json`: earlier
  successful expanded scenario, before final additional tests and build gates.
- `account-identity-final-linux.log`: full-workspace root-context failure.
- `account-identity-workspace-tests.log`, `account-identity-clippy.log`,
  `account-identity-preview-safety.log`, `account-identity-boundary-safety.log`:
  final host checks.
- [Final Linux log](../../target/account-identity-final-linux2.log),
  [scenario report](../../target/account-identity-final-report.json), and
  [independent readback](../../target/account-identity-final-readback.json).

Only this existing feature worktree was changed. Previous uncommitted verifier,
InspectionStore and probe work and earlier evidence were preserved. No commit,
push, PR, Fizzy write, remote-host connection, VM, host installation, new signer,
credentials or real child data were used. Runtime containers had no network,
ports, host binds, privileged mode or added capabilities. The existing
shared-computer Omarchy acceptance plan, real login/account incarnation, trusted
time, configuration deployment, whole-root rollback, recovery and uninstall
remain unverified/out of scope as described above.

### Pre-PR security-review fixes — 2026-12-29

Only the two Python runners, their safety tests and the four reviewed documentation
files changed in this slice. Operator-specific paths and host references were
replaced with portable examples or descriptions of a verified local Unix socket.
The initial Rust sources, lockfile and unrelated worktree edits are unchanged.

Exact source allowlists preserve the 37-file boundary context and exclude extra
matching source/scratch files. Regression tests cover current uncommitted bytes,
missing/nonregular inputs, file/directory/source-root symlinks and unsafe allowlist
entries. Both runners invalidate an old report before validation/preflight and
publish success atomically after cleanup. Tests seed stale successes and inject
source, preflight, staging, build, scenario and cleanup failures; separate tests
inject serialization, flush and replacement failures. No stale or partial success
is published. The actual second Docker run also removed its prior report while
the new scenario was running.

Final commands and results (Cargo used `CARGO_NET_OFFLINE=true` and
`TMPDIR=$HOME/.hermes/cache/scratch`):

| Command/check | Result |
| --- | --- |
| `cargo fmt --all --check` | Exit 0 |
| `cargo test --workspace --locked` | Exit 0; 82 tests and 2 compile-fail doctests passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Exit 0 |
| `python3 -B -m unittest discover -s tests/account-preview -p 'test_*.py' -v` | Exit 0; 25 passed |
| `python3 -B -m unittest discover -s tests/service-boundary -p 'test_*.py' -v` | Exit 0; 10 passed |
| `python3 -B tests/service-boundary/run.py --client-source "$PWD" --report target/pre-pr-security-report.json` | Exit 0; all 16 phases passed, including refreshed/stale generations, no-grant assertions and actual two-minute expiry |
| Independent fingerprint/resource readback | All 37 files match; zero project containers, volumes, networks, image tags or staging directories |
| `git diff --check`, touched-file whitespace/newline, Python AST, Compose JSON and public-document privacy scans | PASS |

The Linux image build passed its workspace test, explicit protected-service test,
formatting, Clippy and release gates using existing Docker build cache. The runtime
scenario ran afresh. An initial 16-phase run also passed and cleaned up; the final
run includes the source-root symlink regression correction.

Final project: `omanest-boundary-240-31786ebc4cab`.
Source SHA-256: `3ba7f3a8c366dca119ac72345ef900b32adaddf16b7e027a1519ee966ce15993`.
Documentation remains outside the source fingerprint.

Local evidence: [final scenario report](../../target/pre-pr-security-report.json),
[Linux log](../../target/pre-pr-security-linux.log),
[independent readback](../../target/pre-pr-security-readback.json), and
`target/pre-pr-{fmt,workspace-tests,clippy,preview-safety,boundary-safety}.log`.
Initial run evidence is retained under `target/initial-pre-pr-security-*`.

The Hub-backed account-preview integration was not rerun in this slice; its safety
suite passed and its exact source filenames were checked read-only. No production
permission behavior changed. Real Omarchy login/account switching, offline
authorization, recovery and uninstall remain unverified and unsupported. No remote
host/VM actions, external writes, commits, pushes or PR actions were performed.
