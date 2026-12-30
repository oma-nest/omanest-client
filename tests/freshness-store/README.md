# Fizzy #240 — bounded production freshness inspection

**Inspection only; every returned structure still has `access_granted=false`.**
The journal core now also builds outside `cfg(test)` on Linux, behind
`omanest_input_verifier::service::InspectionStore`. Fictional bootstrap, signing
fixtures and crash injection remain exclusively test-only. There is no executable,
service installer, network endpoint, provisioning API, implicit head creation,
authority adapter, `Trusted*` conversion or application access decision. The probe,
CLI, Hub preview and signature/wire contract remain disconnected and unchanged.

## Production API boundary

`InspectionStore::open(&configuration_path)` loads an explicit existing protected
JSON file. The closed object requires exactly `version` (1), `service_uid` (0),
`device_id`, `policy_authority`, `approval_authority`, `head_root`, `snapshot_root`.
Each authority requires `signer`, `key_epoch`, `public_key` (32 byte integers).
Unknown/duplicate fields, invalid pins, other versions and other service UIDs deny.
There are no defaults, environment overrides or discovery. The file must be
root-owned, regular, single-link, bounded to 1 MiB and mode 0600; its containing
directory must be root-owned 0700. Configuration contains public verification
material, never signing secrets.

This first boundary supports only a root service process: real/effective/saved/
filesystem UIDs and GIDs must all be zero, supplementary groups may only contain
zero, and tracing denies. Identity is checked from kernel calls and actual procfs
on every operation. Nonidentity user-namespace UID/GID maps deny. This does not
attest to the executable, establish a child account identity, or make a library
caller an authenticated service. Protected deployment and mount namespaces are
external preconditions; no deployment is supplied.

Both roots must already exist, be distinct and nonnested, and be root-owned 0700.
Every ancestor, including `/`, must be root-owned and not group/other writable;
even sticky `/tmp` ancestors deny. Absolute canonical lexical paths are required.
`openat2` rejects symlinks and **all mount crossings**, including bind aliases.
Only the Linux ext-family, XFS and overlay root filesystem types are admitted;
tmpfs, network/FUSE filesystems, separate mounts and unsupported kernels deny.
This deliberately bounded production API does not yet support separate-filesystem
roots; the older synthetic core tests still exercise that protocol. File mount
aliases below a root also deny. No mount operation or privileged test is needed.

`open` locks the validated directory inodes and requires an existing parseable
independent head. It never creates roots or initializes/rebuilds a head from a
snapshot. No production provisioning route is supplied, so an unprovisioned system
remains unusable. `inspect(clock)` returns an opaque CAS token and verified structure
only after checking the current pair. Inspection may finish a recognized prepared
journal transition; it is not a read-only filesystem operation. `update(expected,
&verified_structure, clock)` requires verified structure, rechecks its exact bytes
against this store's configured pins and time, and applies the existing journaled
CAS protocol. Tokens are versions, not access credentials. Both methods revalidate
process identity, exact configuration bytes, roots/ancestors and directory identity;
a changed/replaced root or changed configuration denies on an existing handle.
The implementation does not coordinate with hostile root writers ignoring locks.

Each call requires `ClockAssessment` from protected caller time handling. **A caller
assertion is not a trusted clock.** Suspect, zero, future/expired signed windows deny;
the component does not read the system clock or detect a caller's clock rollback.
A previously verified value is reverified at update time. An expired current pair
blocks updates too. No time recovery or parent recovery route is implemented.

The service-owned head/journal root must survive an **offline restore of only the
separate snapshot root**. Root separation does not prove independent backup policy
or supply a hardware monotonic anchor. The independent head's currentness and
protection are deployment preconditions, not inferred from snapshot bytes. Loss of
the head denies; rollback of both roots is undetectable. Privileged whole-host
restore, root compromise and hostile privileged mount changes remain out of model.
The synthetic core tests use separate directories and, on Linux, distinct
filesystems (`/tmp` and `/dev/shm`, checked by device number); tmpfs is only test
plumbing, not durable storage. No production support or real-login claim is made.

## Exact data and update contract

- Snapshot bytes are exactly the canonical v1 signed envelope accepted by the
  existing verifier. `Token.digest` is the 32 raw bytes of **SHA-256 over the entire
  exact envelope byte sequence**, without prefix, newline, reserialization or
  prehash of individual documents. This binds both exact signed payload strings,
  both actual signatures and the parent's full signed-policy pin. Signature
  verification still uses the established Ed25519 library, unchanged.
- The independent head stores that digest, a positive local `u64` generation,
  device identity, and separate policy/approval provenance: exact configured
  signer identifier, key epoch and 32-byte public key for each role. These are
  compared to the verifier's authenticated structure, never accepted from the
  snapshot as configuration. Generation is a local persistence counter, **not a
  signed server sequence or proof of the latest remote revocation**.
- Generation advances by exactly one with checked overflow. Updates require a
  caller's exact expected `(generation, digest)` and a byte-for-byte match of
  the previously read journal under exclusive locks. Both signed policy and
  approval revisions must strictly increase. Replay, same-generation/different
  digest, old tokens, old signed revisions, changed configuration and overflow
  deny before staging. Identical input can be inspected, but cannot be submitted
  as a new update.
- Retained profile history stores profile ID, revision and SHA-256 of its compact
  typed serde JSON bytes in the verifier's existing field order. Removal retains
  history. Reintroduction cannot lower a revision; an equal revision requires
  identical profile bytes. History is not pruned. A journal exceeding 1 MiB denies.
- A v1 journal contains `current` and nullable `pending` anchors. It is wrapped in
  `{payload,checksum}`, with SHA-256 over the exact UTF-8 journal payload string.
  Both levels require canonical typed JSON, reject unknown/duplicate fields,
  and enforce the recognized version and transition. This checksum detects
  accidental corruption; it is **not authentication against a writer of the
  independent root**. The head's protection is an external precondition.

Only fictional tests seed generation 1 out of band. Opening, inspection, update
and recovery never initialize or regenerate a missing head from a snapshot.
Missing, corrupt, unknown-version or mismatched heads deny. Tests use an
explicit fictional timestamp; production requires an explicit caller assessment.
Signatures and expiry are rechecked on every inspection, update and recovery. No trusted-time mechanism is supplied.

## Journaled publication across two filesystems

There is **no atomic transaction across the roots**. All renames stay within one
root. The protocol holds nonblocking exclusive locks on both directory inodes,
so a second cooperating writer is rejected rather than queued. The original
head bytes are compared again before replacing it. This is conditional CAS under
service locks, not an unconditional save and not a filesystem CAS against an
administrator ignoring those locks.

1. Require a recognized, currently verifiable stable pair and the expected token.
2. Create `snapshot-root/candidate` exclusively, write the exact envelope, fsync
   it and fsync the snapshot directory.
3. In the independent service root, exclusively create `head.tmp` containing
   `current=old, pending=new`. Write, fsync the file and directory, then rename
   it over `head` and fsync the service directory. This records the irrevocable
   intent to advance; subsequent inspection must never return the old state.
4. Reverify the staged candidate against the journal, make the observed prepared
   head durable, rename candidate to snapshot, and fsync the snapshot directory
   and published file before finalizing the head.
5. Replace the head using the same staged/fsynced procedure, with `current=new,
   pending=null`. Before returning an inspect-only result, fsync the observed
   stable snapshot/head and both directories. Failed operations return no result.

Recovery uses the **same** publication code. The following are the only accepted
combinations; all require no `head.tmp`, safe files, valid signatures/time and
exact digest/provenance/history matches:

| Independent journal | Snapshot | Candidate | Result |
| --- | --- | --- | --- |
| Stable old | Exact old | Absent | Inspect old |
| Prepared old → new | Exact old | Exact new | Publish and inspect new |
| Prepared old → new | Exact new | Absent | Finalize and inspect new |
| Stable new | Exact new | Absent | Inspect new |

Everything else denies: a missing snapshot, an unjournaled candidate, a torn
write, any `head.tmp`, an unexpected extra candidate, restored old snapshot
against a newer stable head, or an incomplete prepared transition. In particular,
restoring an old backup after completed publication does **not** turn into a
repair or a fresh baseline. A prepared transition cannot be rolled back.
Automatic recovery is intentionally incomplete: even a valid leftover temporary
head denies instead of guessing whether it was committed. A fault before the
journal advances can leave a candidate that blocks inspection. A fault after it
advances may finish new, or leave a denial requiring a future separate recovery
design. There is no delete-and-retry repair path.

Directories must be owned by the effective test-service UID (root in the
production boundary) with mode `0700`; files must be owned by that UID, regular, single-link, mode `0600`, and bounded.
The test-only opener uses directory descriptors and no-follow flags;
unsafe ancestors deny (root-owned sticky temporary directories are allowed only
by that test opener, never by the production boundary).
File opens are nonblocking/no-follow, so FIFOs and symlinks deny. Staging uses
exclusive creation. Locks attach to directory inodes, not replaceable lock
sidecars. Tests exercise symlink roots/ancestors/files/staging targets, hard links,
FIFOs, unsafe modes, and concurrent independent handles. This is not an ACL,
mount-namespace, hostile same-UID writer or privileged-writer security claim.

## Evidence and limits

The first scaffold run executed five tests and failed all five: opening and the
fictional fixture writer were unimplemented. After implementation all five
passed. The expanded suite adds deterministic before/after cuts at **every
create, write, fsync and rename** in update and recovery. Each staged file is
written in two parts, exposing an actual partial file at a crash cut. Each cut
returns an error, drops the store and locks, and reopens it with a fresh verifier.
Recovery itself is interrupted and restarted. A 48-combination disk-state matrix
admits only the four states above. Whole snapshot-directory replacement, old
valid signed bundle replay, expiry, retained profiles, corruption, generation
exhaustion, concurrent writer rejection and stale CAS are tested separately.

This models process crashes and selected persistence outcomes. It does not
power-cycle hardware, discard kernel caches, inject disk-controller faults,
prove filesystem fsync semantics, or test every possible writeback ordering.
The Linux distinct-filesystem test repeats all update cuts on actual separate
filesystems; its tmpfs side is volatile and **not** a persistence device. Neither
root-owned files nor a Docker volume resist privileged whole-host rollback.
`restoring_both_roots_is_out_of_model_and_is_not_detected` explicitly demonstrates
that restoring both roots makes the old signed bundle inspectable again, still
without access. Loss or rollback of the independent root remains a blocker.

Strict revision advancement intentionally excludes approval-only updates and key
rotation. An expired current snapshot blocks updates as well as inspection;
there is no recovery/provisioning workaround here. Revoked approvals are rejected
by the existing verifier, not durably recorded as revocation tombstones. Newer
remote revocations can be omitted by an offline attacker. Counters, protected time,
account incarnation, authenticated login, parent recovery, production backup
policy, installation and uninstall are unimplemented. The shared-computer VM
acceptance plan remains unrun. No production support is claimed.

Reproduce from this worktree (host temporary files use the existing private
scratch directory):

```sh
TMPDIR=$HOME/.hermes/cache/scratch CARGO_NET_OFFLINE=true cargo fmt --all --check
TMPDIR=$HOME/.hermes/cache/scratch CARGO_NET_OFFLINE=true cargo test --workspace --locked
TMPDIR=$HOME/.hermes/cache/scratch CARGO_NET_OFFLINE=true cargo clippy --workspace --all-targets --locked -- -D warnings
TMPDIR=$HOME/.hermes/cache/scratch CARGO_NET_OFFLINE=true cargo test --locked -p omanest-input-verifier freshness -- --nocapture
python3 -B -m unittest discover -s tests/service-boundary -p 'test_*.py' -v
TMPDIR=$HOME/.hermes/cache/scratch python3 -B tests/service-boundary/run.py \
  --client-source "$HOME/examples/omanest-client-service-240" \
  --report target/freshness-linux-report.json
git diff --check
```

The unchanged service-boundary runner stages current uncommitted source, verifies
the local Docker endpoint, builds/tests on Linux, runs the original boundary
scenarios, and checks project-scoped cleanup. The runtime probe does not use the
verifier or the inspection component. The Docker build additionally executes the
explicitly ignored protected-service API tests using fictional UIDs 1001/1002. Its report's boundary limitations still apply.

### Earlier synthetic-only results — 2026-12-29

Host: Rust/Cargo 1.101.0, Python 3.15.3. Cargo test and Clippy used
`CARGO_NET_OFFLINE=true` and `TMPDIR=$HOME/.hermes/cache/scratch`.

| Command/check | Final result |
| --- | --- |
| `cargo fmt --all --check` | PASS |
| `cargo test --workspace --locked` | PASS: 75 tests and 2 compile-fail doctests |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | PASS |
| Focused `cargo test --locked -p omanest-input-verifier freshness -- --nocapture` | PASS: 16 host tests; 68 update IO cuts, 36 recovery cuts before snapshot publication, 26 recovery cuts after publication |
| `python3 -B -m unittest discover -s tests/service-boundary -p 'test_*.py' -v` | PASS: 7 unchanged harness safety tests |
| Local Docker runner command above | PASS: Linux Rust 1.100.1 build, targeted probe/verifier tests, workspace fmt/Clippy, release builds; all 13 boundary/scenario/cleanup checks |
| Linux-only distinct-filesystem test | PASS: all 68 update cuts with unequal filesystem device IDs; 17 freshness tests total on Linux |
| `git diff --check` | PASS; separate whitespace/final-newline scan also passed all 8 files changed or added in this slice, including untracked files |
| Independent final readback | PASS: source fingerprint matches report; no project containers, volumes, networks, exact image tag or staging directory remain |

The intermediate expanded-test compile had a slice/vector match-arm mismatch,
and the first Clippy run caught one needless borrow; both were corrected before
the final runs. No requested check was blocked. Docker's build uses the existing
`cargo test --locked -p omanest-boundary-probe -p omanest-input-verifier` gate;
at that point the store was test-only and absent from its runtime probe image. The original probe
still passed the actual two-minute expiry, account/peer boundary, fairness and
rollback regressions. Docker test success is not physical-reboot evidence.

Docker project: `omanest-boundary-240-5cb20ebcc547`.
Pinned local endpoint: a verified local Unix socket (operator path omitted).
Staged source SHA-256:
`250a37de1793a1629a9fb80591a0255b51f016b65300145636d35a8d56577edd`.
Documentation is outside the runner's fingerprint allowlist. Local evidence:
`target/freshness-red.log`, `freshness-green-initial.log`, `freshness-green.log`,
`freshness-workspace-tests.log`, `freshness-cuts.log`, `freshness-clippy.log`,
`freshness-harness-tests.log`, `freshness-linux.log`,
`freshness-linux-report.json`, and `freshness-final-readback.json` (all under
`target/`). Earlier verifier and boundary evidence is preserved.

Work stayed in the existing uncommitted `feat/protected-account-boundary-240`
worktree. No production provisioning, signer executable, host installation,
VM, remote-host connection, external write, commit, push, PR or Fizzy write occurred.
Production account switching, offline authorization/recovery, counters and
uninstall remain unchecked and unsupported.

## Production inspection slice — 2026-12-29

Test-first Docker evidence: the public API's deny-all scaffold produced exactly
`test result: FAILED. 0 passed; 8 failed; 0 ignored; 0 measured; 32 filtered out`.
The first implementation correctly denied a test fixture's 0755 configuration
directory; the fixture was changed to 0700, without weakening the boundary.
The fixture setup/debug runs and their cleanup evidence remain under `target/`.

Final host checks used Rust/Cargo 1.101.0,
`TMPDIR=$HOME/.hermes/cache/scratch` and `CARGO_NET_OFFLINE=true`:

| Command | Output/result |
| --- | --- |
| `cargo fmt --all --check` | Exit 0; no output |
| `cargo test --workspace --locked` | Exit 0; 75 tests and 2 compile-fail doctests passed; no failures |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Exit 0; `Finished dev profile [unoptimized + debuginfo]` |
| `python3 -B -m unittest discover -s tests/service-boundary -p 'test_*.py' -v` | `Ran 7 tests in 0.003s`, `OK` |

Linux production API tests are deliberately ignored by ordinary `cargo test` and
run explicitly **only inside the disposable Docker build**, via
`cargo test --locked -p omanest-input-verifier service -- --ignored --nocapture`.
The exact result lines were:

```text
test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 32 filtered out; finished in 0.18s
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s
```

The first group exercises the public production API with test-only seeding:
missing/corrupt heads, co-restored old signed policy and approvals against a newer
head, exclusive handles/stale CAS, restart, time/expiry, verification pins, config
changes, ownership/modes/ancestors, root replacement, symlink/nested/lexical aliases
and unsupported mount paths. Numeric synthetic UIDs 1001 and 1002 each launch an
unprivileged denial check in a separate container process. The second group is an
external consumer linking the **normal library without `cfg(test)`**, exercising
missing head, verified update, restart, stale CAS, suspect time, old restore and
corrupt head. Its fictional signer and manual seed exist only in the integration
test target. Neither target installs or starts the production component as a host
service. The older synthetic core's full crash/recovery and distinct-filesystem
tests remain present and passed on Linux.

The Docker build also passed its 42 ordinary probe/verifier tests, 2 compile-fail
doctests, workspace formatting, warning-denied workspace/all-target Clippy and
release builds on Rust 1.100.1. Exact successful build output is retained in
`target/service-promotion-linux-build.log`; the wrapper
`target/service-promotion-run.py` only captures the existing runner's build output,
without changing its preflight, execution or cleanup gates. The normal reproduction
command above uses the same Dockerfile and test gates.

No actual bind mount was created: alias rejection uses kernel `openat2` no-crossing
resolution and is exercised with symlinks, lexical/nested aliases and existing
unsupported mount paths. Protected API success was tested on Docker overlay only;
ext-family/XFS durability, real hardware power loss, privileged whole-host restore,
root compromise, independent production backup policy and trusted time remain
unverified/out of model as applicable. No production provisioning, login/account
switching, access decision, counters, offline authorization, parent recovery or
uninstall support is claimed. No host installation/service, privileged container,
host bind, network exposure, VM, remote-host access, commit, push, PR or Fizzy write occurred.

The final local Docker runner exited 0 with all 13 boundary/scenario/cleanup checks
passing, including the actual two-minute probe expiry. Independent readback found
no project containers, volumes, networks, exact image tag or staging directory.
The current allowlisted source fingerprint matches the tested snapshot:

- Project: `omanest-boundary-240-f424e0eb5a5b`
- Endpoint: a verified local Unix socket (operator path omitted)
- Source SHA-256: `d881120ccf78a456a3b7cf06641de871366dc759111159d975a7bc165cd07a7a`
- Exact logs: `target/service-promotion-red.log`, `service-promotion-workspace-tests.log`,
  `service-promotion-clippy.log`, `service-promotion-harness-tests.log`,
  `service-promotion-linux-build.log`, `service-promotion-linux.log` (all under `target/`)
- Reports: `target/service-promotion-linux-report.json`,
  `target/service-promotion-final-readback.json`

`git diff --check` exited 0 with no output. A separate trailing-whitespace and
final-newline scan passed all 12 files touched by this slice, including untracked
source and documentation. Existing worktree changes, prior evidence and safety
tests were preserved. Work remains uncommitted on the existing feature branch.
