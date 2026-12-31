# Fizzy #240: test-only lifecycle state machine

**Implemented: a synthetic state machine with a real temporary-file journal.
Not implemented: a native root helper, account provisioning or host cleanup.**
This bounded slice builds on merged PR #7 (`be92864`). Its evidence covers
synthetic model tests and unprivileged execution only; it establishes neither
host setup success nor VM support.

Privileged lifecycle validation requires a separately designated disposable,
isolated Omarchy VM. The model needs no SSH, VM creation/boot, privileged Docker,
account changes or installation. Laptop/system mutation is outside its scope.

## Why a root helper stops here

The host probe's direct systemd name/ID queries cannot establish complete home
vacancy. `NOTFOUND` for both proposed names/UIDs/GID does not exclude a different
systemd identity referring to a project home. Enumeration itself is not proof of
complete or stable backend coverage. The model treats targeted absence, unknown
coverage and conflicts as denials, including during cleanup. No global NSS
rewriting, files-only shortcut or Docker check relaxation is proposed.

A helper also lacks an unbroken fence against every relevant account writer,
systemd dynamic identity provider, login/session creator and filesystem writer.
An advisory lock on the helper's journal cannot fence these participants.
Separate passwd/group/shadow/gshadow updates and side effects such as subordinate
IDs, mail and account-tool hooks are not one atomic transaction. Repeated snapshots
cannot make a check followed by account creation/deletion safe. There is no real
account-incarnation receipt: matching names, IDs, records or inode numbers are not
proof against deletion/recreation or inode reuse.

Finally, root-owned journal bootstrap, durable object creation/deletion receipts,
cross-filesystem `/run` recovery, process confinement/pins and quiescence need an
actual reviewed Linux backend. The creation-to-receipt crash gap must not silently
adopt an object. No safe bounded implementation of those prerequisites is supplied
by PR #7. Consequently this slice contains **no root executable, installer,
sudoers file, OS mutation adapter or runtime lifecycle command**.

## Executable model and exact scope

[`lifecycle_model.rs`](../../crates/omanest-host-probe-240/src/lifecycle_model.rs)
is reachable only through `#[cfg(all(test, unix))]` in the binary crate.
[`lifecycle_model/tests.rs`](../../crates/omanest-host-probe-240/src/lifecycle_model/tests.rs)
drives it in ordinary unprivileged Cargo tests. The released binary still accepts
only `serve --test-only` and `client --test-only`; setup/cleanup/recover are rejected.
There is no public library, stdin parser, argument/path override or subprocess in
the model. No state is passed to the host service, `Trusted*`, verifier or Hub.
Existing inspection results remain `access_granted:false`, `applied:false`.

Resources are a closed enum, in creation order:

| Model resource | Fixed proposed host identity; never opened/created by model |
| --- | --- |
| Project | `/var/lib/omanest-host-probe-240` |
| State | Its `state` child |
| Group | `omanest-probe-fiction`, GID 2400 |
| HomeA / HomeB | Its `home-a` / `home-b` children |
| AccountA / AccountB | `omanest-probe-fiction-a` UID 1001 / `omanest-probe-fiction-b` UID 1002; primary GID 2400 |
| Run | `/run/omanest-host-probe-240` |
| Socket | Its `service.sock` child |

Exactly two accounts are represented. Resources exist only as array entries.
Unrelated fictional account and personal-file sentinels occupy a separate map and
must remain byte-for-byte equal. `empty` means no **untracked** contents, allowing
the explicit modeled child edges; it is not an actual directory emptiness check.
Synthetic monotonically increasing incarnation numbers and a world revision are
assumptions, not UID/inode-based host identity or independent anti-rollback anchors.
The complete-vacancy/fence facts can be constructed only inside this test module;
there is intentionally no OS evidence collector to mint them.

Each test supplies a private `TempDir`. Its fixed `journal` file is exclusively
created with mode 0600, locked with `File::try_lock`, synchronized with `sync_all`,
and its parent synchronized after bootstrap. Reopening never creates a missing
journal. No-follow opens, regular/single-link checks, a 64 KiB limit, strict record
schemas, version/sequence checks and legal-transition replay reject malformed
input. Replay also requires the exact canonical serialization emitted by the
writer; serde's unit-enum parsing alone can silently discard unknown fields.
Torn tails are rejected rather than truncated or repaired. Any write/sync
failure poisons the live writer. These are real file operations; the temporary
journal is not a protected host journal loader and has no independent freshness
anchor, authentication or defense against a same-user writer/root/co-restore.
It is outside the modeled resource tree, so cleanup retains its terminal record.
Automatic `TempDir` destruction after a test is fixture disposal, not host uninstall.

The transition order is:

```text
Begin (sync file and directory)
  -> CreateIntent(resource) (sync)
  -> synthetic exclusive creation
  -> Created(resource, incarnation) (sync), repeat in fixed order
  -> Cleaning (sync), also allowed after any completed creation prefix
  -> RemoveIntent(last resource) (sync)
  -> synthetic exact-incarnation removal
  -> Removed(resource, incarnation) (sync), repeat in reverse order
  -> Complete (sync); retained terminal record, setup cannot restart
```

Before each mutation the model requires complete synthetic vacancy, an unbroken
synthetic fence, the expected world revision, no sessions for either account,
no unexpected files and an exact match of **all** resources. It rechecks after
intent persistence. A simulated concurrent mutation stops before its own change.
Cleanup compares committed incarnations; preexisting, replaced, missing or
nonempty resources stop the entire operation. It never guesses ownership or
recursively deletes files.

Recovery opens/replays the journal. Completed records may resume reverse cleanup;
any pending create **or remove** intent returns `Ambiguous`, even when the object
is absent or looks exactly right. A complete sync-failure record that survived may
be replayed; partial records deny. The missing receipt, missing/corrupt journal or
changed world requires external manual investigation preserving all resources.
There is no force, adoption, reset or force-clean command. Complete journal+world
rollback cannot be detected and is not claimed safe.

## Fault tests and limits

The initial deny-only scaffold produced **7 failing / 1 passing** behavioral tests,
then all eight passed. Additional cases extend the suite without claiming they
were separately observed RED.

A later review regression exposed an unknown field being accepted in the `Begin`
unit variant (one observed failure). Canonical-record equality fixed it; the final
suite has 13 tests, including nested unknown/duplicate and noncanonical input.
The tests exercise:

- Nine cuts for each of nine creates and nine removals (162 combinations): before
  intent, torn intent, failed intent sync, after intent, concurrent mutation,
  after mutation, torn receipt, failed receipt sync and after receipt.
- Restart from the actual journal file; ambiguous intents preserve the exact
  post-cut world. Completed prefixes clean up in reverse and preserve sentinels.
- Every byte truncation of complete setup and cleanup journals; illegal phase
  transitions, malformed/oversized/duplicate/unknown/reordered records and receipts.
- Failed Begin/Cleaning/Complete writes and syncs; exclusive writer locking;
  missing, symlink and hardlinked journals; poisoned writers and terminal reuse.
- Incomplete systemd vacancy, missing fence, account revision changes, either
  account's sessions, unexpected files, replacement and missing resource receipts.

Cuts simulate control-flow termination and failed/partial writes. Reopen is in
the same test process, not SIGKILL or power loss. These do not test disk controller
ordering, filesystem crash consistency, privileged account tools, real NSS
coverage, dynamic-user races, logind, PAM or real personal files. No actual A→B→A
login, offline expiry/counters, recovery or uninstall support is established.
These model checks do not exercise the
[shared-computer acceptance plan](https://github.com/oma-nest/omanest/blob/main/docs/shared-computer.md);
a separate offline parent recovery route remains required.

## Eventual one-time operator install review — install nothing now

The design review is conditional, not independent security approval or an
installable sudoers policy. A future native ELF helper would have three exact
commands, `setup --test-only`, `cleanup --test-only`, `recover --test-only`, and
reject every other argv shape before side effects. It would read no stdin, clear
untrusted environment, close inherited descriptors and use fixed protected paths.
No shell/interpreter/script, account tool, package manager or general executor
would be a delegated sudo target. No wildcard path/argument, arbitrary executable,
extra path parameter, user-supplied journal or blanket `ALL` grant is acceptable.

A one-time authenticated operator action would install reviewed immutable bytes
at a fixed root-owned path with root-owned nonwritable ancestors. A narrowly named
operator, exact VM host and `(root:root)` run-as rule would list each literal command
with its reviewed SHA-256 binary digest and `NOSETENV`. No permission would be
assigned to either fictional account. Updating the executable requires a fresh
reviewed digest/install, never a write grant to the caller. A digest does not
authenticate dependencies or make the transaction safe.

Use an explicit command-scoped `fdexec=always` (or reviewed `digest_only` with a
digest on every entry), and verify descriptor execution on the target sudo/OS.
`fdexec` does not protect a rule matched by built-in `ALL`; unsupported `fexecve`
leaves it ineffective. A command rule with omitted arguments allows arbitrary
arguments; exact literal arguments are required here (`""` means no arguments).
Review these semantics against the target version and validate the final full
policy with `visudo`, including negative argument/environment tests, before any
VM execution. [Arch sudoers manual](https://man.archlinux.org/man/sudoers.5.en)
was consulted on 2026-12-30; no local sudo command or configuration was used.

Any eventual install must also prove no caller write access to the executable,
ancestors, loader/dependencies or protected configuration. No digest or `fdexec`
setting substitutes for resolving the transaction blockers above. Independent
review, exact disposable-VM designation and actual crash/reboot/concurrency tests
remain outstanding. This checkout contains no digest placeholder masquerading as
a working rule and no installation instructions to execute.

## Reproducible verification

From the repository root, run as an unprivileged user with Rust/Cargo and Python
available. Cargo offline mode requires dependencies already cached; these commands
do not provision accounts or run the privileged tests marked ignored.

```sh
cargo fmt --all --check
cargo test --workspace --locked --offline
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
python3 -B -m unittest discover -s tests/account-preview -p 'test_*.py' -v
python3 -B -m unittest discover -s tests/service-boundary -p 'test_*.py' -v
cargo metadata --locked --offline --no-deps --format-version 1
git diff --check
```

For focused journal/fault coverage, run:

```sh
cargo test --locked --offline -p omanest-host-probe-240 lifecycle_model
```

The metadata should show exactly one binary target for the host crate. The Python
tests mock Docker; passing them does not execute container integration scenarios.
The existing Docker harness source allowlist does not include the lifecycle model,
so that harness alone cannot reproduce the lifecycle results.

## Recorded evidence and limitations

Validation on 2026-12-30 used macOS Rust/Cargo 1.101.0 and Python 3.15.3.
Formatting and warning-denied Clippy passed. Workspace tests passed **120 tests +
2 compile-fail doctests**, including 36 host tests and all 13 lifecycle tests.
The Python suites passed 25 account-preview tests and 22 service-boundary tests.
A separately staged copy of the original `RUST_SOURCES` passed
`cargo check --workspace --locked --offline`; the Docker source allowlist remained
unchanged. Metadata confirmed one host binary target. Diff and text checks passed;
manifests, lockfile, Docker runtime and host runtime were unchanged by the model.

A separate unprivileged Linux container run used aarch64 `7.0.14-linuxkit` and
Rust/Cargo 1.100.1. Its in-container verification commands were:

```sh
cargo test --workspace --locked --offline -- --nocapture
cargo build --locked --offline -p omanest-host-probe-240
```

That run passed **131 tests + 2 doctests**, including 43 host tests and all 13
lifecycle tests. Four subprocess denial subcases also passed and are not
double-counted. Negative binary calls for `serve`, `client`, `setup`, `cleanup`
and `recover`, each without and with `--test-only`, all denied in that environment;
no root service ran. Nine protected-store unit tests and one external
protected-store integration test remained intentionally ignored. No `--ignored`
or privileged runtime was used.

The Linux run used cached dependencies and the workspace source under validation,
including the model files, with unchanged manifests/lockfile; staged source hashes
matched. It ran as UID/GID `65532:65532`, with no network, a read-only rootfs,
all capabilities dropped and no-new-privileges. No privileged mode, host mounts,
Docker socket or published ports were used. Journals and build outputs resided
on disposable tmpfs mounts. Container removal was verified.

These are recorded Linux observations, not a repository-provided lifecycle
container harness. Reproduction requires an independently prepared equivalent
unprivileged Linux environment with the full workspace and cached dependencies;
the existing Docker harness alone is insufficient. The tmpfs tests establish
neither disk persistence nor filesystem crash consistency.

The fault-test section records the observed RED/GREEN regressions; the complete
native and Linux runs cover all 13 lifecycle tests. Existing Docker integration
scenarios and the shared-computer VM acceptance plan were not part of those runs.
Those results do not verify privileged VM behavior, real account lifecycle/reboot
recovery, independent offline parent recovery or uninstall, and establish no
support for them. Later real VM evidence must identify the tested source and
scenario, outcome and cleanup result without private operator paths or host/account
identifiers. The separate [host-VM launcher](../host-vm/README.md) has its own
stage-specific evidence. Its [reported target proof](../host-vm/README.md#reported-target-proof-after-package-fix-2026-12-30)
passed `verify --test-only` at initial launcher revision `25cd248` (not rerun at
`4c19606`), then `prepare`, `probe` and gated `boot` at `4c19606`, following
`c295dc2` and the signed Fedora virtio-vga package fix, with unchanged base pins.
The last result was
`uefi_ssh_proven_lifecycle_unverified`, with `passed:true` and
`lifecycle_supported:false`; independent read-only follow-up confirmed scoped
boot cleanup, current probe bindings via `require_probe(binding)` and the pinned
base size via `stat(base)`. That follow-up did not independently rehash the base;
verification at `25cd248` and the probe/boot `stage_base` rehashes at `4c19606`
established the hash evidence.
That UEFI/SSH proof does not validate this lifecycle model against real account
operations or resolve its root-helper, reboot, offline expiry, parent recovery
or uninstall blockers. No installation or access grant is supplied. The project
remains MIT licensed.
