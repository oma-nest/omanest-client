# Fizzy #240: separate test-only Omarchy host probe

**Implemented component; not provisioned, installed, or tested as an Omarchy login.**
`omanest-host-probe-240` is a separate workspace executable. Its only accepted
commands are `serve --test-only` and `client --test-only`. The crate is binary-only:
there is no library exposing an alternate `serve`/`client` entrypoint. Neither is an installer.
No privileged invocation is authorized by this document. Local Cargo tests use
fictional fixtures and private temporary files; they need no accounts or service.

The follow-up [lifecycle state machine](HOST-LIFECYCLE.md) records the operator's
disposable isolated Omarchy VM-only privileged-test approval and the explicit
no-install/no-VM-execution scope of that work. Its journal is a temporary-file
test model, not provisioning or cleanup for this host service.

This addresses the limitation of the [old offline preflight](HOST-PREFLIGHT.md):
there is now executable host boundary code with a successful synthetic selection
path, independently testable without physical provisioning. The Docker probe,
its `serve`/`client` routing, `/state`, `/probe`, NSS rules, exact source allowlist,
and helper are unchanged. The new crate is intentionally outside that allowlist.
The shared Cargo lock adds only the new workspace package; no dependency versions
change. The old allowlisted workspace still passes a locked staged Cargo check.

Every result, including successful selection, has `test_only:true`,
`access_granted:false`, `applied:false`, `real_login_supported:false`,
`signed_binding:false`, `independent_head_inspected:false`, and
`systemd_home_enumeration_complete:false`.
No `Trusted*` construction, verifier/store adapter, Hub call or applied ACK exists.
A successful response contains only the requesting fictional account's profile.

## Fixed boundary

| Path or identity | Exact supported contract |
| --- | --- |
| `/` | root:root `0555`, unchanged by the program |
| `/var`, `/var/lib`, `/etc`, `/usr`, `/usr/lib` | root:root `0755`; no symlink or mount crossings from `/` |
| `/var/lib/omanest-host-probe-240` | root:root `0711` |
| Its `state` child | root:root `0700` |
| Its `state/fixture.json` | root:root `0600`, regular, one link, at most 64 KiB |
| Its `home-a`, `home-b` children | respectively UID 1001/1002, GID 2400, `0700` |
| `/run` | root:root `0755`, a full tmpfs root attached to the root mount; duplicate device aliases, subdirectory binds and overmounts deny |
| `/run/omanest-host-probe-240` | root:2400 `2750` |
| Its `service.sock` child | root:2400 `0660`, socket, one link |
| `/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf` | root:root `0644`, regular, one link, at most 64 KiB each |
| `omanest-probe-fiction-a`, `omanest-probe-fiction-b` | exactly UIDs 1001/1002, primary GID 2400, respective project homes above |
| `omanest-probe-fiction` | exactly GID 2400; no other members than the two fixed names |
| `/usr/lib/libnss_systemd.so.2` | root:root regular single-link library, `0644` or `0755`, at most 16 MiB; symlink libraries deny |

All ancestors are opened component by component and retained. Linux `openat2`
uses `BENEATH`, `NO_SYMLINKS`, and `NO_XDEV`; only the separately checked `/run`
mount may cross. `statx` mount IDs and bounded real-procfs mount information check
that exception. Missing facilities or unsupported layouts deny. Library and OS
loader dependencies must belong to the trusted OS installation; this does not
verify OS packages or defend against a malicious root/loader/kernel.

Reads check descriptor metadata before and after, reopen beneath the retained
parent, compare inode/metadata, and bound bytes. Fresh path walks compare retained
device/inode/mount identities and all modes before/after snapshots. Local passwd homes are
checked as directory objects, never inventoried. There is no scan of personal
files. No path, identity, executable, environment or configuration override exists.

The socket uses a retained directory via the kernel `/proc/self/fd` namespace,
exclusive bind, a directory lock, restrictive umask and post-bind metadata checks.
Any preexisting object, including a stale socket, refuses startup. **No unlink or
cleanup command exists.** Normal exit and crashes leave the socket for separately
reviewed cleanup; even root ownership/name equality is insufficient evidence to
delete an old resource. The only persistent object this component creates is that
socket. It does not create state, homes, accounts, groups or a journal.

## NSS checks, including the systemd source

Supported configuration is exactly `passwd: files systemd` and
`group: files [SUCCESS=merge] systemd`, with absent `initgroups` or explicit
`initgroups: files systemd`. Comments and whitespace are accepted. Duplicate
relevant databases, unknown source/action sequences and malformed records deny.
Nothing rewrites, strips or overrides NSS configuration.

The full bounded local files must have unique names and numeric IDs. Both fixed
name/UID/GID/home records must match; other local references to either project
home, configured supplementary membership outside GID 2400, or ambiguous group
records deny. Every local home must be an absolute canonical spelling: trailing
slashes (except `/`), repeated separators, dot/dotdot components, relative paths,
and NUL/newline/carriage-return bytes deny before NSS queries. Paths are rejected,
not lexically simplified: removing `..` across a symlink can change its meaning.
A metadata-only `O_PATH|O_DIRECTORY` lookup beneath a retained root uses
`openat2(BENEATH|NO_SYMLINKS|NO_XDEV)`. Device/inode identity must equal the correct
retained protected home for each fixed account and differ from both for every
other local account. Symlinks, mount crossings, missing/inaccessible homes and
unavailable kernel facilities deny. This deliberately rejects layouts including
unrelated nonexistent homes such as `/nonexistent`; it is not general account
compatibility. No home contents are read. Repeated snapshots do not make concurrent
privileged filesystem/account changes atomic.

Effective libc lookups must match the local records by **both name
and number**, and `getgrouplist` must return exactly `[2400]` for each account.

Files-first success can hide another source, and a libc failure code alone does
not establish systemd absence. The adapter also calls the fixed systemd NSS
module's name/number functions for both accounts and group and its
`initgroups_dyn` function for both accounts. Only explicit `NOTFOUND` with no
error is absence. Any record (even an identical duplicate), unavailable source,
retry, malformed output or unknown status denies. Supplementary source inspection
accepts clean absence or success with zero added groups; any added membership
denies. This is deliberately narrower than general NSS merge support.

The ABI/status handling follows [glibc's NSS interface](https://github.com/bminor/glibc/blob/master/nss/nss.h)
and [systemd's NSS entry points](https://github.com/systemd/systemd/blob/main/src/nss-systemd/nss-systemd.c).
The local module and its source-result semantics remain OS trust dependencies;
this is not proof about identities a backend itself hides. There is no claim of
complete systemd or remote-account/home enumeration or safe account-creation
vacancy. Another systemd identity, with an unqueried name and UID, could reference
a protected home even if all targeted queries return `NOTFOUND`. Its home remains
unknown. Tests explicitly preserve that limitation: targeted source uncertainty
or any returned record denies, while synthetic selection after clean targeted
absence still reports `systemd_home_enumeration_complete:false` and grants nothing.
Complete home separation is a remaining provisioning gate, not established here.

Each complete NSS observation runs in a fresh, single-threaded fork helper with
an empty environment and a two-second parent timeout. No shell or external
program is invoked. The parent kills/reaps only its own unreaped helper on timeout.
It reloads and checks the module each time and does not keep libc/NSS caches across
requests. NSS is checked twice, with protected-input rereads between and after.
Missing/erroring systemd support fails closed, including when effective libc
lookups would otherwise succeed.

## Process and fixture contract

The foreground root service and unprivileged persistent client are separate.
The only request is exactly `SELECT\n` then EOF, bounded to 128 bytes and two
seconds. `SO_PEERCRED`, `SO_PEERGROUPS`, and `SO_PEERPIDFD` come from the accepted
socket; no request supplies an identity. Root, other UIDs, wrong groups, unavailable
peer pidfds or inaccessible procfs deny.

Both mapped processes must remain alive under retained pidfds, with exact
PID/start-ticks/session/audit pins and boot ID. Procfs is descriptor-anchored and
bounded; remapped IDs and mismatched user/mount/PID namespaces deny. Real,
effective, saved and filesystem UIDs/GIDs must all match. Supplementary groups
must be exactly `[2400]`, **all five capability sets including the bounding set
must be zero**, no-new-privileges must be 1, seccomp 2, threads 1 and tracer 0.
Relevant facts are sampled twice and rechecked immediately before selection.
Seccomp mode alone does not prove a particular filter. Same-UID injection,
descriptor transfer, privileged changes and concurrent observations are not an
atomic login/authentication transaction.

**Ordinary login processes are not established as compatible.** The program does
not relax these checks or provide a privileged launcher. A separately reviewed
fixture launcher must supply the confined processes. An unset audit login UID is
accepted only as an explicit test fact, never an actual login claim. Loss/restart
of either process denies both mappings until the protected fixture is explicitly
refreshed. Account fixture refresh alone cannot refresh a stale process token.

The closed version-1 fixture schema is in
[`contract.rs`](../../crates/omanest-host-probe-240/src/contract.rs), with a complete
fictional constructor in
[`contract/tests.rs`](../../crates/omanest-host-probe-240/src/contract/tests.rs).
It has `test_only`, `approved`, `external_generation`, positive `generation`, exact
`boot_id`, a policy for device `host-probe-240`, and exactly two ordered accounts
(UID 1001 then 1002). Each account carries `generation`, `current_generation`,
`process_generation`, `active`, `non_admin`, complete `process` facts, `profile_id`
and `profile_revision`. Names/paths/groups cannot be supplied in the fixture.
The three generation strings must match, be nonzero 32-digit lowercase hex, and
both active/non-admin assertions must be true. Unknown/duplicate/missing fields
deny. Policy and complete process/profile pins must all validate.

These are **synthetic protected assertions**, co-located in one test fixture,
not an implemented lifecycle or privilege-assessment authority. They cannot prove
account incarnation, sudo/polkit safety, parent approval or currentness after a
co-restore. An external lifecycle controller must invalidate mappings before
account changes and issue never-reused generations; it is not supplied here.
Identical account deletion/recreation cannot be inferred from passwd or procfs.

History remembers accepted fixture bytes/generation and policy only in memory.
Rollback and changed bytes at an accepted generation deny; invalid input never
advances either anchor. The corrected same generation can succeed. Restart resets
history. No durable anti-rollback, verified-policy persistence, counters, trusted
time, offline authorization or parent recovery is implemented. The monotonic
120-second service window bounds inspection only; selection always grants nothing.

The new service is single-threaded with one admitted request and backlog eight.
This keeps fork/NSS isolation explicit; it **does not inherit the Docker probe's
cross-UID worker fairness**. A stalled request/NSS call can delay the other UID;
bounded timeouts do not guarantee scheduling or filesystem I/O latency. New
selections deny after expiry; response delivery can overlap expiry/revocation.

## Local verification and remaining gates

TDD started with deny-only contract stubs: **4 failures, 4 passes**. Implementing
selection/NSS/privilege/history made all eight pass. Descriptor-open stubs then
produced **3 failures**, followed by all three passing. Later regression cases
cover protected-input replacement/missing data, NSS failure on either pass, lost
liveness, expiry during inspection, mount alias parsing and malformed fixtures.
They are unprivileged fixtures, not evidence of Linux logins.

Final commands/results are recorded below after the regression run. Evidence
files live under ignored `target/host-mode-240-*`. The initial offline Linux
cross-check failed for uncached `linux-raw-sys`; a subsequent compile-only check
used Cargo downloads and the already installed Rust standard-library sources.
No toolchain, OS package, service, account or host configuration was installed or
changed. The initial pass did not execute Linux tests. The later explicitly authorized
unprivileged local Docker pass is recorded below; SSH and VM execution remain excluded.

Provisioning remains separately blocked on reviewed account/path vacancy checks,
a durable mutation/recovery journal, an independently approved confinement launcher,
process-pin lifecycle, and cleanup evidence. VM boot and physical provisioning
require separate approvals. No sudo/privileged execution instructions are provided.
The [shared-computer acceptance plan](https://github.com/oma-nest/omanest/blob/main/docs/shared-computer.md)
(real A→B→A login, offline expiry/counters, recovery and uninstall) remains unrun.

### Initial local results — 2026-12-30 (before alias review)

Native Cargo checks used `CARGO_NET_OFFLINE=true TMPDIR=/private/tmp`.
All final commands below exited zero. The earlier behavioral RED logs are retained
as `host-mode-240-red.log` and `host-mode-240-path-red.log`.

| Exact command/check | Result |
| --- | --- |
| `cargo fmt --all --check` | Passed |
| `cargo test --workspace --locked` | 103 tests + 2 compile-fail doctests passed; 19 tests belong to the new host crate |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Passed |
| `python3 -B -m unittest discover -s tests/account-preview -p 'test_*.py' -v` | 25 passed; Docker mocked |
| `python3 -B -m unittest discover -s tests/service-boundary -p 'test_*.py' -v` | 22 passed; Docker mocked |
| `git diff --check` and explicit untracked text whitespace/final-newline scan | Passed |
| Existing exact `RUST_SOURCES` staged into private temporary workspace, then `cargo check --workspace --locked` with offline Cargo | Passed; no Docker invocation and no source-allowlist change |

Both Linux architectures also passed this **compile/lint-only** command, run
separately with `TARGET=x86_64-unknown-linux-gnu` and
`TARGET=aarch64-unknown-linux-gnu` (the actual invocations used literal targets):

```sh
CARGO_NET_OFFLINE=true TMPDIR=/private/tmp RUSTC_BOOTSTRAP=1 \
  cargo clippy --locked -p omanest-host-probe-240 --all-targets \
  --target TARGET -Z build-std=std,panic_abort -- -D warnings
```

`-Z build-std` compiled against the already installed Rust library sources; this
is not execution of Linux tests. Three additional Linux-only tests compile for
socket credentials/pidfds, wire rejection and a real `openat2` mount-crossing
rejection. They did not run in that initial pass. Actual systemd NSS return behavior, helper timeout/
reaping, root-owned host-path traversal/binding and real process pin inspection
still require separately authorized Linux runtime validation. Portable tests
exercise real descriptor operations only on user-owned temporary fixtures and
mock the OS observations in the inspection orchestration.

Logs: `target/host-mode-240-{workspace-tests,clippy,linux-x86-clippy,linux-clippy,preview-python,boundary-python,fmt,diff-check,staged-check}.log`.
The preexisting uncommitted baseline tests and preflight work remain present; the
preflight's always-deny reason was renamed to
`offline_snapshot_cannot_authorize_host_provisioning` because host code now exists.
That initial pass used no privileged command, account/group creation, host service
invocation, SSH, Docker/VM execution, installation, commit, push, PR or Fizzy write.

### Alias/API review and unprivileged Linux execution — 2026-12-30

This follow-up changes only the new host component and its documentation. The
preexisting Docker probe, runner, source allowlist and preexisting worktree edits
were preserved. Raw home-string equality is no longer the sole collision test.
The new canonical-spelling checks and Linux descriptor checks above are both
required. The public library was removed; Cargo metadata lists exactly one `bin`
target. Runtime routing requires the exact explicit `--test-only` argument.

Native commands used `CARGO_NET_OFFLINE=true TMPDIR=/private/tmp`. Logs use the
prefix `target/host-mode-240-review-` and are ignored local evidence.

| Exact command/check | Observed result |
| --- | --- |
| `cargo fmt --all --check` | Passed (`fmt.log`) |
| `cargo test --workspace --locked` | 107 tests + 2 compile-fail doctests passed; 23 host tests (`workspace-tests.log`) |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Passed (`clippy.log`) |
| `python3 -B -m unittest discover -s tests/account-preview -p 'test_*.py' -v` | 25 passed, Docker mocked (`preview-python.log`) |
| `python3 -B -m unittest discover -s tests/service-boundary -p 'test_*.py' -v` | 22 passed, Docker mocked (`boundary-python.log`) |
| Existing exact `RUST_SOURCES` staged separately, then `cargo check --workspace --locked` | Passed offline; original Docker source allowlist unchanged (`staged-check.log`) |
| `CARGO_NET_OFFLINE=true TMPDIR=/private/tmp RUSTC_BOOTSTRAP=1 cargo clippy --locked -p omanest-host-probe-240 --all-targets --target aarch64-unknown-linux-gnu -Z build-std=std,panic_abort -- -D warnings` | Linux compile/lint passed (`linux-clippy.log`) |
| `cargo metadata --locked --offline --no-deps --format-version 1` | Host crate has only a binary target (`api-targets.json`) |
| `git diff --check` plus explicit untracked source/text whitespace and final-newline checks | Passed (`diff-check.log`) |

Linux runtime used the pinned local Docker context `desktop-linux`, verified to
use a local Unix socket (operator-specific path omitted). All Docker commands specified that
context and cleared inherited `DOCKER_*` variables. The arm64 Rust 1.100.1 Bookworm
image was pinned by immutable ID
`sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d`.
The observed kernel was `7.0.14-linuxkit` on aarch64. No accounts were created.
The runtime user/group was numeric `65532:65532`, with `--network none`,
`--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges=true`,
`--pids-limit 256`, `--memory 3g --memory-swap 3g --cpus 2`. Only disposable
container tmpfs storage was writable: `/work` (2 GiB, executable for Cargo build
outputs) and `/tmp` (64 MiB), both `nosuid,nodev`. There were no host mounts,
Docker socket mounts, published ports, added capabilities or privileged mode.
Container configuration was inspected before starting it. Execution had an inner
480-second timeout and outer 540-second timeout; Docker control calls had
30-second timeouts. Each exact created container was removed and its absence
read back, including after the failed first attempt.

Allowlisted workspace source bytes and vendored locked dependencies were streamed
as a tar archive over stdin, without a host mount or runtime network. The original
Cargo manifests and lockfile were retained. `cargo vendor --locked` downloaded
missing cached dependencies during preparation; this was not a host installation.
An offline vendoring attempt first failed on an uncached dependency; an attempted
reduced workspace staging also refused a locked lockfile change and was discarded.
The successful run used the full original workspace. The first container could
not execute Cargo build scripts on its default non-executable tmpfs and ran no
tests. The rerun explicitly made only `/work` executable; no host mount or
configuration changed. Both attempt logs and cleanup records are retained.

The container ran these commands successfully:

```sh
cargo test --workspace --locked --offline -- --nocapture
cargo build --locked --offline -p omanest-host-probe-240
```

Result: **118 workspace tests plus 2 compile-fail doctests passed**, including
**30 host-probe tests**. Ten preexisting privileged Linux tests remained ignored;
none was enabled. Four additional subprocess invocations implement the single
kernel-denial test and are not counted as extra workspace tests. Tests observed
real `SO_PEERCRED`/`SO_PEERGROUPS`/`SO_PEERPIDFD`, procfs and `openat2` behavior,
including symlink/missing-home denial, retained-home replacement denial and a
preexisting `/proc` mount crossing rejection. Disposable unprivileged subprocesses
applied their own seccomp filters to return `ENOSYS` for `openat2`, `EPERM` for
`pidfd_open`, and `ENOPROTOOPT` for `SO_PEERGROUPS`/`SO_PEERPIDFD`; the probe denied
all four paths. No kernel security setting outside those subprocesses changed.
Both `serve` and `client`, with and without `--test-only`, also exited unsuccessfully
under the unprivileged container identity. No host service path was provisioned.

Exact Docker argv, image/context and resource readbacks, per-source SHA-256 hashes,
archive hash, exit status and cleanup evidence are in
`target/host-mode-240-review-docker-evidence.json`; stdout/stderr is in
`target/host-mode-240-review-linux-runtime.log`. The local orchestration script is
`target/host-mode-240-review-runtime.py`. The failed first run uses the
`target/host-mode-240-review-attempt1-` evidence prefix. No custom Docker image,
volume or network was created; the pulled base image remains cached.

These are synthetic, unprivileged contract/kernel observations, **not account
provisioning, real login compatibility, parent authority or unattended setup**.
The co-located `approved`, `external_generation`, `current_generation` and
`non_admin` assertions still supply no independent authority. Actual systemd NSS
module behavior, helper timeout/reaping, root-owned fixed-path traversal/socket
binding and live confined mapped-account inspection remain unverified end to end.
Unknown systemd homes are not enumerated. Reviewed vacancy checks, independently
managed generations, a confinement launcher, durable freshness/counters, trusted
time, recovery/journal/cleanup design, and the shared-computer account-switching,
offline/reboot, parent-recovery and uninstall gates remain outstanding. The
existing Docker integration scenarios were not rerun in this follow-up.
No SSH, host account/configuration change, service installation, privileged VM,
commit, push, PR or Fizzy write occurred.
