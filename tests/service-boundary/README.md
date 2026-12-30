# Fizzy #240: synthetic protected service-boundary probe

**TEST ONLY — NOT ENFORCED.** This is a small Linux service/client experiment, not policy enforcement or a supported Omarchy integration. Only fictional fixtures and ordinary local Docker containers are used. No VM, host installation, household service, sibling checkout, Hub, published port or host bind mount is needed.

The current [local-account inspection contract and evidence](ACCOUNT-IDENTITY.md) adds protected external generation pins and local account checks. Historical evidence below describes earlier source snapshots. Docker user identities are not Omarchy login sessions.

The separate [physical-host preflight rejection and design](HOST-PREFLIGHT.md)
validates only bounded offline synthetic observations. It always denies setup and
access; privileged setup/cleanup remain unimplemented.
It neither collects host data nor changes the Docker runtime or helper.
A [separate host-mode component](HOST-MODE.md) now implements fixed host paths,
NSS checks and process-bound inspection. It has local fixture tests and Linux
cross-compile checks; physical provisioning and actual login remain unverified.

## Design choice

Three options were considered: extending the existing unprivileged HTTP preview, wiring a general protected service to Hub policy, and a distinct service-boundary probe. The first cannot protect state against the caller; the second lacks authenticated policy/approval delivery and durable freshness inputs. This probe tests the IPC and filesystem boundary without promoting either source to production authority. Existing `Trusted*` private fields and constructors remain unchanged.

The root-in-container service and unprivileged UI run in separate containers. The UI shares the **test service's PID namespace**, so the service can inspect the connecting process through `/proc`; this is test plumbing, not desktop account/login integration. Runtime networking is disabled. All capabilities are dropped, no-new-privileges is enabled, roots are read-only, and no host resources are mounted. The third container supplies a synthetic admin-group negative test.

- `/state` is root:root `0700`, mounted only by the service. Its fixture, account pins and external-generation registry must each be root:root `0600`, regular, unlinked elsewhere and at most 64 KiB. Symlinks, FIFOs, unsafe directories/modes, missing/malformed files and oversized inputs deny without a cached fallback. The root harness replaces synthetic fixture files atomically. There is no service write/update request.
- `/probe` is root:2400 `2750`; the socket is root:2400 `0660`. The UI mounts this volume read-only and cannot create, replace or remove entries. Group 2400 permits socket connection, not filesystem mutation. The root service checks directory/socket ownership and modes before binding, and locks the private state directory against another service process.
- The only request is exactly `SELECT\n`, followed by EOF. Requests are capped at 128 bytes and a total two-second read deadline. Identity fields, update operations and extra CLI arguments are rejected. The server obtains credentials on the **accepted connection**, never from the request or environment.
- Two fixed worker threads reserve one in-flight request each for kernel UIDs 1001 and 1002 with GID/groups 2400. A busy flag covers handoff through socket close: the single-slot handoff channel cannot queue a second request behind an active one. The acceptor does not wait for worker capacity, request bytes or response space; invalid/saturated admissions receive a best-effort nonblocking denial or a closed connection, never a selection. There are at most two admitted sockets plus one being routed/rejected, with a requested kernel listen backlog of eight. No per-request threads or child processes are created. The existing full peer, process pin and fixture checks still determine selection; admission is not authorization.
- `SO_PEERCRED` supplies UID/GID/PID, `SO_PEERGROUPS` supplies connection-time supplementary groups, and `SO_PEERPIDFD` supplies an exact process reference. Unsupported kernel facilities or inaccessible process metadata deny. The service checks the live peer before and after inspection, matching all real/effective/saved/filesystem IDs, supplementary groups, zero capability sets/bounding set, no-new-privileges and seccomp filtering. Only synthetic UIDs 1001/1002 with the exact group set `[2400]` are candidates. Unexpected groups are rejected rather than interpreted through a partial admin-group list.
- Root-only test provisioning reads `/proc` directly to pin the fixture's UID to PID, start ticks and container-kernel boot ID. The UI sends no registration identity. New processes using the same UID require a new fixture; a process restart does not inherit an old pin. This deliberately narrow process-incarnation test is **not** durable OS account-incarnation tracking or resistance to administrator access, same-UID process injection or transferred descriptors.
- The full mapping set must have unique UIDs, PIDs and profiles, exact device/policy/profile pins, and approval enabled. Every mapped process must still be live, have the pinned start ticks and meet the same privilege restrictions; pidfds are retained through the response check. A stale or privileged mapping for the other UID also denies selection. Missing, duplicate, foreign, revoked, stale and invalid inputs deny. While running, the service remembers only fully validated fixture generations and policy revisions, rejecting rollback and changed bytes at a previously accepted generation. A shared mutex serializes protected-input rereads, final peer/expiry checks and both history anchors, after initial request/fixture reads and parsing and before socket writes; poisoning denies. Both anchors advance together after all mapping/process/expiry and history checks, before a worker writes a selection response; a failed response write retains them. An older concurrent snapshot cannot commit after a newer accepted generation. Rejected fixtures do not advance either anchor, so a corrected valid fixture at the same generation can select without restart, provided it satisfies the last accepted history. These anchors are **memory only**; restoring the entire fixture and restarting the service can roll them back. A rejected revocation is not a remembered revocation anchor; the current revoked fixture denies on every read, without a cached selection fallback.
- Successful responses contain one synthetic profile and explicit `test_only:true`, `access_granted:false`, `applied:false`. After two monotonic minutes from service start, all selections deny until restart. This is a bounded inspection window, **not offline authorization expiry**. No authentic protected rollback-resistant policy exists here, so no access is granted at any time. Restart/revocation tests do not establish durable anti-rollback or cancel an overlapping already-read response.

No app/web/time blocking, session/login isolation, counters, production parent approval/recovery, uninstall support or Omarchy enforcement is implemented or claimed. The shared-computer acceptance plan remains unrun.

The fairness claim is narrow: a partial-request stall in one admitted UID slot does not consume the other UID's slot or hold the history mutex. A caller can still monopolize its own UID's slot, including against another process with the same UID. Both busy slots deny additional work. Connection floods can contend for the acceptor/kernel backlog, and scheduler delays or protected-file I/O can delay both workers. This is not general starvation resistance or a hard response-time guarantee. Responses may be delivered out of commit order; concurrency does not cancel an overlapping already-read selection or revocation.

## Run and scope

```sh
cargo fmt --all --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
python3 -B -m unittest discover -s tests/account-preview -p 'test_*.py' -v
python3 -B -m unittest discover -s tests/service-boundary -p 'test_*.py' -v
python3 -B tests/service-boundary/run.py \
  --client-source /absolute/path/to/omanest-client-service-240 \
  --report target/service-boundary-report.json
git diff --check
```

On the host, set `TMPDIR` to the owned `0700` `~/.hermes/cache/scratch` for Cargo temporary test files. The runner reuses the existing account-preview harness's tested scratch validation, local Unix-socket Docker preflight, endpoint pinning and source allowlist staging. It rejects remote contexts/hosts before staging and pins every Docker call, interactive client session, build and cleanup to the verified endpoint. It uses the built-in `default` builder. It never changes the saved Docker context. The current uncommitted source is staged under private scratch and fingerprinted; no Git export, commit or push occurs.

`SOURCE_PATHS` includes the shared `RUST_SOURCES` and enumerates exactly 37 source files.
Additional matching files never enter the context or fingerprint. Missing or unsafe
required inputs fail before copying; future source additions require allowlist review.

The random project has three containers and three named volumes, with no network. Inspect checks verify the exact shared PID namespace, private state mount, read-only UI socket mount and exact account-database volume. The disposable `/etc` volume is writable only in the root service container so the harness can test real local passwd deletion and UID reuse; both caller containers mount it read-only. The build runs locked Linux workspace Rust tests, explicit ignored InspectionStore service tests, formatting and workspace Clippy, then compiles the service/client binary. Base images use version tags and dependency versions use `Cargo.lock`; this is not a bit-identical image-build claim. Dependency downloads can occur during the build. Runtime data stays within disposable containers/volumes.

The scenario/build deadline is 900 seconds, individual commands are bounded, and interactive reads have total deadlines. Cleanup runs after handled failures/signals, removes only this project's resources, and checks the project labels and exact `<project>-probe:latest` tag before recording PASS. SIGKILL, host loss or unavailable Docker can prevent cleanup; use the printed project identifier for scoped recovery, never global prune. The JSON report records source fingerprint, project and passed phases only after scenario and cleanup success. A prior report is not evidence for later edited source; compare its fingerprint.

The requested report path is invalidated before source validation or preflight.
Complete success JSON is flushed to a private sibling temporary file and atomically
renamed after both project and staging-directory cleanup. Failed reruns cannot leave
an earlier success at that path. Preserve earlier evidence under separate report names.

## TDD evidence

Development on 2026-12-29 used these actual RED→GREEN steps:

- Selector: deny-all stub produced 1 failure / 2 passes. UID-only selection made the positive test pass and produced 2 rejection-test failures. Complete validation passed all 3 tests.
- Protocol, process privilege assessment and volatile generation history: permissive stubs produced 3 failures / 3 passes; implementation passed all 6.
- Linux accepted-socket credential test: the credential stub produced 1 failure / 6 passes inside Docker; actual kernel credential calls passed. The test also checks availability of a live kernel peer pidfd.
- Policy history: a permissive higher-generation path produced 1 failure / 6 passes; retained-policy validation passed all 7 host probe tests.
- Runner namespace inspection: accepting any container PID namespace produced 1 Python failure / 3 passes; comparison against the exact service container ID passed all 4.
- Complete process set: a Docker negative case first exposed selection for B despite a stale process pin for A. Inspecting and retaining pidfds for every mapped process made that case pass.
- Cleanup resilience: a new broken-session test produced 1 error / 4 passes because it prevented Docker cleanup. The corrected runner still removes and reads back project resources, then reports the session error; all 5 runner tests pass.
- History correction after independent review: the actual Docker scenario rejected a higher-generation duplicate-UID fixture, then failed when its corrected valid fixture at the same generation was also denied. This was reproduced before changing Rust code (project `omanest-boundary-240-32e2812a9d8f`, source `07bcab270d274839e1a04175463ba87c49cd0f418b5369d2ecc8feed685a8b6c`); scoped cleanup passed and no success report was emitted. The regression now checks 12 invalid fixture variants followed by valid same-generation corrections in the same running service, including an invalid mapping carrying a newer policy and a stale process pin for the other UID. It separately checks true rollback, a changed previously valid same-generation fixture, and restoration of the exact accepted fixture. Rust history tests also cover either rejected anchor leaving the other unchanged.

Integration also exposed and corrected duplicate supplementary groups in the harness and bounded request draining for malformed requests. These were observed test failures, not evidence that the earlier intermediate versions were secure or usable.

## Earlier verification — 2026-12-29 (before history correction)

On `feat/protected-account-boundary-240`, host Rust 1.101.0 / Python 3.15.3, Docker Engine 29.10.2 through a verified local Unix socket (operator path omitted):

- `cargo fmt --all --check`: passed.
- `cargo test --workspace --locked`: **44 passed**, zero failures, with `CARGO_NET_OFFLINE=true` and `TMPDIR=$HOME/.hermes/cache/scratch`.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: passed with the same environment.
- Docker Linux build with Rust 1.100.1: **8 probe Rust tests passed**, including real accepted-socket kernel credentials/pidfd; workspace formatting and Clippy passed; release binary built from the staged current source.
- Python discovery commands above: **20 existing runner tests + 5 new runner tests passed**. Python AST and Compose JSON parsing passed; the runner's pinned `docker compose config -q` passed.
- `git diff --check` and separate whitespace checks for every new file: passed.
- Actual local service-boundary smoke: **passed**, including UID 1001/1002/root/unknown, a pinned admin-group process, spoof/tamper attempts, unsafe fixture inputs, complete-set and revision rejection, same-UID process replacement, restart/revocation and a real two-minute expiry wait. Runtime had no network and every response granted no access and reported nothing applied.

Earlier project: `omanest-boundary-240-d828a22aa33e`. Source fingerprint: `8d5663844fe82e863d4a3d6cdd94b30725614dffbc87eec4402431a07bc46617`. The earlier local report is `target/service-boundary-report.json`. A separate pinned readback confirmed **zero project containers, volumes and networks**, absence of the exact `omanest-boundary-240-d828a22aa33e-probe:latest` image tag and no project staging directory. That report fingerprint matched the then-current code; it does not cover the history correction below. Documentation is outside the source fingerprint allowlist.

Only this worktree was edited. No VM/QEMU, host privileged installation, remote household host, deployment, Fizzy write, commit, push or PR operation occurred. No production enforcement, authenticated authority, durable account identity/anti-rollback, login integration, recovery or uninstall support was tested or established.

## History-correction verification — 2026-12-29

Host checks used `TMPDIR=$HOME/.hermes/cache/scratch` and `CARGO_NET_OFFLINE=true`:

- `cargo test --locked -p omanest-boundary-probe`: **8 passed**.
- `cargo fmt --all --check`: passed.
- `cargo test --workspace --locked`: **45 passed**, zero failures.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: passed.
- `python3 -B -m unittest discover -s tests/account-preview -p 'test_*.py' -v`: **20 passed**.
- `python3 -B -m unittest discover -s tests/service-boundary -p 'test_*.py' -v`: **5 passed**.
- `git diff --check` plus whitespace checks of untracked probe source, harness and documentation: passed.

The GREEN run used:

```sh
python3 -B tests/service-boundary/run.py \
  --client-source "$HOME/examples/omanest-client-service-240" \
  --report target/service-boundary-history-report.json
```

The Docker build's focused Linux `cargo test --locked -p omanest-boundary-probe` passed (8 pure tests plus the accepted-socket credentials/pidfd test), as did its workspace formatting, Clippy and release build. The full 900-second-bounded smoke passed all regression scenarios, privilege/identity/tamper checks, restart/revocation checks, the actual two-minute expiry and scoped cleanup. Project: `omanest-boundary-240-e32be10fdf48`; source fingerprint: `eb73de3266ddef47d9880a0e51f24a2b24bd23cd0e4b13c2433e76735c2f48c3`. The separate report above preserves the earlier report. An independent readback pinned to a verified local Unix socket (operator path omitted) confirmed zero project containers/volumes/networks, no exact project image tag and no staging directory for both RED and GREEN projects. The GREEN fingerprint was independently recomputed and matches the current source.

The fix changes only the history update and its ordering, regression scenarios/tests and documentation. Peer credentials, process privilege checks, scratch validation, Docker preflight/endpoint pinning and scoped cleanup are unchanged. History is committed before returning a selection to the writer, including when delivery subsequently fails; this does not claim to cancel an overlapping already-read response or authenticate the fixture.

No requested checks were blocked. The shared-computer VM acceptance plan, production account switching, offline authorization/recovery and uninstall remain unrun and unsupported. Work stayed local with no commit, push, PR, Fizzy write, remote host connection or host/VM installation.

## Bounded-worker fairness verification — 2026-12-29

The Linux Docker regression was added before changing the serial service. UID 1001 sent a partial `SE` request without EOF; the existing pinned UID 1002 client had to select B within 1.5 seconds, before the stalled connection's two-second read deadline. The serial service failed at **2.131 seconds**. RED project: `omanest-boundary-240-dc1283ec2300`; source fingerprint: `357271a7b310358ab9791e9f9a57ddca21f6e55fd5f658a1964876d4f93ece6d`. Cleanup passed and no RED success report was written.

The fixed-worker GREEN run selected B in **0.307 seconds**, including Docker client startup and the deliberate 150 ms stall setup. It also held 16 excess sockets open for each saturated UID, required denial/close within 750 ms, checked the pinned caller's denial when its own slot was busy, and checked B could still select while A was busy. With one and both slots occupied, `/proc` showed exactly three service threads (acceptor plus two workers), no service child processes and descriptor counts within the asserted baseline bounds. After the stalls expired, both pinned clients selected again and thread/descriptor counts returned to baseline. A Linux Rust socket test separately checks that 32 additional dispatches cannot queue behind a busy worker while the other worker responds.

Both clients now send requests before either response is consumed for the invalid-fixture and same-generation-correction cases. All 12 correction variants, true rollback, changed accepted bytes, exact accepted restoration, identity/privilege/spoof/tamper cases, unsafe fixtures, restart/revocation and the actual two-minute expiry passed. Every decoded response retained `test_only:true`, `access_granted:false`, `applied:false`. Existing `Trusted*` inputs remain disconnected.

Commands and results for the final source:

- With `TMPDIR=$HOME/.hermes/cache/scratch` and `CARGO_NET_OFFLINE=true`: `cargo fmt --all --check`, `cargo test --workspace --locked` (**45 passed**) and `cargo clippy --workspace --all-targets --locked -- -D warnings`: passed.
- The Dockerfile ran Linux `cargo test --locked -p omanest-boundary-probe` (8 pure tests and 2 Linux socket/worker tests), workspace formatting and Clippy, and the release build: passed. An intermediate build failed on an unavailable `TrySendError::into_inner` helper; explicit variant matching fixed it before GREEN.
- `python3 -B -m unittest discover -s tests/account-preview -p 'test_*.py' -v`: **20 passed**. The equivalent `tests/service-boundary` discovery: **7 passed**.
- `git diff --check`, whitespace checks covering untracked probe/harness/docs, Python AST checks and Compose JSON/config validation: passed.
- Actual local run: `python3 -B tests/service-boundary/run.py --client-source "$HOME/examples/omanest-client-service-240" --report target/service-boundary-fairness-report.json`: passed all scenarios and scoped cleanup.

GREEN project: `omanest-boundary-240-1540c0df67c6`; source fingerprint: `d309d063959f0e236285885532391acff5e250a8135abccb3e639ab2f30e4dde`. [Local success report](../../target/service-boundary-fairness-report.json). An independent readback pinned to a verified local Unix socket (operator path omitted) confirmed zero project containers, volumes, networks, exact image tags and staging directories for RED, the intermediate build failure (`omanest-boundary-240-c99774bac14d`) and GREEN. The final source fingerprint was independently recomputed and matched the report; README files are outside its source allowlist. Scratch validation, local Docker preflight, endpoint pinning, container isolation and scoped cleanup protections remain unchanged.

This demonstrates the specific cross-UID stalled-reader case, bounded saturation and preserved history behavior; it does not establish general starvation resistance. Same-UID denial, connection floods, scheduling/I/O delays and out-of-order response delivery remain limitations described above. Only this worktree changed. No commit, push, PR, deployment, VM, host privileged installation, remote-host connection or Fizzy write occurred. Production account switching, offline authorization/recovery and uninstall remain untested and unsupported.
