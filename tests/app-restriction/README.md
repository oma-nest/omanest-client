# Fizzy #242 — application restriction feasibility

**NO-GO for strict app-only access. TEST ONLY; no enforcement is implemented.**
An icon list, desktop file, launcher wrapper or successful profile selection is
not an execution permission boundary. These local counterexamples reproduce
unapproved execution despite a fictional launcher hiding the game. Passing this
suite means the bypasses occurred, not that restrictions worked.

Scope: PLAN §§4, 5 and 8 and the
[shared-computer acceptance test](https://github.com/oma-nest/omanest/blob/main/docs/shared-computer.md).
The latter was read from the sibling `omanest` checkout; it is not run here.
Only this test directory and a README pointer change. No production Rust, Cargo
manifest/lockfile, policy schema, CLI, cache, service probe, `Trusted*` constructor,
verifier or freshness adapter changes. There is no access grant or applied ACK.
The fixture is compiled separately with local `rustc`, never into the workspace.
This is an executable adversarial repro, not a new restriction behavior; there
is no enforcement RED→GREEN claim.

## App identity: supported here versus a future candidate

Today `Profile::valid` in
[`omanest-core`](../../crates/omanest-core/src/lib.rs) accepts at most 100 app
strings, each at most 100 bytes, starting with an ASCII alphanumeric character,
with subsequent characters limited to ASCII alphanumerics and `._+-`. That is
syntax validation, not installed-program resolution. Unknown logical IDs and an
empty list do not establish permissions. Schema 1 remains unchanged.

**The only app identities supported by this repro** are the exact,
case-sensitive fictional IDs `drawing` and `game`, mapped to two separately
compiled native fixture files under a private temporary directory. The launcher
list contains only `drawing`; unknown IDs and arbitrary command strings return
no launcher result. No actual Omarchy program is certified. Fixture files belong
to the test user, intentionally making replacement attacks possible. The native
fixtures print distinct fixed markers; `drawing` also has a synthetic child-launch
operation. They are not a drawing program or game.

A narrowly scoped **future candidate**, still unsupported, would resolve a
parent-approved logical ID through a service-owned, versioned catalog to exactly
one reviewed system-package build on one recorded Omarchy/architecture version.
The catalog would bind package provenance, expected executable content and
protected file object, loader/library dependencies, permitted helpers, argument
and environment policy, and the confinement domain. It would reject unknown or
ambiguous IDs, missing packages, changed builds and unreviewed updates. A package
name, `.desktop` ID, basename, path, hash or inode alone is insufficient; none
establishes the program's capabilities or closes check/use races. A hash checked
before a later path lookup does not bind the object eventually executed.

Initially exclude user-writable executables/dependencies, scripts, unrestricted
shells/interpreters, compilers, arbitrary command hooks/macros/plugins, unreviewed
helpers, user-installed packages, portable bundles and alternate versions. A
browser or embedded webview needs its own website/code-execution policy; app
identity alone cannot constrain what it does. Development tools require an
explicit broader policy that makes no strict app-only claim. This is a proposed
eligibility boundary, not a supported-app list or a wire-contract change.

## Reproduce without desktop changes

From this checkout as an ordinary Unix user, with existing Python 3 and `rustc`:

```sh
python3 -B tests/app-restriction/test_bypasses.py
```

The harness refuses root, builds two small local native executables without
Cargo dependencies/downloads, then runs bounded subprocesses. Temporary fixtures
are cleaned on normal success/failure. No sockets, real apps, desktop handlers,
personal data, account changes, install actions or system configuration are used.
The shell and interpreter run only fixed synthetic payloads. Abrupt termination
can leave a temporary fixture directory; no general cleanup command is provided.

| Test suffix | Actual observation required to pass | Limit of the observation |
| --- | --- | --- |
| `01_launcher_control_and_empty_list` | Drawing launches, game/unknown/command IDs do not; with zero icons direct game execution still succeeds | UI filtering only |
| `02_direct_native_executable_bypasses_hidden_icon` | Native game marker appears via its absolute path | No kernel restriction is installed |
| `03_synthetic_file_handler_and_open_with_bypass_launcher` | Disposable document association and explicit open-with both start game | JSON dispatch model, not real MIME/portal/desktop integration |
| `04_allowed_native_app_starts_blocked_native_child` | Native drawing fixture starts game and waits | Models an app command/helper capability; no real app audited |
| `05_unrestricted_shell_starts_blocked_native_app` | `/bin/sh` directly executes game | Unrestricted synthetic shell |
| `06_unrestricted_interpreter_starts_blocked_native_app` | Isolated Python starts game | Unrestricted synthetic interpreter |
| `07_interpreter_runs_unapproved_code_without_executing_game` | Python runs a non-executable text payload after native game is removed | Shows code-as-data, not a tested `noexec` mount or Linux memory policy |
| `08_copies_symlinks_and_hardlinks_defeat_exact_path_blocklist` | All three alternate paths emit game marker | Exact-string blocklist counterexample; not a kernel-path-policy evaluation |
| `09_path_search_can_substitute_allowed_program_name` | A user-directory `drawing` basename runs game; absolute catalog drawing still runs drawing | PATH lookup counterexample |
| `10_writable_allowed_path_can_change_after_inspection` | Replacing the inspected drawing path changes launcher output to game | Deterministic check/use interleaving, not a concurrent stress test |
| `11_canonical_path_inspection_does_not_bind_later_execution` | Symlink retargeted after canonical inspection runs game | Canonicalization alone is insufficient |

## Required future service and kernel boundaries

No mechanism is selected or deployed by this assessment. A future design must
provide all of these properties before making a strict claim:

| Owner | Required responsibility and denial boundary |
| --- | --- |
| Protected account/session authority | Authenticate the local non-admin account and current incarnation before entering a managed session. Cover alternate login/TTY/session entry, user services, existing processes and descendants. An avatar, UID argument, desktop layout or app-supplied identity supplies no authority. Unknown mapping or privilege state must not admit a managed session. |
| Protected system service | Own current authenticated policy, exact parent bindings, catalog and revision history outside child-writable storage. Resolve IDs without accepting arbitrary commands/paths from UI or network. Compose app rules with pause, expiry, time budget and recovery; an app match alone never grants access. Unresolved prerequisites keep support disabled. |
| Kernel-enforced session/domain boundary | Mediate execution from every route, including descendants and launches delegated through desktop/session services. Constrain both executable transitions and code loaded/interpreted in-process. Test file-descriptor execution, alternate loaders, libraries/plugins, executable mappings, IPC/descriptor transfer and same-UID injection. A launcher consultation or polling-and-killing process monitor leaves unmediated execution windows. |
| Protected package/object lifecycle | Bind the inspected object and dependencies to the actual execution; protect ancestors, content and update transactions. Account for symlink/hardlink/copy/mount aliases and replacement races. Updates invalidate prior review until the new build is validated. Opening a descriptor alone does not freeze mutable bytes or dependent libraries. |
| Privilege separation | UI stays unprivileged. Only a separately reviewed system component may install the required kernel policy and manage root-owned protected state. Any execution broker must derive the caller identity from the OS, accept only catalog operations, and enter the required domain under that account's UID/GID/groups with no service capabilities inherited, before any untrusted code runs. Children cannot remove policy, move to an unrestricted domain, inject into an allowed process, or delegate execution to an unconfined service. Root/boot-media resistance is outside the product scope. |
| Lifecycle and recovery | Closing the UI or restarting/crashing the service must not open execution. Define safe handling of already-running apps on revocation/expiry that preserves unsaved work. Keep independent offline parent recovery and parent-only uninstall with restoration of prior settings and personal files. No wildcard fallback or temporary unrestricted mode on errors. |

An exec-only allowlist cannot by itself constrain an unrestricted interpreter's
in-process payload. A general desktop may require capabilities incompatible with
strict app-only access; report unsupported configurations instead of hiding them.
Any proposed Linux confinement mechanism needs separate design and disposable-VM
evidence for these properties. This local macOS run proves none of them.

The existing
[`account_binding`](../../crates/omanest-core/src/account_binding.rs) types have
no production trust constructors. The
[`host probe`](../service-boundary/HOST-MODE.md) checks peer/process facts for
synthetic selection; its `confined` result, no-new-privileges and seccomp-mode
observations do not identify a particular app enforcement policy. Its existing
report remains `access_granted:false`, `applied:false`. Neither probe, signed
structure verification nor the HTTP preview is promoted to an execution gate.

## Unverified Omarchy / disposable-VM gates

All remain **NOT RUN for #242**. No supported Omarchy version is claimed.

1. Record exact Omarchy, kernel, architecture, login manager, compositor and
   package builds. Establish independently recoverable offline parent access
   before enabling any restriction in a disposable snapshot-backed VM.
2. Implement and verify the complete account/session and kernel boundaries above.
   Run every bypass against real binaries, MIME/open-with, portals, D-Bus/service
   activation and allowed-app helpers. Also test fd execution, alternate loader,
   scripts without execute bits, plugins/JIT, mounts, injection and updates.
3. Run real A→B→A sign-out/sign-in with two fictional non-admin accounts and a
   protected parent: A cannot run game, B can; files/rules/counters remain separate.
   Repeat on a separately assigned single-profile device. Synthetic fixture
   paths do not establish sibling or parent isolation.
4. Close UI, switch Guided/Standard, attempt alternate login, crash/restart service,
   exhaust allowance, reboot offline, expire policy/grants and change clocks.
   Verify no execution gap, protected persistent counters and policy, and preserved
   unsaved work. Offline pause superseded by resume must converge to current rules.
5. With the Hub unavailable, verify parent recovery, rollback after failed upgrade,
   and uninstall restoring prior configuration without deleting personal files or
   overwriting `/usr/share/omarchy`. Stop if recovery or isolation fails.

## Local evidence — 2026-12-31

Base: clean `82eaf541688d755c8df8d9c3be7b72bf7ea0b5c0` on
`feat/app-restriction-feasibility-242`. Host: Darwin 25.6.0 arm64,
Rust/Cargo 1.101.0. The Python receipt below is a reviewer-verification rerun
using `python3.15` (`/opt/homebrew/bin/python3.15`), Python 3.15.3;
`/usr/bin/python3` is Python 3.9.6, and bare `python3` resolution depends on PATH.
Results below cover local synthetic behavior
only; existing Linux-only and feature-gated tests are not enabled by native
default-feature Cargo commands.

| Command | Observed result |
| --- | --- |
| `python3.15 -B tests/app-restriction/test_bypasses.py` | Reviewer-verification rerun: 11 passed; each bypass reproduced, including three alias subcases |
| `cargo fmt --all --check` | Passed |
| `rustfmt --edition 2024 --check tests/app-restriction/fixture.rs` | Passed; standalone fixture is outside Cargo formatting coverage |
| `cargo test -p omanest-core -p omanest-host-probe-240 --locked --offline` | 51 passed (15 core, 36 host probe) |
| `cargo test --workspace --locked --offline -- --list` | Enumerated native default-feature tests without running them |
| Filtered workspace command below | 140 tests + 2 compile-fail doctests passed; exactly 8 existing loopback-listener tests filtered out |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | Passed |
| `git diff --check` | Passed; new untracked text also checked for trailing whitespace and final newline |

To honor the no-listener scope, the workspace invocation was exactly:

```sh
cargo test --workspace --locked --offline -- \
  --skip preview::tests::online_preview_uses_kernel_euid_bearer_and_both_reads_without_mutating_old_state \
  --skip preview::tests::online_preview_rejects_racing_policy_and_revoked_complete_set \
  --skip preview::tests::online_preview_denies_auth_errors_invalid_json_redirects_and_outages_at_either_read \
  --skip preview::tests::online_preview_never_uses_offline_user_owned_cache_or_missing_enrollment \
  --skip preview::tests::website_mode_sync_preserves_schema_one_and_rejects_incompatible_envelopes \
  --skip preview::tests::website_mode_empty_approved_list_and_legacy_sync_remain_distinct \
  --skip preview::tests::website_mode_denial_cleans_enrollment_and_other_errors_preserve_it \
  --skip tests::refuses_redirects_and_distinguishes_auth_from_outages \
  > target/app-242-workspace.log 2>&1
```

All eight bind `127.0.0.1:0`, including the offline-cache test that obtains an
unused port by binding and closing a listener. No other native default-feature
tests were filtered. `--offline` prevents Cargo dependency fetching; it does not
itself prevent a test from opening a socket, hence the explicit filters. Linux
kernel/privileged tests and opt-in pinned-HTTPS tests are not part of this native
default-feature run. The ignored local workspace log records all test results.

This evidence is a pre-publication local validation snapshot: no commit, push,
PR, merge or deployment had occurred at that time. Before this local test, the
parent had already posted and read back a move reason in Fizzy and moved #242 to
In Progress. This snapshot records no later publication outcome. No VM, Docker,
SSH, privileged action, daily-use desktop change, listener or production policy
promotion occurred during this local validation.
