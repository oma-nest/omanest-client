# Fizzy #240 Docker account-preview evidence

This runner exercises the actual `omanest account-preview` binary built from the supplied uncommitted client source, against the actual Hub built from the supplied uncommitted Hub source. It uses fictional data only. It is a preview selection test, not a desktop protection test.

From the client worktree, replace the example source paths below with absolute paths to your client and Hub #240 checkouts:

```sh
python3 tests/account-preview/run.py \
  --client-source /absolute/path/to/omanest-client-240 \
  --hub-source /absolute/path/to/omanest-server-240 \
  --report target/account-preview-report.json
```

Python 3 and local Docker with Compose/BuildKit are required. The source paths must be explicit absolute directories. The runner never invokes a host client binary or modifies either source checkout. It snapshots allowlisted source, including uncommitted changes, and prints source SHA-256 fingerprints. Dependencies and base images use the committed lockfiles and Dockerfile version tags; image tags are not immutable digests, so this is a reproducible scenario, not a bit-for-bit reproducible build. Hub's Dockerfile runs its Go tests/vet during build; its historical migration test skips when Git history is absent from the source-only context.

Source allowlists name exact files in `run.py`; no source globs expand at runtime.
Additional matching Rust, Go, Python, JSON or web files are excluded from staging
and fingerprints. Missing/nonregular required files and symlinked path components
fail before copying source bytes. New build inputs require explicit allowlist review.
The current feature workspace includes the probe and verifier crates in the shared
Rust list.

Staging and Python test fixtures use only `$HOME/.hermes/cache/scratch`, explicitly ignoring the default tempfile location. `HOME` must match the effective account's registered, absolute home without symlink aliases. Path components must be directories owned by that account (root is also trusted above the home), with no group/other write permission. Missing `.hermes/cache/scratch` components are created with mode `0700`; the scratch root itself must be owned by the account and exactly `0700`. Unsafe existing paths fail closed without permission repair or a fallback directory.

Before creating a staging directory or reading source bytes, the runner asks the installed Docker CLI to inspect its effective context with the caller's unchanged environment (including `DOCKER_CONFIG`, `DOCKER_CONTEXT` and `DOCKER_HOST`). It requires one well-formed context with an absolute `unix:///` endpoint backed by a local socket, including Docker Desktop's socket, and checks daemon availability. SSH/TCP endpoints (even loopback TCP), explicit nonlocal `DOCKER_HOST` settings, malformed/unavailable contexts and unavailable sockets/daemons fail closed. These read-only preflight commands each have a ten-second timeout; failure prints a fixed diagnostic without subprocess output.

Every subsequent Docker call, including cleanup, receives the verified endpoint through an explicit `--host` and a captured environment with context/TLS overrides removed. Builds explicitly select Docker's built-in `default` builder; inherited BuildKit endpoints, builder selections and Compose environment-file/bake overrides cannot redirect source to a different builder. The runner does not change the user's saved context or builder. This checks the local socket boundary; it assumes the local Docker installation and socket owner are trusted.

The synthetic runtime has three containers: Hub, shared desktop and sibling desktop. All use a read-only root filesystem, no added capabilities, no-new-privileges and bounded memory/CPU/PIDs. The network is internal with no host published ports; only project-scoped named volumes are mounted. There is no host socket, privileged mode, host account creation, host client installation, VM or external/household service access. The loopback relay forwards bytes to the test Hub without manufacturing responses or logging requests. `docker exec --user` supplies the process's kernel effective UID; no identity argument is passed to the client.

The runner checks:

- Local parent claim/login and actual CLI enrollment, missing approval/enrollment denial and root denial.
- Approved 1001→A, 1002→B, 1001→A with different apps, sites, minutes and layouts; spoofed UID/user environment has no effect, and `--uid` is rejected.
- Root denial even with synthetic enrollment and spoofed identity environment; an enrolled unmapped UID is denied.
- Stale approval updates, duplicate UID/profile mappings and sibling-profile approval attempts fail without modifying the set.
- A sibling device token paired with the main device ID is rejected; the sibling's independent approved selection works.
- Policy edits invalidate the whole set; refreshed exact pins preserve A's pause/25 minutes and B's 90 minutes.
- Explicit revocation, stale reapproval and complete replacement omitting B deny selection as appropriate.
- Preview leaves the original schema-1 state unchanged; old `profiles` and `sync` commands still work.
- Offline preview denial even with readable cached policies; restart retains the Hub's current mappings.
- Device revocation denies both UIDs; re-enrollment requires fresh approval; sibling selection remains independent.
- Both device `applied` values remain zero throughout the scenario's final state.
- Cleanup removes only the random project's containers, network, volumes and image tags. Before reporting PASS, independent readback checks the Compose project label for containers/networks/volumes and the exact `<project>-hub:latest` and `<project>-desktop:latest` image references (sibling shares desktop). A remaining tag or failed/unavailable Docker readback fails cleanup. No global prune is used; unrelated tags and build cache are not removal targets.

Only synthetic device credentials are copied between private UID directories to exercise the same enrollment. Secrets travel in captured stdin/stdout within test plumbing, never arguments or environment. The runner does not print them and checks both CLI output streams against known secrets. No enrollment files or databases are retained. The optional report contains source fingerprints, nonsecret project name, passed phases and limits.

When `--report` is supplied, any previous report at that path is removed before
source validation or Docker preflight. Success JSON is written to a private sibling
temporary file, flushed and atomically renamed only after scenario, project cleanup
and staging-directory cleanup succeed. A failed rerun leaves no old success report;
use a different path when retaining historical evidence.

The build/scenario deadline is 900 seconds, each command also has a timeout, and cleanup is separately bounded. Normal failure and handled SIGINT/SIGTERM/SIGHUP run cleanup. SIGKILL, host failure or unavailable Docker can leave resources; the printed unique project name identifies them for explicit project-scoped removal. Never use global Docker cleanup.

## TDD and verification

On 2026-12-29, macOS arm64 Rust/Cargo 1.101.0:

- Cleanup image-readback follow-up: the earlier runner requested image removal with Compose `down --rmi all`, but its own independent readback covered only containers/networks/volumes. Three new regression tests first produced **9 failing cases/subcases** while the original **17 tests passed**; after exact-tag readback was added, the same Python discovery command passed **20 tests**. Coverage includes both exact tags, unrelated/similarly prefixed tags, bounded cleanup after the scenario deadline, retained images, nonzero Docker exits, missing Docker and timeouts. Cleanup PASS is withheld on every readback failure.
- After the cleanup fix: `cargo fmt --check`, `cargo test` (**37 passed**) and `cargo clippy --all-targets -- -D warnings` passed with `CARGO_NET_OFFLINE=true` and `TMPDIR=$HOME/.hermes/cache/scratch`. `git diff --check` and checks of the new harness files passed. The full Docker integration passed from `$HOME/examples/omanest-client-240` and `$HOME/examples/omanest-server-240`, with `DOCKER_HOST` explicitly set to the verified local Unix socket and context/TLS overrides unset. Project `omanest-240-b25f3eaacc47` independently read back **zero containers, volumes, networks and both exact image tags** after cleanup; separate queries confirmed the same and no staging directory remained. `target/account-preview-cleanup-report.json` records the passed phases and source fingerprints (client `dd67bd298e04a902d968407b93cedf5e0e4c79514c491aa6cf7185c188b04ed1`, Hub `8f84934385cc1a539d9a3a947561668b444a1c4f69ba2422827f104e8c1b7d44`). No sibling source edits, global prune, remote-host access, commits, pushes or PR actions were performed.
- Scratch-path hygiene follow-up: TDD first exposed three missing explicit-directory assertions and missing-helper errors in four new scratch tests. After implementation, the same Python discovery command passed **17 tests** (the original 13 local-Docker tests plus four scratch tests). Coverage includes private creation/reuse, unsafe ownership/modes, symlinks/non-directories, untrusted/aliased homes and explicit staging independent of `TMPDIR`. `cargo fmt --check`, `cargo test` (**37 passed**), `cargo clippy --all-targets -- -D warnings` and `git diff --check` passed. Cargo ran offline with `TMPDIR` set to the protected scratch root. No Docker integration rerun or remote action was performed for this path-only change; Docker evidence below predates it.
- Local Docker preflight regression suite: `python3 -B -m unittest discover -s tests/account-preview -p 'test_*.py' -v`. Before implementation, **13 tests produced 36 failing cases/subcases** (staging was reached without verification); afterward **13 tests passed**. Mocked subprocesses and disposable Unix sockets make these tests independent of a daemon. They cover SSH/TCP hosts and contexts, conflicting settings, malformed/missing context data, command failure/timeout, missing/non-socket endpoints, unavailable local daemons, local/Desktop acceptance, and pinned build/cleanup despite later environment changes. No remote Docker connection is made by these tests.
- After the preflight fix: `cargo fmt --check`, `cargo test` (**37 passed**), `cargo clippy --all-targets -- -D warnings`, Python AST/Compose JSON parsing and `git diff --check` passed. The complete runner passed against the explicit local worktrees above using Docker Desktop's verified Unix socket. Separate project-filtered read-back queries found no containers, volumes, networks or image tags; its staging directory was also absent. Current source fingerprints matched the completed report.
- Twelve new selector tests: **12 failed** against an intentionally incomplete first-profile selector, then **12 passed** after complete validation.
- Four online tests: **4 failed** against a cache-only stub, then **4 passed** with fresh bearer policy/approvals reads and kernel EUID selection. They exercise 401/403/500/redirect/malformed response rejection at either request, mismatch/revocation and offline denial. A fake-Hub nonblocking socket fixture needed correction before GREEN; that failure was test plumbing, not protocol evidence.
- CLI contract test: **1 failed** before the command existed, then **1 passed** with the command/label and rejected identity arguments.
- `cargo fmt --all --check`: passed.
- `cargo test --workspace --locked`: **37 passed, 0 failed** (including the prior 20 tests).
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: passed.
- Python AST/script syntax and JSON parsing checks: passed. `docker compose config -q`: passed inside the runner with explicit staged paths.
- `git diff --check`: passed.
- Actual local Docker account-preview run: passed; all listed scenario phases and bounded project cleanup completed. Docker Engine 29.10.2; client Linux build uses Rust 1.100.1. The generated report records the exact source fingerprints and project for each completed run.

The tests do not establish authenticated transport, linearizable selection, protection against malicious loopback responses or whole-database rollback, non-admin identity checks, account/login isolation, OS enforcement, boot persistence of protected counters, offline expiry, parent recovery or uninstall. Root denial and numeric UID selection in a container are narrower than these guarantees. The trusted `account_binding` module has no production constructors and remains disconnected. No protected service is being simulated or claimed.
