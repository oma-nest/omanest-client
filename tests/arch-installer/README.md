# #249 local verification record

2027-01-01, Darwin arm64, Python 3.15.3, Homebrew Rust/Cargo 1.101.0.
The clean starting branch was `feat/arch-installer-249`, HEAD
`2d74a519c5ec0c0b200ac97a115394fae5a9371d`, as requested. The local `main` ref
had already moved to `6a2ab894`; no fetch, reset or rebase was performed. Only
this worktree and user-owned private scratch were used for outputs.
At the time of these local checks, no commit, push or PR had been made. See the [artifact contract](../../packaging/arch/README.md).

## Test-first evidence

Each vertical cycle ran RED before implementation, then the same test assertions
GREEN. Logs are local ignored files in `target/arch-installer-249/`.

| Cycle | RED evidence | GREEN evidence |
| --- | --- | --- |
| 01 descriptor/file boundary | 3 tests: 7 failed subtests, 1 error against deliberately unimplemented reader | 3 passed |
| 02 package byte inspection | 11 tests: 28 errors for missing inspector | 11 passed |
| 03 operation plans and CLI | 24 tests: 17 errors for missing plan/platform APIs | 24 passed |
| 04 recipe staging and pins | 3 recipe tests: 1 failure, 1 error for missing recipe/manifest | 27 full-suite tests passed |
| 05 rejected CLI values | 19 tests: 1 failure, argument value echoed | 19 passed |
| 06 appended tar data | 20 tests: 2 failed subtests, appended content accepted | 20 passed |

Early inherited fixture tests repeated assertions across classes. Before cycle 05,
fixture setup was separated from test cases; the final **20 tests are distinct**.
This explains the count reduction. The logs retain the original counts and all
failure output; RED logs were not rewritten. Cycle 01's shell wrapper ended with
`tail`, so its wrapper exit was 0 even though the unittest log records FAILED.
Subsequent wrappers preserve unittest's actual nonzero/zero exit status.

Tests use fictional package archives, metadata and personal/Omarchy/counter files
in disposable worktree directories. They verify actual byte hashes and archive
inspection, CLI exit codes, empty mutation plans, unchanged files, expiring
nonsecret invitation metadata, downgrade/rollback denials and recipe-only staging.
The ELF fixture is a synthetic header, not an executable or real Arch package.
No fixture signature is generated. Source pin tests additionally hash an archive
of the actual pinned repository source and the existing Cargo.lock.

The final focused command (exit 0, 20 passed) was:

```sh
python3.15 -B -m unittest discover -s tests/arch-installer -v
```

The recipe-only RED command used `-p test_recipe.py`; all other cycles used the
full discovery command above. Runs redirected stdout/stderr to their corresponding
`01-red.log` through `06-green.log` files. Tests create their own temporary parent
inside `target/arch-installer-249`; no system temp directory is needed.

## Rust and static checks

All commands below passed locally, exit 0. Cargo.lock and Rust production code
are unchanged. Lock audit: 192 packages, 185 checksummed registry records;
SHA256 `2ebc225c8b24fccfd6aa248113c6132daabbee3d9e87b6764f9ce4e78f709451`.

```sh
mkdir -p -m 0700 "$HOME/.cache/omanest-build"
chmod 0700 "$HOME/.cache/omanest-build"
cargo fmt --all --check
TMPDIR="$HOME/.cache/omanest-build" \
  cargo check --workspace --all-targets --locked --offline
TMPDIR="$HOME/.cache/omanest-build" \
  cargo test --workspace --exclude omanest-input-verifier --locked --offline -- \
  --skip preview::tests::online_preview_uses_kernel_euid_bearer_and_both_reads_without_mutating_old_state \
  --skip preview::tests::online_preview_rejects_racing_policy_and_revoked_complete_set \
  --skip preview::tests::online_preview_denies_auth_errors_invalid_json_redirects_and_outages_at_either_read \
  --skip preview::tests::online_preview_never_uses_offline_user_owned_cache_or_missing_enrollment \
  --skip preview::tests::website_mode_sync_preserves_schema_one_and_rejects_incompatible_envelopes \
  --skip preview::tests::website_mode_empty_approved_list_and_legacy_sync_remain_distinct \
  --skip preview::tests::website_mode_denial_cleans_enrollment_and_other_errors_preserve_it \
  --skip tests::refuses_redirects_and_distinguishes_auth_from_outages
TMPDIR="$HOME/.cache/omanest-build" \
  cargo clippy --workspace --all-targets --locked --offline -- -D warnings
bash -n packaging/arch/PKGBUILD
git diff --check
```

The workspace run passed **139 tests, eight filtered**, with logs in
`cargo-check.log`, `cargo-test.log` and `cargo-clippy.log` in the evidence directory.
Eight listener tests were explicitly skipped. The verifier crate was excluded
from execution because its tests sign fictional fixtures; check/Clippy compile
those tests without executing signing. Default-feature checks only. Cargo
`--offline` prevents fetching, not network syscalls; source inspection selected
the listener-free tests. Linux-only tests did not execute on Darwin.

Python source was also compiled in memory with `compile()` using Python 3.15.3,
without writing bytecode. `command -v shellcheck` returned no executable, so
ShellCheck was **UNRUN**; `bash -n` and the staging tests are the available shell
checks, not a substitute claim that ShellCheck passed. Existing CI was inspected
but not changed or executed; it currently does not run these Python tests.

## Unrun and blocked

No actual Arch compilation, makepkg invocation, pacman operation, package
installation, source dependency installation, `.pkg.tar.zst` production or
inspection, signing/key generation, publication or network exposure occurred.
No sudo/root action, VM/container boot, Docker socket access or household/child
data access occurred. Only `package()` staging with fictional bytes was exercised;
the recipe's `build()` was not run.

Actual Arch x86_64 build compatibility, immutable builder/toolchain/dependency
provenance, package acceptance and independent reproducibility remain unverified.
Release signature trust/custody, parent approval, protected identity/time,
durable freshness/security floors, journal recovery and offline parent recovery
are absent. Real install, upgrade, rollback, uninstall, account switching,
offline expiry, reboot and preservation through faults require the separately
approved disposable VM matrix. Unfiltered workspace tests, optional TLS tests
(keys/listeners), integration containers and CI were not run.

The safe stopping point is concrete: pinned source recipe/manifest, executable
read-only archive inspector, blocked operation CLI, and local regression evidence.
No installer mutation can be enabled by a caller assertion. Continuing to a real
installer needs the unavailable trust/lifecycle authorities and authorized VM.
