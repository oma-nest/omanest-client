# #249 candidate manifest regression refinement — local verification

2027-01-01, Darwin arm64, Python **3.14.11**, Homebrew Rust/Cargo **1.101.0**.
This refinement starts from the existing uncommitted candidate workflow, CI and
README changes on `feat/arch-installer-249`. Those changes were preserved. No
commit, push, PR action, hosted run, Docker, VM or privileged command was performed.
The earlier source-review GO is context, not validation of this refinement.

## Changes and test-first evidence

The inline generator is now `packaging/arch/candidate_manifest.py`, with a fixed
client target/repository/toolchain, no arguments or output-path option, checkout
SHA binding, positive run/attempt/ID validation and constrained Cargo version.
It stages the validated byte snapshot, checks the staged bytes before hashing,
rejects existing/symlinked/contaminated staging and never deletes existing paths.
Success emits exactly two relative staged paths plus an artifact name on stdout.
The shell alone appends those outputs to the runner's `GITHUB_OUTPUT` file.
The [script contract](../../packaging/arch/README.md#unsigned-actions-cli-candidate-separate-from-the-arch-recipe)
documents the inputs, fixed paths, failure behavior and provenance limitations.

`test_candidate_manifest.py` is repository source intended for the eventual PR,
not an ignored scratch harness. Seven generator tests cover identity/two-file
output/reruns, forged SHA and run identity, ELF mismatches, changed bytes/hash and
copy alteration, traversal/symlink escape, staging contamination/preservation,
and server/Arch installer mislabels. An eighth checks that both workflow sources
explicitly run this test file and the main-only workflow calls the fixed script.
The generator's real main entry point is exercised with captured stdout; its
Git/toolchain queries are mocked with clearly fictional values. Binary fixtures
are non-executable synthetic ELF-header bytes. No candidate binary is executed.

**RED:** before the generator and workflow wiring existed, the focused command
below ran eight tests: seven errors (missing script), one failure (missing CI
command), exit 1. **GREEN:** the same command passes all eight checks after
implementation. The full Python discovery suite passes **28 tests** (the prior
20 recipe/preflight tests plus eight new checks). Both workflows explicitly run
recipe, preflight and candidate test files; no new third-party dependency is used.
Logs are ignored under `target/candidate-refinement-249/`; tests live in source.

## Exact commands for this refinement

All commands below exited 0. The three focused Python commands match both
workflow sources, with local `python3.14` replacing the setup-python `python`.

```sh
python3.14 -B -m unittest discover -s tests/arch-installer -p 'test_recipe.py' -v
python3.14 -B -m unittest discover -s tests/arch-installer -p 'test_preflight.py' -v
python3.14 -B -m unittest discover -s tests/arch-installer -p 'test_candidate_manifest.py' -v
python3.14 -B -m unittest discover -s tests/arch-installer -v
cargo fmt --all --check
TMPDIR="$PWD/target/candidate-ci-249/tmp" \
  cargo test --workspace --exclude omanest-input-verifier --locked --offline -- \
  --skip preview::tests::online_preview_uses_kernel_euid_bearer_and_both_reads_without_mutating_old_state \
  --skip preview::tests::online_preview_rejects_racing_policy_and_revoked_complete_set \
  --skip preview::tests::online_preview_denies_auth_errors_invalid_json_redirects_and_outages_at_either_read \
  --skip preview::tests::online_preview_never_uses_offline_user_owned_cache_or_missing_enrollment \
  --skip preview::tests::website_mode_sync_preserves_schema_one_and_rejects_incompatible_envelopes \
  --skip preview::tests::website_mode_empty_approved_list_and_legacy_sync_remain_distinct \
  --skip preview::tests::website_mode_denial_cleans_enrollment_and_other_errors_preserve_it \
  --skip tests::refuses_redirects_and_distinguishes_auth_from_outages
TMPDIR="$PWD/target/candidate-ci-249/tmp" \
  cargo clippy --workspace --all-targets --locked --offline -- -D warnings
target/candidate-ci-249/bin/actionlint -shellcheck= \
  .github/workflows/ci.yml .github/workflows/client-candidate.yml
git diff --check
```

Rust: **139 tests passed, eight listener tests filtered**, signing-fixture verifier
execution excluded; formatting and Clippy passed. Linux-only tests did not run
on Darwin. The existing private TMPDIR was reused. No Rust source changed.
Actionlint **1.7.7** passed both workflow files; ShellCheck remains unavailable and
was explicitly disabled. All workflow run blocks also passed `bash -n` after
parsing with the already available PyYAML BaseLoader; this parser is local
validation tooling, not a test-suite or workflow dependency.

Hosted PR/main CI, Linux candidate build/execution, upload/download/retention,
Arch packaging/install, account switching, offline expiry, recovery and uninstall
remain **UNRUN**. SHA equality and actual-byte hashes are unsigned metadata, not
source-to-binary provenance or release authority. No supported-platform claim.
The following earlier records are historical: their scratch-only manifest harness
is superseded by the repository tests and script above and was not rerun against
the extracted workflow. Their reported hosted/toolchain limits still apply.

---

# Earlier #249 candidate workflow source — local verification

2027-01-01, Darwin arm64, Python **3.14.11**, Homebrew Rust/Cargo **1.101.0**.
Started clean on `feat/arch-installer-249` at
`4a17b9165139a2bccf64d42eb78a906a1d778a85`, the existing PR #16 branch. At the time
of this local verification, these changes were uncommitted and no push, PR edit,
workflow dispatch or release occurred. The previously reported PR #16 state (nine files and two
passing checks) predates this work and **does not validate these workflow bytes**.

## Workflow contract

- `ci.yml` adds the existing 20 focused Python tests on pull requests. Both new
  jobs use Python 3.14.11 and `fetch-depth: 0`: `test_recipe.py` must archive
  `2d74a519c5ec0c0b200ac97a115394fae5a9371d`, not just the checkout tip. The existing
  Rust and Hub integration jobs are unchanged.
- `client-candidate.yml` handles only pushes to `main`, with a matching job guard,
  explicit `${{ github.sha }}` checkout and full-SHA equality check. This builds
  the resulting main SHA after a merge (also any direct main push); it does not
  enforce branch protection or publish from a pull-request head. It checks a
  non-root Linux x86_64 runner, runs the focused tests, installs Rust 1.101.0,
  runs formatting/check/test/Clippy and builds only `omanest-cli --bin omanest`
  for `x86_64-unknown-linux-gnu`. `--release` selects Cargo's optimization profile;
  the output remains a nonrelease preview.
- Candidate test execution excludes `omanest-input-verifier`, whose tests sign
  fictional fixtures. Workspace check/Clippy still compile those targets.
  Default features only; no optional TLS fixture signing. Hosted default-feature
  tests otherwise include their loopback/Linux checks, unlike the narrower local
  run below. No Docker, privileged runner/container, host socket, makepkg, package
  installation, signing step, tag, GitHub Release or deployment is introduced.
- New actions are pinned to exact commits, all checkouts disable persisted
  credentials, and both workflows grant only `contents: read`. No custom secrets,
  write/upload/release token permissions or environment approvals are requested.
  Artifact upload uses the Actions artifact service, not release assets.
- The candidate version is `<Cargo version>-preview.<run>.<attempt>-<shortsha>`.
  The binary filename and adjacent `.manifest.json` carry it; rerun attempts get
  distinct identities. The manifest records the full SHA, repository, base Cargo
  version, target, binary SHA256, Cargo.lock SHA256, run identity, pinned toolchain,
  actual Rust/Cargo/Python versions, runner image metadata, `signed: false` and
  `release_ready: false`. Exactly those two paths are uploaded for seven days;
  missing files fail the upload. No directory wildcard or logs are uploaded.
- `omanest version` still prints `omanest 0.1.0 (preview)`. No runtime, Cargo or
  lockfile change was needed; runtime TDD RED→GREEN is therefore not applicable
  to this workflow-only addition. Client/server product versions are independent
  of each other and the shared wire contract; policy schema 1 and opt-in website
  envelope wire version 1 are unchanged. The older Arch recipe/source manifest
  remains separately pinned and is not the candidate manifest format.

## Exact local evidence

All following commands exited 0. Logs and a local validation harness are ignored
under `target/candidate-ci-249/`; they are not hosted evidence or upload inputs.

```sh
python3.14 -B -m unittest discover -s tests/arch-installer -v
cargo fmt --all --check
TMPDIR="$PWD/target/candidate-ci-249/tmp" \
  cargo check --workspace --all-targets --locked --offline
TMPDIR="$PWD/target/candidate-ci-249/tmp" \
  cargo test --workspace --exclude omanest-input-verifier --locked --offline -- \
  --skip preview::tests::online_preview_uses_kernel_euid_bearer_and_both_reads_without_mutating_old_state \
  --skip preview::tests::online_preview_rejects_racing_policy_and_revoked_complete_set \
  --skip preview::tests::online_preview_denies_auth_errors_invalid_json_redirects_and_outages_at_either_read \
  --skip preview::tests::online_preview_never_uses_offline_user_owned_cache_or_missing_enrollment \
  --skip preview::tests::website_mode_sync_preserves_schema_one_and_rejects_incompatible_envelopes \
  --skip preview::tests::website_mode_empty_approved_list_and_legacy_sync_remain_distinct \
  --skip preview::tests::website_mode_denial_cleans_enrollment_and_other_errors_preserve_it \
  --skip tests::refuses_redirects_and_distinguishes_auth_from_outages
TMPDIR="$PWD/target/candidate-ci-249/tmp" \
  cargo clippy --workspace --all-targets --locked --offline -- -D warnings
TMPDIR="$PWD/target/candidate-ci-249/tmp" \
  cargo build --locked --offline --release -p omanest-cli --bin omanest
target/release/omanest version
target/candidate-ci-249/bin/actionlint -shellcheck= \
  .github/workflows/ci.yml .github/workflows/client-candidate.yml
python3.14 -B target/candidate-ci-249/validate_workflows.py
git diff --check
```

Results: **20 Python tests passed; 139 Rust tests passed, eight listener tests
filtered**, verifier execution excluded. Source inspection identified listener
tests; `--offline` restricts dependency fetching, not network syscalls. Linux-only
tests did not execute on Darwin. Native release-profile CLI compilation passed
and printed `omanest 0.1.0 (preview)`; this is a **Darwin arm64 build**, not the
candidate Linux build. The private `tmp` directory was created with mode 0700.

Actionlint **1.7.7** parsed both workflows successfully. Its official Darwin arm64
archive and published checksum matched before staging its executable in ignored
scratch. ShellCheck is unavailable and was explicitly disabled; every workflow
`run` block also passed `bash -n`. PyYAML **6.0.3** parsed both files with string
keys (including `on`); embedded manifest Python compiled in memory. The seven
scratch validation checks passed: trigger/permission/action/checkout/upload
boundaries, manifest identity and exact hashes/two-file output/rerun identity,
invalid SHA, mismatched checkout, invalid run, invalid attempt and wrong binary
header. The exact extracted manifest program ran with fictional ELF-header bytes
in disposable directories; these are not executable Linux artifacts. Git queried
the actual worktree; toolchain queries used real Homebrew binaries with only
rustup's unavailable `+1.101.0` selector removed by the harness. No CI action,
Rust installation or upload was simulated as a success.

Action pins were resolved read-only with `git ls-remote`: checkout v7.0.1
`3d3c42e5aac5ba805825da76410c181273ba90b1`, setup-python v6.2.0
`a309ff8b426b58ec0e2a45f0f869d46889d02405`, upload-artifact v7.0.2
`cf430e030ddbb5b0abf93d22962f4752f3646cd9`.
The [Python distribution manifest](https://github.com/actions/python-versions/blob/main/versions-manifest.json)
listed 3.14.11 for Linux 24.04 x64; the Rust 1.101.0 distribution manifest checksum
URL was readable. These checks do not prove runner provisioning or a hosted run.
The [pinned upload action contract](https://github.com/actions/upload-artifact/blob/cf430e030ddbb5b0abf93d22962f4752f3646cd9/action.yml)
supports the explicit file paths and seven-day retention used here.

## Still unrun

Hosted PR CI, the main-push candidate workflow, Linux x86_64 compilation/execution,
artifact upload/download/expiry and hosted toolchain provisioning are **UNRUN**.
The runner image label is not immutable; image metadata is recorded, not a
reproducibility guarantee. An Ubuntu GNU/Linux CLI is not an Arch package,
installer, service or verified Omarchy-compatible binary. Its unsigned checksum
does not authenticate publisher authority. The binary's built-in version alone
does not identify a candidate: retain its adjacent manifest. Actions ZIP download
does not preserve executable mode; any future manual CLI trial must restore it
and run unprivileged. No runtime or VM support claim follows from these checks.
All existing real installation/account-switching/offline-expiry/recovery/uninstall
gates below remain unrun. No other worktree or external application was changed.

---

# Earlier #249 recipe/preflight local verification record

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
checks, not a substitute claim that ShellCheck passed. At the time of these
earlier checks, CI was inspected but not changed or executed; it did not yet run
these Python tests. The later candidate workflow source work is recorded above.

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
