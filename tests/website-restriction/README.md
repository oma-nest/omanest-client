# Fizzy #243 — website restriction feasibility

**Strict website coverage is NO-GO. No Omarchy configuration or strict mode
is supported.** The [Rust integration test](../../crates/omanest-core/tests/website_restriction_243.rs)
classifies fictional inputs in memory. A host allowlist cannot classify content
served by a site. Real browser, DNS and network enforcement remain unimplemented.

## What the observations mean

The `.example`-only grammar, 16-rule cap, `Exact`/`HostAndDescendants` matching
and `BlockedSites` mode below are **test-only fixture choices**. They do not
describe or validate #238 schema-1 `allowedHosts`, which accepts up to 100 host
entries without an `.example`-only restriction and has no matching implementation
or blocked-sites adapter. This fixture imports no production code.

The caller asserts identity and route. Nothing authenticates either one.
For each managed target the fixture validates all 1–8 child bindings before
using an exact device/account/profile tuple. Device and account numbers must
be positive. Profiles are single uppercase ASCII letters. Accounts and profiles
must each be unique within a device. Another device can reuse both independently.
Only the explicit parent (device 1, account 2000, no profile) yields
`OutsideChildScope` with a valid table. That device/account pair is reserved.
Missing or mismatched identities, ambiguous mappings and malformed tables
(including another child's invalid rules) yield `InvalidBinding`. Editing A's
valid rules leaves B's and the parent's observations unchanged. No sibling or
parent policy or browser settings are modified.

Each binding has up to 16 lowercase host rules. `Exact` matches only the named
host. `HostAndDescendants` also matches any depth below a literal dot boundary.
For example, `lab.school.example` is below `school.example`, while
`afterschool.example` is outside that tree.

| Mode on a supported URL | Match | No match, including an empty list |
| --- | --- | --- |
| ApprovedOnly | ApprovedMatch | Denied |
| BlockedSites | Denied | NoListedRestriction |

A URL must fit in 1024 bytes and start with lowercase `http://` or `https://`.
Fold ASCII host case only. Hosts and rule names must be proper subdomains of
`.example` up to 253 bytes, with 1–63 ASCII alphanumerics or interior hyphens
per label. The optional slash path permits only ASCII alphanumerics, slash,
hyphen and underscore. All other input yields `InvalidUrl` even with zero blocks.
This excludes terminal dots, Unicode, IDNA (`xn--`), IPs including numeric
variants, userinfo, explicit ports including defaults, escapes, queries and
fragments. Documentation addresses appear only as rejection cases.

Managed navigation and synthetic links from an allowed app recheck the initial
URL and up to two supplied redirect targets. App identity conveys no trust.
Only the two non-denial table outcomes continue. Denial, invalid input or
parent scope stops evaluation. A fourth target yields `RedirectLimit` after
three calls. An empty chain yields `InvalidUrl` with zero calls. No redirects
are discovered or followed.

**Fixture-selected omission counterexample.** Alternate browser and embedded webview routes
return `UnmediatedNoGo` before any parsing or binding check, even for empty
chains and bad mappings. `fixture_selected_omissions_pair_with_managed_denial`
pairs `Managed` with each omitted route using the same identity, binding table
and denied target: A with `games.example`, then B with `school.example`.
Each managed control asserts `Denied` and one evaluator call; each omitted route
asserts `UnmediatedNoGo` and zero calls. This is fixture-selected routing, not an
observed real browser bypass. The tests execute no browser, webview or link handler.

All observations are test-only. None grants access or sends an applied ACK.
The test imports no production code. [#238](../../README.md#fizzy-238-opt-in-website-mode-wire-preview)
still previews only `website-mode-v1` approved-only `allowedHosts` and caches
the unchanged schema-1 body. No enforcement was added to that preview.
Blocked-sites has no wire/cache adapter. A future change of meaning needs
versioning, migration, legacy-client decisions and signed-contract review.
CLI, API, state, verifier and `Trusted*` boundaries are unchanged.

## Disposable Omarchy VM gates — all NOT RUN

Follow [PLAN §§4, 5 and 8](../../PLAN.md) and the
[shared-computer test](https://github.com/oma-nest/omanest/blob/main/docs/shared-computer.md).
Stop on isolation or recovery failure.

1. Snapshot the VM and prove independent offline parent recovery first. Record
   exact Omarchy, architecture, kernel, login manager, compositor, service,
   managed browser build and policy mechanisms, effective settings and revisions.
   Record expected and actual results and sanitized evidence per case.
2. Require the [#242 service and kernel boundaries](../app-restriction/README.md#required-future-service-and-kernel-boundaries).
   OS-authenticate current non-admin account incarnations and sessions. Protect
   parent bindings, authenticated policy, freshness, counters and package objects
   outside the unprivileged UI. Bind reviewed binaries and dependencies through
   updates and execution. Confine descendants, helpers, delegated launches,
   in-process code, IPC and network egress across every entry path. Test injection,
   replacement and policy tampering. Unrestricted shells or interpreters preclude
   strict claims.
3. With fictional A, B and protected parent, sign out and back in A→B→A.
   Check opposite site rules and changes to A alone, separate browser settings,
   files and budgets. Repeat with A alone on a dedicated device. Test profile
   cloning, private and guest modes, alternate browsers, webviews, app links,
   handlers and extensions. Check HTTP and HTTPS navigation, server redirects,
   script and meta refresh, embedded content, subresources, downloads, cached
   content and service workers. Exercise DNS, DoH, direct addresses, proxies
   and VPNs. Any unmediated path blocks strict support.
4. Close the UI, switch Guided/Standard, try alternate login and TTY, crash
   and restart the service, reboot offline, change clocks and test outages,
   allowance exhaustion and policy/grant expiry. Preserve work and counters,
   reject stale updates and reconcile offline pause superseded by resume.
5. Test OS/browser upgrades and rollback. Recover with the Hub offline and
   verify parent-only uninstall restores prior settings, preserves personal
   files and leaves `/usr/share/omarchy` untouched.

## Local evidence — 2026-12-31

Darwin 25.6.0 arm64, Homebrew rustc 1.101.0 and Cargo 1.101.0.
The focused command was `cargo test -p omanest-core --test website_restriction_243 --locked --offline`.
Logs under `target/` are local only.

| Stage | Observed result | Log |
| --- | --- | --- |
| Original RED, preserved | Compiled with five unused stub field warnings, 16 assertion failures and 2 passes | `website-243-red.log` |
| Supplemental RED before implementation | 25 failed and 3 passed overall. Of ten additions, nine failed including an empty-chain panic. The omitted routes already skipped evaluation. | `website-243-supplemental-red.log` |
| GREEN | 28 passed, including all 18 original behavioral tests unchanged | `website-243-green.log` |
| Native default-feature workspace | 168 tests and 2 compile-fail doctests passed, 8 filtered | `website-243-workspace.log` |
| Independent review follow-up, focused | 29 passed, 0 failed, 0 filtered; all 28 pre-review tests unchanged, plus the paired omission assertion | `website-243-review-focused.log` |
| Independent review follow-up, native default-feature workspace | 169 tests and 2 compile-fail doctests passed, 0 failed, 8 filtered | `website-243-review-workspace.log` |

`cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`
and `git diff --check` passed. Both untracked files also passed a separate
trailing whitespace and final newline check.

For the independent review follow-up, the same focused command and workspace
command below were rerun, with workspace output saved to
`target/website-243-review-workspace.log`. `cargo fmt --all --check`,
`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`
(`target/website-243-review-clippy.log`) and `git diff --check` passed again.
The two untracked files passed the whitespace/newline check again. A comparison
against the pre-review worktree confirmed all 28 existing test functions were
byte-for-byte unchanged and no production files changed.

This is a local validation snapshot of uncommitted work: no commit, push or PR
was made during this follow-up. That records this run only; it does not replace
the repository's separate-branch and pull-request contribution agreement.

Cargo's `--offline` prevents fetching dependencies but permits sockets. Review of
`omanest-agent/src/preview/tests.rs` and `omanest-api/src/lib.rs` under `crates/`
confirmed seven agent tests and one API test bind loopback, including an
offline-cache test that briefly reserves a port. The exact #242 exclusions were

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
  > target/website-243-workspace.log 2>&1
```

Linux-only probes and opt-in pinned HTTPS tests were excluded by platform and
feature selection. No unfiltered workspace run, listener, real network test,
Docker, VM, privileged action or desktop change was performed for #243.
