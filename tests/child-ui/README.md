# #244 · Guided / Standard visual feasibility

**Synthetic, local-file display only. No enforcement or supported Omarchy
configuration.** Both layouts present the same immutable restricted fixture.
All names, activities and policy text are fictional. This folder is MIT licensed,
like the repository. Production CLI/API, Rust code and other tests are unchanged.

## Parent inspection

Open `tests/child-ui/index.html` directly as a local file in your browser. Keep
`index.html`, `styles.css`, `model.js` and `app.js` together. No build, packages,
web server, listener, remote fonts/images, permissions or network are needed.
Classic deferred scripts avoid local-file module loading restrictions. The CSP
disallows connections and embedded content; a browser that blocks local scripts
may leave the static disabled/loading view. That browser behavior is unverified;
do not relax browser security or start a server to work around it.

Browser evidence reported for this worktree on 2026-12-31 consists of three
separate bounded checks:

- An independent read-only reviewer opened the local file in headless Chromium
  and reported Guided and Standard at 320, 640, 768 and 1280 CSS-pixel widths
  without horizontal overflow. Skip-link, request-status, close and reopen focus,
  plus loading/error states, worked; no remote requests or page errors were
  reported.
- The parent previously captured Guided screenshots at 1280×1800 and
  500×1500 under local scratch and observed the timer, restriction and offline
  status. A requested 390×1500 Chrome CLI capture cropped a minimum 500 CSS-pixel
  viewport; it is **not proof of rendering at 390 CSS pixels**. This old CLI crop
  is separate and superseded by the new CDP 390 captures below. It neither proves
  nor disproves the independent review's narrower viewport observations.
- The four supplied browser-captured review PNGs below use CDP Emulation at 1280
  and 390 CSS-pixel widths, with
  `document.documentElement.scrollWidth == window.innerWidth` in each capture and
  `captureBeyondViewport` for full-page images. Both layouts show the default
  offline scenario and fixture-only text. Timers vary between `04:29` and `04:30`
  because the illustrative clock ticks; this is not evidence of real accounting.

Review images for #244 / PR #14 — **synthetic local-file preview, not real
Omarchy/enforcement**:

| Review image | PNG dimensions | Caption |
| --- | --- | --- |
| [Guided desktop](screenshots/synthetic-guided-desktop.png) | 1280×1405 | Synthetic local-file preview, not real Omarchy/enforcement. |
| [Standard desktop](screenshots/synthetic-standard-desktop.png) | 1280×1453 | Synthetic local-file preview, not real Omarchy/enforcement. |
| [Guided mobile](screenshots/synthetic-guided-mobile-390.png) | 390×2061 | Synthetic local-file preview, not real Omarchy/enforcement. |
| [Standard mobile](screenshots/synthetic-standard-mobile-390.png) | 390×2002 | Synthetic local-file preview, not real Omarchy/enforcement. |

These review images are available in `screenshots/`; the earlier scratch captures
and independent reviewer report remain separate historical evidence. The new CDP
captures establish only the stated widths, not arbitrary browser widths. This
documentation pass links the supplied images without rerunning browser inspection.
No browser or accessibility certification is claimed. **Screen readers, real
Omarchy, service survival and unsaved-work expiry preservation remain UNRUN.**
Suggested checks for further inspection:

1. Compare Guided's large activity tiles with Standard's compact activity rows
   and decorative workspace bar. Both say restricted, with disabled activities.
   Nothing launches and the workspace labels are not controls.
2. Default: offline, paused, synthetic `04:30` countdown and a five-minute warning.
   Select the `5:01` scene: warning appears at exactly `05:00`. At `00:00`, the
   reason changes to synthetic expiry; access stays ungranted. Scene selection
   resets the illustration. This is not a policy change or allowance grant.
3. Select **Simulate online**, then **Preview a +15 min request**. Status becomes
   pending/display only/not sent. No time is added. Offline approval is unavailable;
   going offline clears pending, and returning online requires a new simulated
   request. No request is transmitted, queued, stored or reconciled later.
4. Inspect empty, loading and error scenes: no targets or enabled request action.
   The error fixture can be replaced with another scene; malformed model input
   instead latches error for that model instance until a fresh preview is created.
5. Close and reopen the preview. The independent fixture decision remains
   restricted. This button hides the preview panel, not the browser. Actually
   closing the tab destroys this entire JS model; it does not test a running service.
6. Inspect at 320px, 768px and desktop widths, and at 200% zoom. Check wrapping,
   readable status, visible keyboard focus, and no clipped actions. Tab from the
   skip link through native buttons, select and checkbox; use Enter/Space and
   arrow keys. Close moves focus to Reopen; reopen moves it to Close; submitting
   the simulated request focuses its status. Check these with a screen reader.

The page uses labels, headings, pressed states, live status, a quiet timer
(`aria-live="off"`), a reduced-motion rule and responsive CSS. Unchanged status
text is not rewritten each second. These are implemented affordances, **not an
accessibility certification**. Focus and layout have only the bounded browser
evidence above; screen-reader announcements, contrast and 200% zoom remain
unverified. A loading panel has `aria-busy`; its loading text may be deferred by
assistive technology.

## Model and trust boundary

`model.js` is shared by the classic browser script and Node tests. Its fixture
service is just a separately retained frozen value with `accessGranted: false`.
Every scene denies access. There is no allowed-state enforcement implementation.
The model changes layout, display seconds, online simulation, request text and
panel visibility; none of these mutates the fixture service decision. No launch,
approve, unlock or grant command exists. The model does not call production code.

Only the exact local fixture object is accepted (the default when omitted). Null, malformed and
structurally cloned/forged fixture objects yield error, zero displayed time and
no targets/requests. Actions have closed field/enum validation; invalid values,
extra fields and attempted approval/launch/unlock actions latch error. This is
also true when action inspection throws, including Proxy `getPrototypeOf` and
`ownKeys` traps: dispatch catches the failure, clears time/targets/pending and
displays only the generic error. Actions require the local realm's exact
`Object.prototype`; this does not prove that an object is not a Proxy. This is
an in-memory toy input boundary, **not authentication, signed policy validation,
IPC parsing or protection against a child editing JavaScript**. There is no
external-input loader. All rendered strings use `textContent`, never HTML parsing.

The countdown decrements once per scheduled callback, including when this panel
is closed; background tabs may throttle it. Refresh resets it. It is illustrative
and independent of the fixture's paused restriction: no elapsed-time measurement,
active/idle accounting, trusted clock, durable counter, real pause semantics or
offline policy lifetime is supplied. The online checkbox does not detect a network.

The close test proves only that hiding this UI model cannot mutate the separately
retained constant. It is **not proof** of process separation, service survival,
real restrictions after UI termination, crash handling, or OS account isolation.
Frozen values and object identity confer no service authority or parent trust.

## Focused reproduction and TDD evidence

From the repository root with an existing Node installation (tested with Node
v26.15.1), without installing dependencies:

```sh
node --test tests/child-ui/preview.test.cjs
```

The test file is the focused runner; it uses only built-in `node:test`, assertions,
filesystem reads and a VM context. The minimal DOM double executes both actual
scripts together and checks wiring, text, disabled controls and focus calls. It
does not emulate browser layout, CSS, CSP, timer throttling or assistive technology.
Static document checks are structural source checks only. No sockets are opened.

Initial implementation evidence on 2026-12-31 (logs are ignored local artifacts
under `target/`):

| Check | Observation | Log |
| --- | --- | --- |
| RED before implementation | 13 failed; the first behavioral assertion expected `04:30` and got `undefined` from the stub. Later cases also lacked APIs/page files. | `child-ui-244-red.log` |
| GREEN | 13 passed, 0 failed. One intermediate wiring failure came from passing cross-realm action objects to the Node-loaded model; the DOM harness now loads both real scripts into one VM realm, like the page. Behavioral expectations were retained. | `child-ui-244-green.log` |
| Formatting | `cargo fmt --all --check` passed | `child-ui-244-fmt.log` |
| Native default-feature workspace | 169 tests + 2 compile-fail doctests passed; exactly 8 listener tests filtered | `child-ui-244-workspace.log` |
| Clippy | `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` passed | `child-ui-244-clippy.log` |
| Diff and whitespace | `git diff --check` passed; all six new files plus the README pointer also checked for trailing whitespace and final newlines | `child-ui-244-diff.log` |

Review repair RED→GREEN on 2026-12-31:

| Check | Observation | Log under `target/` |
| --- | --- | --- |
| Focused RED, before model edits | 13 passed, 3 failed: throwing `getPrototypeOf` and `ownKeys` escaped dispatch; offline→online resurrected unsent pending status. | `child-ui-244-review-red.log` |
| Focused GREEN | 16 passed, 0 failed; both inspection failures latch generic error without details or recovery through later actions; offline clears pending without adding time or granting access. | `child-ui-244-review-green.log` |
| Formatting | `cargo fmt --all --check` passed (exit 0). | `child-ui-244-review-fmt.log` |
| Native default-feature workspace | The listener-free command below passed (exit 0): 169 tests + 2 compile-fail doctests, 0 failures; exactly 8 listener tests filtered. | `child-ui-244-review-workspace.log` |
| Clippy | `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` passed (exit 0). | `child-ui-244-review-clippy.log` |
| Diff and whitespace | `git diff --check` plus explicit checks of the README and all six child-ui files passed; comparison to the pre-repair snapshot confirms only the two READMEs, model and focused tests changed. | `child-ui-244-review-diff.log` |

The focused cases cover countdown boundaries and zero clamping, restriction
reason, both layouts and immutable decision, offline and pending requests without
grant/unlock/time addition, model closure, empty/loading/error, malformed/forged
fixture and action rejection, throwing Proxy inspection, pending reset on offline,
frozen nested views and actual adapter wiring.

Listener-free native default-feature workspace command, using the documented
eight exclusions from [#243](../website-restriction/README.md):

```sh
mkdir -p target
cargo test --workspace --locked --offline -- \
  --skip preview::tests::online_preview_uses_kernel_euid_bearer_and_both_reads_without_mutating_old_state \
  --skip preview::tests::online_preview_rejects_racing_policy_and_revoked_complete_set \
  --skip preview::tests::online_preview_denies_auth_errors_invalid_json_redirects_and_outages_at_either_read \
  --skip preview::tests::online_preview_never_uses_offline_user_owned_cache_or_missing_enrollment \
  --skip preview::tests::website_mode_sync_preserves_schema_one_and_rejects_incompatible_envelopes \
  --skip preview::tests::website_mode_empty_approved_list_and_legacy_sync_remain_distinct \
  --skip preview::tests::website_mode_denial_cleans_enrollment_and_other_errors_preserve_it \
  --skip tests::refuses_redirects_and_distinguishes_auth_from_outages \
  > target/child-ui-244-workspace.log 2>&1
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
git diff --check
```

Cargo `--offline` prevents fetching dependencies, not sockets; the exclusions are
necessary because those eight tests bind loopback, even the offline-cache test.
Native default-feature testing does not run Linux-only or opt-in pinned-HTTPS
checks. These Node/Cargo commands do not perform browser automation. The reported
browser checks above are separate evidence. No VM, Docker, privileged setup,
process inventory, secret inspection or network access was performed in this
repair pass.

## Unverified release gates

[PLAN §§4, 5, 8](../../PLAN.md) and the shared-computer test plan in
`oma-nest/omanest/docs/shared-computer.md` remain requirements, not achievements.
No service, login, launcher, bar or compositor integration is implemented here.

- **Unsaved-work expiry:** no editor buffers, file writes, applications or desktop
  sessions were exercised. At expiry this page only changes text. A real design
  must restrict interaction without killing apps or discarding unsaved work,
  preserve buffers through lock/unlock and recovery, prevent restricted-screen
  requests from unlocking, and verify recovery after crashes/reboots. No mechanism
  for this is selected or proved; a countdown is not evidence of preservation.
- **Account and service trust:** OS-authenticated non-admin account/session and
  current incarnation, parent-approved mapping, protected authenticated policy,
  anti-rollback/freshness and durable counters remain absent here. Browser-owned
  state cannot establish any of these. Authentic parent approval transport,
  replay rejection, grant expiry and offline reconciliation are not implemented.
- **Omarchy:** no supported version is claimed. In a disposable VM, record exact
  OS/kernel/compositor/login-manager versions; establish independent offline
  parent recovery first. Test A→B→A sign-out/sign-in plus a dedicated-device case,
  separate files/rules/counters, layout changes and actual UI termination,
  alternate login/TTY, direct apps/file handlers/webviews, service crash/restart,
  idle/lock/sleep, budget/bedtime/policy/grant expiry, offline reboot, clock
  rollback and pending pause superseded by resume. None was run for #244.
- **Recovery and lifecycle:** independently recover parent access offline; test
  upgrades, failed updates, rollback and parent-only uninstall restoring prior
  settings while preserving personal files and `/usr/share/omarchy`. Stop on
  isolation or recovery failure. No installation or lifecycle support is claimed.

This is a local uncommitted artifact on the #244 feature branch. No commit,
push, PR or network action was performed, as requested for this run.
