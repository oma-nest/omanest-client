# Fizzy #241 — bounded local synthetic accounting

**TEST ONLY. No enforcement or supported Omarchy integration.**
`omanest-agent/src/lib.rs` includes `time_accounting_model` only under `cfg(test)`.
The module is private and exposes no production API, command, listener, service,
`access_granted` result or applied-policy ACK. It neither reads nor rewrites the
preview cache. Core policy/account selection, signed verification, offline verified
policy/freshness handling and their trust boundaries remain unchanged.

This models only the accounting portion of PLAN.md §§4, 5 and 8. Its remaining
seconds are requested-budget arithmetic **as of the last durable sample**, never
permission or a live countdown. Pause, windows, bedtime, temporary grants, policy
expiry, account authentication and enforcement must be composed by a future
protected service; none is bypassed or implemented here. No privacy-sensitive
activity is collected. All identifiers and events are fictional.

## Semantics

- Each journal pins one device, a fixed set of profile budgets and one finite
  household calendar. Counters are indexed by profile and local day inside that
  device's journal. The same profile on another device has a separate allowance.
  Changing any pinned configuration requires a future explicit migration, never
  reopening old counters with new rules or resetting the journal.
- A sample closes the previous half-open interval and installs the next mode.
  `Active` means active **and unlocked**. Idle, locked, sleeping and signed-out
  intervals charge zero. A profile switch requires a signed-out transition;
  concurrent desktops are unsupported. A repeated mode with a newer sample still
  accounts for the intervening time. Zero-duration transitions charge nothing.
- Samples carry integer, epoch-relative monotonic seconds and UTC wall seconds.
  The synthetic monotonic timeline includes suspended duration; the sleeping mode
  excludes it. Elapsed monotonic duration must equal UTC advancement exactly.
  Only then is that duration split at the configured household midnight bounds.
  Subsecond clocks, drift, NTP adjustments and tolerance rules are not implemented;
  this deliberately strict model blocks a mismatch instead of guessing.
- The fixed `America/New_York` fixtures include 2026-03-08 (23 hours) and
  2026-11-01 (25 hours), checked locally with Python `zoneinfo`. UTC bounds partition
  a contiguous interval even across the skipped or repeated local hour. UTC
  midnight is not the household boundary. Measured totals can exceed the requested
  daily budget; remaining seconds saturate at zero. No session is actually stopped.
- Journal sequence numbers are contiguous. An exact retry of the latest record
  is a no-op; older, conflicting or gapped records are rejected without charging.
  Replay reconstructs totals once. Reopen exposes no remaining allowance until a
  new `Start` with a strictly greater synthetic epoch and a new monotonic anchor.
  Replaying a duplicate after reopen does not activate the model.
- Inactive checkpoints can restart without charging downtime. An active checkpoint
  leaves an unknown tail: restart blocks and marks that profile's possibly affected
  days exhausted, including the restart day. Those forfeitures are separate from
  measured totals and survive recovery. Sibling counters are untouched; clock
  suspicion blocks the device's budget observations until recovery.
- UTC rollback, decreasing monotonic samples, a wall/monotonic mismatch or leaving
  the finite calendar latches clock suspicion in the journal. Catch-up, midnight,
  sign-out and another restart do not clear it. A newer `Start` with an explicit
  **synthetic** trusted-time or parent-recovery assertion may clear it only at a
  calendar instant at least as large as the persisted UTC high-water mark. Recovery
  never resets measured totals or forfeitures. It cannot lower that high-water
  mark; a bogus far-future mark can make this finite model permanently unavailable.
  Resolving that situation needs a separately reviewed recovery/migration design.
  While blocked, samples retain the latch and update the high-water mark but hold
  the modeled session signed out; they do not claim to measure actual activity.

## Exact trust assumptions and missing production boundaries

The harness supplies all of the following assertions; the implementation cannot
establish their truth:

1. A protected account/session authority selected the correct profile and device,
   obtained current non-admin account incarnation, and delivered every mode change
   and sample in order. Events are complete and timely. An active transition would
   have to be durably recorded before managed use; missing transitions, stopped
   services and unobserved activity cannot be reconstructed. Numeric profile slots
   are synthetic fixture references, not authenticated identities or UI choices.
2. The initial and restart UTC anchors, epoch generation and subsequent monotonic
   timeline are authentic. Checking their arithmetic is **not** a trusted clock.
   A caller able to forge both timestamps or a forward restart anchor can fabricate
   time. No system clock, boot-ID source, trusted-time protocol, maximum offline
   duration or account/session adapter is implemented.
3. The complete calendar, timezone identity and daily budgets come from protected
   current policy. The calendar is a supplied fixture, not an IANA timezone engine.
   Structural checks cannot prove that its midnight bounds match its timezone
   name. No timezone changes or policy revisions are silently adopted.
4. Synthetic recovery means an independent current trusted-time or offline parent
   authority has approved resumption. An enum is **not authentication**. There is
   no parent recovery UI, secret, online dependency or production recovery path.
5. The journal and an independent exact-byte witness are protected against the
   child and have coordinated durable updates. In these tests the witness is only
   a separate harness-owned value, retained across closing and reopening the file.
   It is not a durable independent head. A real protected anti-rollback store,
   ownership/ancestor/mount checks and a witness-update transaction remain absent.
6. A separately retained `SyntheticBootstrapDecision` belongs to this exact
   device/configuration lifecycle. Only an explicitly supplied `Fresh` permits
   initial creation; missing input or `Consumed` returns `Stop::Bootstrap` before
   touching the filesystem. After configuration validation, creation consumes the
   decision **before any I/O**, including lock/open/write/sync failures. The harness
   retains it independently of the journal across reopen/deletion. There is no
   automatic retry, reset, or recovery of this decision. This is an in-memory
   synthetic assertion, not a protected, durable or authenticated bootstrap store;
   it does not bind itself to a device or survive a real process/host restart.
   Independent durable retention and correct lifecycle scoping are external
   preconditions. A caller can forge another `Fresh`; that remains a bypass.

The implementation accepts only a disposable `TempDir`, exclusively locks its
directory, creates a new journal without overwriting, and writes canonical,
versioned JSON records with file synchronization before publishing model state.
Reopen requires exact configuration and witness bytes and revalidates every record.
Reopen never turns missing, oversized, torn, malformed or stale data into an empty
counter. Creation cannot replace a missing journal when the independent decision
is absent or consumed. File absence alone is never evidence of a fresh lifecycle.
This is a persistence experiment in a **mutable user-owned temporary directory**,
not protected storage. The process owner can edit it; advisory locks do not stop a
malicious writer, and filesystem race resistance is not established.

A restored old journal fails against a retained current witness. Restoring both
accepts old totals even with the bootstrap decision still consumed: bootstrap
history is not a current journal freshness head. Reopen initially returns `None`,
but a caller-supplied newer epoch and valid forward anchor expose the old allowance
again. The adversarial test spends 60 seconds, restores the initial header and
matching witness, then observes **3600 instead of 3540 seconds** after `Start`.
The new epoch gate does not solve co-restore. The witness is not a signature;
co-restores, privileged host restores and root compromise remain unsolved.
Complete writes with an old witness are ambiguous and also deny reopen; the model
offers no automatic repair or witness adoption. No cryptographic protocol is added.

Two other adversarial tests demonstrate forged-input vulnerabilities, not fixes:

- Equal forged wall/monotonic deltas evade mismatch detection. After spending all
  3600 seconds and signing out, a fabricated jump to the next household day exposes
  another 3600 seconds without latching suspicion. Equal deltas **cannot clear an
  already latched suspicion**; they can avoid detection in the first place. A
  caller-forged forward restart anchor is likewise not authenticated time.
- Either caller-constructed recovery enum clears persisted suspicion at a new epoch
  and an in-calendar anchor at/above the high-water mark, without independent
  approval. The test isolates this from active-tail forfeiture and observes 3600
  seconds again; replay retains the forged clearance. Without the enum, restart
  remains blocked. Existing counters, forfeitures and high-water checks still apply.

`None` means no available budget observation, and bootstrap errors construct no
journal or allowance. A successful `Start`, recovery enum or `Some(seconds)` is
**never authorization**, including in these bypass examples. No real input may be
promoted to trusted time, authenticated recovery or an access grant on this evidence.
Trusted clocks and authenticated recovery are deliberately not implemented here.

All growth is bounded: at most 16 profiles, 32 contiguous calendar days of 23–25
hours, 64-byte identifiers, daily budgets of 0–86400 seconds, 1024 event records
and a 1 MiB journal. No eviction, automatic reset or compaction supplies a new
budget. Capacity exhaustion and I/O failures poison the live model. Tests inject
failure before writing, during a record, before synchronization and after
synchronization but before publishing state. These are synthetic cuts; they do
not prove power-loss guarantees of a filesystem or storage device.

## Earlier local validation snapshot

Local environment: Rust 1.101.0, `aarch64-apple-darwin`, 2026-12-31. No dependencies
or lockfile changed. The focused suite uses only synthetic events and temporary
files, without network listeners, privileged tests or host integration:

```sh
cargo test -p omanest-agent --locked --offline time_accounting_model -- --nocapture
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
git diff --check
```

Actual TDD evidence:

- Initial RED: the focused command exited 101 because the model types did not yet
  exist (`could not compile ... due to 137 previous errors`).
- Behavioral RED: with the charging operation stubbed, the focused `active_unlocked`
  test exited 101: `left: 0`, `right: 17`; `0 passed; 1 failed; 34 filtered out`.
- GREEN after implementing interval charging: `14 passed; 0 failed; 21 filtered out`.
- Additional adversarial boundary coverage: `20 passed; 0 failed; 21 filtered out`.
- Independent review follow-up RED, before the bootstrap guard: the full focused
  command exited 101 with **19 passed, 4 failed, 0 ignored, 21 filtered out**.
  Recreating a deleted, spent journal unexpectedly succeeded. The co-restore,
  equal-delta and recovery-enum denial assertions each observed `Some(3600)` instead
  of `None`. The recovery RED stopped on the first enum variant (`TrustedTime`).
- Follow-up GREEN: **25 passed, 0 failed, 0 ignored, 21 filtered out**. Only the
  missing-journal recreation case was closed, conditional on the independently
  retained synthetic decision. The other three tests now explicitly assert the
  demonstrated vulnerabilities, rather than incorrectly requiring protections
  absent from this model. Both recovery variants run in GREEN. Additional tests
  cover absent decisions and consumption on failed creation without overwrite or
  retry. No expected-panic or ignored tests hide these limits.

Final formatting, workspace Clippy with warnings denied, and `git diff --check`
passed again after the review changes. The listener-free workspace regression
command is:

```sh
cargo test --workspace --locked --offline -- \
  --skip online_preview_ --skip website_mode_ \
  --skip refuses_redirects_and_distinguishes_auth_from_outages
```

Earlier result: **137 passed, 0 failed, 8 filtered out**, including two compile-fail
doctests. Review follow-up result: **142 passed, 0 failed, 0 ignored, 8 filtered
out**, including the same two compile-fail doctests (140 unit/integration tests
plus 2 doctests). The unfiltered `cargo test --workspace --locked --offline` has not been
run in this task: eight pre-existing API/agent tests bind temporary loopback HTTP
listeners and are excluded to honor the user's explicit no-listener constraint.
No skipped test was changed. Linux-only tests and the optional pinned-HTTPS
feature were not executed on this macOS/default-feature run.

The tests cover all inactive modes, A/B/A separation, per-device allowance,
over-budget totals, exact midnight, 23/25-hour days, skipped/repeated local hours,
reopen and simulated reboot, monotonic reset, backward and forward clock jumps,
sticky suspicion and both synthetic recoveries, replay/conflict/gap rejection,
crash tails across midnight, bounded storage, invalid configuration, foreign
device/configuration, corrupt records and restore/witness limitations.

These are close/reopen and injected-clock simulations, **not physical reboot or
Omarchy acceptance evidence**. The shared-computer release gates, real switching
accounts, offline policy expiry, trusted-time recovery, parent recovery, uninstall
and any enforcement remain unverified. The earlier local validation snapshot
included no VM, laptop SSH, deployment, production credential changes, commit,
push, PR or merge.

Since that snapshot, the parent committed `6a1958ad` and published the branch under
Mark's card-specific approval. PR creation and CI remain pending.
