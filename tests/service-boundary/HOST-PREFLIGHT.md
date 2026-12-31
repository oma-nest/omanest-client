# Fizzy #240: historical offline preflight and provisioning gates

**Current status:** the [separate host-mode component](HOST-MODE.md) now implements
host service/client inspection and local fixture tests. The material below records
the earlier deny-only preflight and its historical results; statements that host
mode was unimplemented describe that earlier slice. Its validator remains an
advisory check of the old Docker contract, never authorization to provision.
Privileged setup/cleanup, VM boot, physical provisioning and actual login are still
unimplemented or unverified and require separate reviewed approvals.

The [lifecycle follow-up](HOST-LIFECYCLE.md) records the later explicit disposable
isolated VM-only testing approval, a smaller executable transaction model and the
precise unresolved root-helper blockers. It installs and provisions nothing.

**TEST ONLY — NOT ENFORCED. Physical login is unsupported.** The standalone
`host_preflight.py` validates an offline, synthetic snapshot and lists advisory
blockers. It neither collects host inventory nor reads accounts, NSS, procfs or
paths. It imports no Docker runner/helper and executes no commands. There is no
setup, cleanup, remote access, service installation or host serve/client mode.
The existing Linux runtime, Docker contract and exact source allowlist are unchanged.

Every report, including hypothetical compatible observations, contains
`setup_allowed=false`, `access_granted=false`, `applied=false` and
`real_login_supported=false`. Every invocation exits **2 (denied)**. A well-formed
snapshot is only parseable input, never proof of absence, fresh evidence, an
execution/clearance token, parent consent or permission to run anything.

## Known blockers, supplied rather than remotely verified

| Supplied observation or existing contract | Consequence |
| --- | --- |
| `/` is root:root `0555`; runtime requires exactly `0755` | Existing runtime rejects. Do not chmod `/` or relax the Docker check. |
| `passwd: files systemd`, `group: files [SUCCESS=merge] systemd` | Files-only runtime rejects. Numeric vacancy does not prove names, homes or all NSS sources free. Initgroups was not supplied. |
| UIDs 1001/1002 and GID 2400 reportedly unused | Advisory numeric observation only; both account names, group name, local and NSS lookups and home references remain separate checks. |
| `/state` and `/probe` absent | Existing runtime requires exact provisioned roots; it cannot use the proposed project paths below. Do not create host `/state` or `/probe`. |
| Noninteractive sudo unavailable | No privileged execution route is established; this task does not request or attempt one. |
| All five capability sets (including CapBnd) must be zero, NoNewPrivs=1, Seccomp=2, one thread, no tracer, exact credentials/groups | Ordinary login processes are not established as compatible. Adding capabilities or relaxing this contract is not a solution. |
| Exact live PID/start/boot and session/audit pins; every mapped process must remain alive | Restart, logout/relogin and disappearance of either mapped account's process invalidate the fixture. Refreshing account pins alone cannot refresh process pins. |

No target access occurred. The snapshot below preserves missing information as
unknown. Its labels are synthetic encodings of supplied claims, not a signed or
authenticated capture. Even truthful observations can become stale immediately.

## Fixed proposal and exact snapshot schema v1

These names and paths are design reservations, not resources created by this code:

| Account/group | Numeric identity | Proposed home |
| --- | --- | --- |
| `omanest-probe-fiction-a` | UID 1001, primary GID 2400 | `/var/lib/omanest-host-probe-240/home-a` |
| `omanest-probe-fiction-b` | UID 1002, primary GID 2400 | `/var/lib/omanest-host-probe-240/home-b` |
| `omanest-probe-fiction` | GID 2400 | None |

The proposed layout separates a protected, root-owned traversable project parent
from its private children:

| Proposed path | Proposed owner and mode | Role |
| --- | --- | --- |
| `/var/lib/omanest-host-probe-240` | root:root `0711` | Protected project parent; traversal permits access to each account's own home. |
| `/var/lib/omanest-host-probe-240/state` | root:root `0700` | Separate private state/journal child. |
| `/var/lib/omanest-host-probe-240/home-a` | UID 1001, GID 2400, `0700` | Private home for exactly `omanest-probe-fiction-a`. |
| `/var/lib/omanest-host-probe-240/home-b` | UID 1002, GID 2400, `0700` | Private home for exactly `omanest-probe-fiction-b`. |
| `/run/omanest-host-probe-240` | root:2400 `2750`; socket root:2400 `0660` | Protected socket root and socket. |

Parent traversal allows home access without granting read access to private state
or the other account's home. A `0700` project parent would prevent that home access.
These modes and access properties are proposals, **not implemented or verified**,
and remain subject to independent design review and disposable VM review/testing.
These names and paths differ from the Docker account names, group name,
`/home/<name>` homes and roots; **no runtime adapter exists**. No arbitrary name,
numeric identity, path or command may be supplied.

The new proposed `state` child is **not inventoried by the current limited snapshot
schema**. The fixed path schema and tests remain unchanged. A future harness must
require exact absence for every child or ancestor it would create, including this
state child and the socket, and descriptor-safe checks for every created child and
every ancestor. The existing snapshot cannot supply those checks.

Input is one UTF-8 JSON object on stdin, at most **16,384 bytes**, followed by EOF.
The CLI reads at most 16,385 bytes to detect overflow; it has no streaming collector
or wall-clock input deadline. Use a finite offline file, not a live producer.
Only the exact `--test-only` argument is accepted; other arguments, including
setup/cleanup/help/path arguments, produce a fixed denial without reading stdin.
No output file is opened by the program. No new dependencies are required.

All keys shown below are required at every object level. There are no optional or
extension fields or arrays. Duplicate keys (including escaped equivalents), unknown
keys, missing keys/accounts, wrong types, bad UTF-8/BOM, non-JSON numbers, trailing
data and malformed/oversized/deeply recursive input reject the entire snapshot.
Input values and exception details are never echoed for invalid input.

| Field | Exact allowed values and meaning |
| --- | --- |
| `version`, `test_only`, `evidence` | Integer `1` (not boolean/float), boolean `true`, literal `"synthetic-untrusted"` |
| `root.uid`, `root.gid` | Integer 0 through 4294967295, or `"unknown"`; nonzero/unknown blocks |
| `root.mode` | Four ASCII octal digits, or `"unknown"`; anything except `"0755"` blocks |
| Each `nss` value | `"files"`, `"files systemd"`, `"files [SUCCESS=merge] systemd"`, `"other"`, `"unknown"`, `"ambiguous"`, `"unreadable"`; `initgroups` also allows `"absent"`. Only files, or absent initgroups, match the old contract. These are exact labels, not an NSS parser. |
| Each account's `local_name`, `local_uid`, `nss_name`, `nss_uid` | Independently `"absent"`, `"conflict"`, `"unknown"`, `"ambiguous"`, `"unreadable"`. Local means complete local database assessment; NSS means effective configured-source assessment by that exact name or numeric UID. An existing entry, even with expected values, is a conflict for proposed creation. |
| Each account's `local_home`, `nss_home` | Same lookup labels; asks whether **any** record references that proposed home, independently of name/UID lookups. Incomplete enumeration or uncertain NSS coverage is unknown, not absent. |
| `group.local_name`, `local_gid`, `nss_name`, `nss_gid` | Same lookup labels, for the fixed group name and GID separately; all four must assert absence to avoid an additional blocker. |
| Each fixed `paths` and `docker_roots` value | `"absent"`, `"present"`, `"symlink"`, `"unknown"`, `"ambiguous"`, `"unreadable"`. Present means any existing object, not just a directory. Dangling symlinks remain symlinks. Permission/traversal errors never mean absent. |

Every inventoried project path, including both homes, must independently assert
absence to avoid an additional conflict blocker. Absent parents do not fill missing child
observations automatically. Conversely `docker_roots` flags absence as a blocker
for the old Docker contract; `present` proves neither safe ownership/mode nor
runtime readiness. Ancestor safety, mount identity and concurrency are not
represented by this intentionally small schema and must not be inferred from it.

Output has exactly `test_only`, `evidence`, `snapshot_status`, `blockers` and the
four false flags above. `evidence` is always `"untrusted-advisory"`.
`snapshot_status` is `"well_formed"`, `"invalid"` or `"not_read"`. Blockers always
include `offline_snapshot_cannot_authorize_host_provisioning`; invalid input adds
`invalid_snapshot`, bad arguments add `explicit_test_only_stdin_required`, and a
read error adds `snapshot_read_failed`. Well-formed conflicts use fixed schema
field names and enumerated states. No field can authorize execution.

### Complete synthetic sample (not physical-host evidence)

The reported unused numeric IDs are conservatively represented only as NSS
numeric-lookup claims. Local database completeness, names and homes were not
supplied and remain unknown. Save just this JSON as a finite local input if desired:

```json
{
  "version": 1,
  "test_only": true,
  "evidence": "synthetic-untrusted",
  "root": {"uid": 0, "gid": 0, "mode": "0555"},
  "nss": {
    "passwd": "files systemd",
    "group": "files [SUCCESS=merge] systemd",
    "initgroups": "unknown"
  },
  "accounts": {
    "omanest-probe-fiction-a": {
      "local_name": "unknown", "local_uid": "unknown",
      "nss_name": "unknown", "nss_uid": "absent",
      "local_home": "unknown", "nss_home": "unknown"
    },
    "omanest-probe-fiction-b": {
      "local_name": "unknown", "local_uid": "unknown",
      "nss_name": "unknown", "nss_uid": "absent",
      "local_home": "unknown", "nss_home": "unknown"
    }
  },
  "group": {
    "local_name": "unknown", "local_gid": "unknown",
    "nss_name": "unknown", "nss_gid": "absent"
  },
  "paths": {
    "/var/lib/omanest-host-probe-240": "unknown",
    "/var/lib/omanest-host-probe-240/home-a": "unknown",
    "/var/lib/omanest-host-probe-240/home-b": "unknown",
    "/run/omanest-host-probe-240": "unknown"
  },
  "docker_roots": {"/state": "absent", "/probe": "absent"}
}
```

Safe offline invocation only (expected exit 2):

```sh
python3 -B tests/service-boundary/host_preflight.py --test-only < target/host-preflight-240-synthetic.json
python3 -B -m unittest discover -s tests/service-boundary -p 'test_host_preflight.py' -v
```

## Review gates for future, separate work — not implemented

An **executable privileged setup/cleanup harness and host serve/client mode are
NOT implemented due to the blockers above**. Temporary fictional-account approval
does not authorize target changes. No runnable privileged instructions are supplied.
Before even a disposable VM implementation can become a physical-host candidate:

1. Review a distinct host mode without weakening the Docker guarantees. Resolve
   host root modes, descriptor-safe traversal of all project-path ancestors,
   symlink/hardlink/mount aliases, exact root ownership/modes and race-safe socket
   handling. Use retained descriptors, restrictive exclusive creation and identity
   rechecks; never trust string-prefix containment or a prior snapshot. Never chmod
   `/`, replace global `/etc`, change NSS globally, overwrite `/usr/share/omarchy`,
   enable a service or change desktop configuration for this probe.
2. Design NSS/systemd compatibility explicitly: local and effective name/numeric
   lookup consistency, duplicate/merged results, dynamic identities and complete
   supplementary membership, initgroups behavior, unavailable sources and changing
   observations. Unknown or ambiguous coverage must stop creation/selection.
   A files-only scan or successful numeric lookup cannot establish absence across
   configured sources. Do not silently strip `systemd` or `[SUCCESS=merge]`.
3. A separately reviewed, user-invoked harness must recheck **both** exact account
   names/UIDs/GIDs/homes, group name/GID, all home references and all proposed paths,
   including children omitted from the current schema. Require exact absence of
   every child/ancestor to be created and descriptor-safe checks of every created
   child and every ancestor immediately before controlled exclusive creation.
   Any preexisting account, home, group or path stops it. Use appropriate account
   database synchronization; an inspection followed by an unsynchronized create
   is insufficient.
4. Define a root-owned, durable journal before mutations, recording intended and
   completed steps, exact resource identities and harness ownership. Cover recovery
   after **each** partial failure, interruption, crash and reboot, including the
   gap between resource creation and journal commit. Ambiguous state never deletes:
   stop for human recovery. Cleanup can remove only verifiably harness-created,
   still-matching resources, with no personal files. Never delete preexisting
   accounts/homes; name, UID or pathname equality alone is not creation proof.
5. Supply a protected account lifecycle/generation authority and privilege
   assessment, including sudo/polkit and non-group grants. Invalidate old mappings
   before account changes, quiesce old processes, advance never-reused generations,
   and defend currentness against stale deployment. Passwd/procfs and this JSON
   cannot establish account incarnation or non-admin status.
6. Define exact process-pin lifecycle across actual login/logout, restart, multiple
   sessions, PID reuse and either account being absent. Retain root-service/non-root
   UI separation, connection `SO_PEERCRED`/groups, kernel peer pidfd, complete mapping
   validation and final liveness/privilege rechecks. The UI cannot self-register an
   identity. Desktop layout is never a permission boundary. Do not pretend that a
   refreshed test fixture or unset audit fields authenticate an Omarchy login.
7. Preserve the explicit no-grant result and disconnection from `Trusted*`, signed
   verification, `InspectionStore` and applied ACKs. This work adds no trusted time,
   signer, signed account-generation binding, durable authorization/counters,
   production permission or recovery authority. Whole-root restore remains a blocker.

Outer source review of the bounded offline preflight code/tests is complete, with
this layout clarification; no code defect was found in that slice and runtime is
unchanged. This is not production or security certification. Independent review of
any future privileged design/implementation remains outstanding. A human must also
approve a specific disposable VM image/snapshot, exact fictional identities and
paths, mutation list, foreground lifetime, journal/recovery design,
stop conditions and separate offline parent recovery route. VM testing must cover
each failure point above, concurrent/racing creation and replacement, unreadable
and aliased paths, NSS conflicts, partial cleanup, reboot recovery, ordinary login
privileges, A→B→A actual login/logout, process disappearance/restart, revocation and
expiry. Ambiguity must preserve resources. Verify uninstall and the sibling
`docs/shared-computer.md` acceptance plan, including offline expiry/counters and
independent parent recovery, before reporting support. Unit tests supply none of
that physical/Linux evidence. Only after reviewed VM evidence and another explicit
human approval of the exact physical-host plan could physical use be considered.

## Local validation — 2026-12-30

Executed on macOS as a non-root user, Rust/Cargo 1.101.0 and Python 3.15.3.
Cargo commands used `CARGO_NET_OFFLINE=true` and `TMPDIR=/private/tmp`.
No packages were installed. The existing Python suites used their private,
disposable scratch fixtures; their Docker calls were mocked.

Tests preceded implementation. A deny-only scaffold first produced 111 assertion
failures and one test-observer AttributeError (the scaffold never read input).
Initializing that observer before implementation produced a clean behavioral RED:
**12 tests, 112 assertion failures, zero errors**. The minimal validator then
passed all 12; no further implementation refactor was needed. The two new Rust
contract tests passed immediately against unchanged runtime code and are explicitly
**baseline preservation**, not RED or observed Linux/physical-login evidence.

| Command/check | Result | Ignored local log under `target/` |
| --- | --- | --- |
| `cargo metadata --offline --locked --format-version 1` | Exit 101: broad dependency metadata requested uncached `curve25519-dalek-derive`; no download attempted. The macOS build checks below resolved offline. | `host-preflight-240-offline.log` |
| `python3 -B -m unittest discover -s tests/service-boundary -p 'test_host_preflight.py' -v` | RED exit 1, 112 assertion failures; GREEN exit 0, 12 passed | `host-preflight-240-red-behavior.log`, `host-preflight-240-green.log`; initial observer error retained in `host-preflight-240-red.log` |
| `cargo test --locked -p omanest-boundary-probe host_contract_baseline` | Exit 0; 2 passed, 15 filtered | `host-preflight-240-rust-baseline.log` |
| `cargo test --locked -p omanest-boundary-probe` | Exit 0; 17 passed | `host-preflight-240-rust-focused.log` |
| `cargo fmt --all --check` | Exit 0 | `host-preflight-240-fmt.log` |
| `cargo test --workspace --locked` | Initial sandbox run: 14 passed, 4 existing tests failed at forbidden loopback binds. Same non-root command with local test sandbox exception: exit 0; 84 tests + 2 compile-fail doctests passed | `host-preflight-240-workspace-tests.log`, `host-preflight-240-workspace-tests-local.log` |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Exit 0 | `host-preflight-240-clippy.log` |
| `python3 -B -m unittest discover -s tests/account-preview -p 'test_*.py' -v` | Exit 0; 25 passed | `host-preflight-240-preview-safety.log` |
| `python3 -B -m unittest discover -s tests/service-boundary -p 'test_*.py' -v` | Exit 0; 22 passed (10 existing + 12 new) | `host-preflight-240-boundary-safety.log` |
| Documented JSON through actual CLI | Expected exit 2; well formed, 24 blockers, four false flags | `host-preflight-240-sample.log` |

The dependency metadata failure and sandbox socket failures are environment
limitations, not behavioral RED. No Docker integration, Hub smoke, Linux-specific
kernel/service tests, privileged tests, VM or physical acceptance tests ran here.
No commit, push, PR, Fizzy write, remote/SSH access, account creation, service
installation or host configuration change occurred. MIT licensing is preserved.
Outer review of the bounded offline preflight source is complete with the layout
clarification above. Independent review of any future privileged design/implementation
and all human/VM gates above remain outstanding; no production or security
certification is claimed.
