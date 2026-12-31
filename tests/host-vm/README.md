# #240 disposable Omarchy VM proof

**Implemented: a bounded rootless Podman + QEMU launcher.**
The [reported target proof](#reported-target-proof-after-package-fix-2026-12-30)
passed `verify --test-only` at initial launcher revision `25cd248`, then
preparation, the live KVM probe and UEFI boot with guest SSH on the parent's
rootless Podman laptop target at `4c19606` with unchanged base pins.
Verification was not rerun at `4c19606`.
The result is `uefi_ssh_proven_lifecycle_unverified`, with
`lifecycle_supported:false`. Earlier mocked/local checks and target failures
remain recorded separately below. No ISO installer is supplied.

This does not implement or authorize the root helper described in
[HOST-LIFECYCLE.md](../service-boundary/HOST-LIFECYCLE.md). Its systemd vacancy,
mutation fence and creation receipt blockers remain. No account provisioning,
policy enforcement, reboot recovery, offline parent recovery, uninstall or
[shared-computer acceptance](https://github.com/oma-nest/omanest/blob/main/docs/shared-computer.md)
support is established, even if the boot proof passes. Use fictional fixtures
only; **never put production data, real child information or credentials here**.

## Fixed inputs and provenance

| Input | Pin |
| --- | --- |
| Official stable VM | `https://nightly.omarchy.org/stable/4.6.3/558/omarchy-4.6.3.qcow2` |
| SHA-256 | `e45a7154a9cae82711e859bb082b90544449a67105c871493a2e7e67016140b8` |
| File size | 4,902,223,872 bytes |
| Fedora preparation base (OCI linux/amd64 single manifest) | `registry.fedoraproject.org/fedora@sha256:1ace973b468d2a1c986dfe3d29ae1525937af78b13877e45028a5aa955044bcf` |
| Fedora containing OCI multiarch index | `sha256:540a478fc25d266a6c63f13050b6dfd6232e9937c8af9025e7eb3c4e6e7d8a51` |
| Guest / public desktop and sudo password | **`omarchy` / `omarchy`** |
| Predownloaded host cache | `~/.cache/omanest-240-vm/omarchy-4.6.3.qcow2` |

The pins and public credentials were checked against the official
[stable/latest.json](https://nightly.omarchy.org/stable/latest.json) over HTTPS
on 2026-12-30. **This manifest/image provenance is not GPG-signed.** TLS plus the
reviewed SHA-256 pin provides transport/integrity checking, not an independently
signed release. The launcher fetches only the small manifest, with certificate
and hostname verification using `/usr/bin/curl`, without proxies or redirects.
The first `-q` disables curl configuration files; the environment excludes proxy
and TLS overrides. Only the exact HTTPS URL and status 200 are accepted.
`--max-time 20` is backed by an external monotonic **20-second total elapsed
budget**: transfer/process completion gets 18 seconds, reserving two seconds to
kill and reap only the owned curl child. Trickling bytes cannot renew that budget.
Stdout is capped live at 16 KiB plus the fixed status/URL trailer; the accepted
body is at most 16 KiB. It never downloads the disk or an installer.
If `latest.json` moves, is unavailable or disagrees with any VM pin,
the stage stops; it never selects a new release automatically.

Every runtime stage hashes the entire base before using it. On first verification,
the cache is read with no-follow/owner/regular-file/single-link checks and copied
while hashing to an exclusive project file. Size, hash and descriptor metadata
must match before publication as mode `0400`. Only the verified project copy is
mounted, read-only; the host cache and home directory are never shared. Subsequent
stages rehash this project copy. The implementation-task checks did not hash a
real cached disk; the later target proof below records a matching base hash/size.

The official [vm-boot helper](https://nightly.omarchy.org/stable/4.6.3/558/unpacked/vm-boot)
was read for its systemd SMBIOS credential contract; it is not executed or copied
as a launcher. It uses direct kernel boot. This harness instead requires OVMF
UEFI and verifies `/sys/firmware/efi` over guest SSH. The later target `boot`
result below establishes this narrow UEFI/SSH proof for the tested configuration;
the implementation-task checks alone did not. Missing firmware,
missing SSH, a stalled boot or failure at 3 GiB stops the proof. No direct-kernel,
TCG, ISO, extra-memory or privileged fallback is implemented.

## Operator execution after review

Requirements: native x86_64 Linux; an ordinary non-root account; already installed
Python 3, TLS-capable curl at `/usr/bin/curl` with the system CA trust store,
rootless Podman at `/usr/bin/podman`, crun, systemd user cgroup v2
delegation, and usable `/dev/kvm`. The launcher installs **no host packages**,
changes no groups/permissions/SELinux policy, and starts no Podman machine or
remote connection. Unsupported inspection schemas, missing delegation, KVM
access or SELinux denials are blockers to review, not reasons to loosen checks.
Keep the checkout and its ancestors non-group/world-writable, without symlinks.
The fixed mount path grammar excludes commas, colons and shell metacharacters.

From this checkout on that approved Linux target, execute each stage separately:

```sh
python3 -B tests/host-vm/run.py verify --test-only
python3 -B tests/host-vm/run.py prepare --test-only
python3 -B tests/host-vm/run.py probe --test-only
python3 -B tests/host-vm/run.py boot --test-only --allow-boot
```

- `verify`: checks native rootless Podman and HTTPS manifest, then hashes/stages
  the existing cache. Requires roughly 15 GiB free before the first copy.
- `prepare`: creates a container from the pinned Fedora digest. Only this stage
  uses bridge networking to fetch Fedora packages; it has **no KVM device**.
  The host checks container configuration before starting it; the shell inside
  checks actual cgroup limits before running DNF. Distro signature checking is
  explicitly enabled for repository and local packages. QEMU, OVMF, Python and
  OpenSSH clients are installed **inside this container only**, then committed
  by exact container ID. The package NEVRAs stay in
  `/opt/omanest-vm/packages.txt` in the resulting image. No SSH keys exist in it.
  The signed DNF list explicitly includes `qemu-device-display-virtio-vga`.
  Before preparation succeeds, bounded QEMU help queries require the exact
  `virtio-blk-pci`, `virtio-vga`, `virtio-rng-pci` and `virtio-net-pci` models and
  the exact `user` network backend. Each query has a five-second command deadline
  and a 64 KiB live stdout cap, with the existing bounded termination waits;
  stderr is discarded and errors expose only fixed labels. These help queries
  do not boot a guest, open its disks or configure networking.
  A project receipt stores the resulting immutable image ID and script hash.
  Preparation refuses to overwrite an existing receipt.
- `probe`: uses that exact local image ID with `--pull=never`; hashes the disk;
  validates actual runtime cgroups, loopback-only networking, zero capability
  sets and no-new-privileges; opens `/dev/kvm`, verifies API version 12 and calls
  `KVM_CREATE_VM`, immediately closing the empty VM descriptor. **No guest is
  started.** This proves more than checking the device's existence. Only after
  successful checks and verified cleanup does it durably publish `probe.json`.
  The receipt binds the exact prepared image ID, verified disk SHA-256 and size,
  Fedora digest, launcher/guest/prepare source hashes, host machine and boot
  identity, account, kernel and expected limits. A new probe invalidates the old
  receipt first; failed probes leave no usable success receipt.
- `boot`: requires a matching current probe receipt and the separate explicit
  `--allow-boot` gate. Missing, malformed or stale receipts refuse before container
  creation. A changed image, source, host/account, host reboot or limits requires
  a new successful probe. Boot rehashes the base and repeats live checks, then
  rechecks the receipt and bindings before permitting QEMU to start. Inside the
  container, the package/capability preflight runs again before overlay creation,
  UEFI variable copying, credential generation or VM launch. Generates a
  fresh Ed25519 key inside runtime tmpfs. Injects only its public key using
  SMBIOS `io.systemd.credential.binary:tmpfiles.extra`. Starts the disk with
  OVMF, polls one fixed SSH proof through `podman exec`, then stops QEMU and
  removes the exact container. A pass means only that key authentication as
  `omarchy` and UEFI boot were observed. No general guest command is accepted.

Package repositories are live, so the Fedora base and VM are pinned but package
resolution is **not bit-for-bit reproducible**. Preserve the resulting image ID
and package inventory for repeat runs. Changed guest/prepare sources reject the
prepared image receipt; any changed launcher/guest/prepare source rejects the
probe receipt. These are local operator records, not signed authority or protection
against the same trusted user/root. Updating pins or rebuilding requires a reviewed change;
there is no command-line image/path/resource override.

## Runtime boundary and budgets

The runtime has `--network=none`, no published ports and no host network/PID/IPC
namespace. QEMU's user-mode NIC uses `restrict=on,ipv6=off` and its sole forward
is `127.0.0.1:2222` **inside the container**. SSH runs only via `podman exec` in
that container; there is no host SSH, host port or external guest connectivity.
There is no guest filesystem share, Docker/Podman socket, host agent socket,
USB, GPU or disk device passthrough. `/dev/kvm:rw` is the only explicitly passed
host device; standard OCI pseudo-devices still exist.

When `HostConfig.Devices` is populated, inspection must contain exactly the one
`/dev/kvm` to `/dev/kvm` mapping with `rw` permissions. Only omitted/null or empty
device metadata may instead use `Config.CreateCommand`: it must be a JSON argv
array exactly equal to the immutable full command captured before `podman create`,
including executable/global options, name, cidfile, label, all runtime flags,
the two mounts, image ID and entrypoint. That command must contain the sole
`--device=/dev/kvm:/dev/kvm:rw` device flag. Missing commands, extra/reordered or
changed arguments and malformed device metadata deny. No normalization or
substring matching is used. This alternate assertion allows container startup,
not KVM or boot permission, and is checked again while running and before the
boot permit alongside the existing inspection and namespace gates.

Inside the runtime container, every KVM probe and boot permit requires a live,
nonsymlink character device at `/dev/kvm`, major/minor **10:232**, with mode
**0600, 0660 or 0666**. An `O_NOFOLLOW | O_NONBLOCK | O_RDWR | O_CLOEXEC` open
must yield a descriptor whose filesystem device/inode, device number, mode and
owner/group match the inspected node and an immediate path reread. Only then
may API-version and VM-creation ioctls run. Missing, unreadable, false or replaced
nodes fail closed; a failed permit check cannot write `/run/permit`, and boot
repeats the guard before disk/QEMU work. These are live checks in the QEMU
container, not claims about an unbooted Omarchy guest or protection against the
trusted operator/root changing the runtime after validation.

Both preparation and runtime request 2 CPU worth of quota, **5 GiB memory**,
zero swap (`memory-swap` equals memory), and **128 pids**. The running container
must expose exact cgroup v2 values `memory.max=5368709120`, `memory.swap.max=0`,
`pids.max=128`, `cpu.max=200000 100000` in a private cgroup namespace. Discrepancies
stop execution; no silent warning or best-effort limit is accepted. QEMU has
exactly **2 vCPUs and initially 3072 MiB guest RAM**, `-accel kvm` only.

Both create commands fix `--cgroupns=private`. Inspection must report `private`,
or may omit/null `HostConfig.CgroupnsMode` only when the actual create arguments
contain exactly that explicit option without a competing cgroup namespace flag.
Empty, host, shared and other explicit modes reject. Omitted/null metadata is
only sufficient for the prestart check, not proof of isolation. Before releasing
the preparation permit or executing the runtime probe, the launcher checks
`/proc/PID/ns/cgroup` for the exact inspected running PID against the launcher's
`/proc/self/ns/cgroup`. Their device/inode identities must differ. The container's
user and cgroup namespace identities must remain unchanged across an immediate
inspection/procfs reread with the same running PID, configuration and image.
Unreadable or changed evidence blocks progress. Boot repeats this validation
after its probe and receipt checks, immediately before the boot permit.

Both stages omit `--userns=private` and use the rootless default, with independent
checks before package installation or VM disk/boot mutation. The supported map
contract is exactly `0 HOST_ID 1` followed by `1 100000 65536`, for **both** UID
and GID; each host ID comes from the launcher's local account and must be
1–99999. Other subordinate allocations require a reviewed change. Preparation
checks `/proc/self/{uid,gid}_map` using Bash before installing Python; runtime
checks the same kernel files in Python before its existing cgroup/KVM guards.
Expected host IDs are explicit container environment values, not inherited
operator overrides. Host root, identity/shared maps and incomplete/unknown maps
are rejected.

Podman inspection must report default (`""`) or `private` `UsernsMode`, with
exact matching `HostConfig.IDMappings` if present. The default mode may omit
that field because [Podman 6.2.1 creates its outer rootless namespace outside
libpod](https://github.com/containers/podman/blob/v6.2.1/libpod/define/container_inspect.go).
An omission is not mapping evidence. After start, the launcher uses the exact
inspected running PID to check `/proc/PID/{uid,gid}_map` against the same contract
and verifies its user namespace differs from the launcher's. It then rechecks
inspection and namespace identity. Unreadable maps, an unknown PID, host/shared
namespace modes, identity maps or any mismatch block progress. Preparation waits
up to 30 seconds for a host-written permit in its existing read-only `/input`
mount before `dnf`; runtime retains its probe and explicit boot permit gates.
No extra host mounts or privilege are added. These checks establish separation
from the host user namespace, not a unique namespace per rootless container;
other containers owned by the same trusted user may share Podman's outer namespace.

The runtime root filesystem is read-only, all capabilities dropped, and
no-new-privileges set. The only host bind mounts are the project base read-only
and a newly created project run's `work` directory read-write. The latter contains
only a disposable qcow2 overlay and OVMF variable-store copy. Keys, host-key TOFU
state and the public credential are confined to a 16 MiB `/run` tmpfs. SSH uses
no host config/agent/password, no forwarding, and accepts a fresh host key only
inside this isolated disposable boot. That is not a production host-identity PKI.

Conmon's container timeout is 900 seconds for preparation and 360 seconds for
runtime; QEMU's SSH deadline is 300 seconds. Startup inspection must permit boot
within 30 seconds. Each control/SSH command has a timeout; termination has a
bounded kill escalation for the owned QEMU child. Killing the controller cannot
remove a started container's conmon runtime deadline. A container created late
but never started has no running-container watchdog; see reconciliation below.
Abrupt machine failure still needs manual review.
Output suppresses guest console, subprocess stderr and all key material. Blockers
are fixed labels; no guest output is included in reports. Host command stdout is
drained during execution with a 512 KiB cap; container child commands, including
SSH, have a 64 KiB cap. Neither waits for process exit to check output size.
Overflow or timeout aborts the command, terminates only the owned child and waits
at most two seconds before kill escalation and a further two-second wait. Reads
remain subject to the deadline even with continuous output or stdout EOF.
Manifest retrieval uses its stricter total budget and immediate child kill
described above, rather than these additional termination waits.

An 8 GiB per-file size rlimit bounds overlay growth, and the launcher requires
10 GiB free before runtime. This is not a filesystem reservation/quota: other
processes can consume the disk. The base copy, package/image storage and container
monitor are outside the guest RAM budget; resource limits do not promise a total
laptop memory/disk cap. The same local user/root and a compromised host runtime
are trusted; a rootless VM harness is not protection against them.

## Cleanup and failure evidence

An exclusive project lock prevents overlapping launcher runs. Each run uses a
generated token and private directory. Before `podman create`, the launcher writes
and fsyncs `container-intent.json` and its parent directory, recording the unique
intended name, label and immutable image reference. Create uses that name, label,
image and `--cidfile`. After an
ambiguous create (including timeout before the cidfile), cleanup queries only
that exact intended name, with at most five attempts and bounded command waits.
It requires one matching name/label, the intended image and an exact full ID,
checks agreement with any cidfile, and durably records `resolved-container.json`
with both container and image IDs before cleanup. Runtime image identity must
match the exact prepared image ID. Preparation requires the exact pinned Fedora
`ImageName` and exactly the pinned multiarch index `540a478f…` in `ImageDigest`.
On every identity check, including cleanup, `podman image inspect` reads only the
immutable pinned `FEDORA` single-manifest reference. Its single result must report
the pinned amd64 single manifest `1ace973b…` in `Digest`, `Architecture: amd64`,
and an `Id` matching the container's `Image` config ID. `RepoDigests` must contain
both exact Fedora repository references, one for each pinned digest. Extra entries
cannot authorize another container digest. Reversed or coincident manifest/index
digests deny. The resolved config ID remains pinned across checks. Unsupported,
missing, malformed or changed evidence fails closed; no mutable tag or
container-supplied reference is used for image lookup. This relies on the trusted
local Podman image store. The launcher does not fetch or hash registry manifests,
traverse index descriptors, or independently validate the config blob.

Cleanup rechecks identity and state by full ID. **No force removal is used.**
A running container discovered after ambiguous creation or without a successful
launcher start is `UNVERIFIED` and preserved, without stop or removal. Resolving
its identity does not resolve the create timing ambiguity. A timed-out start
also grants no authority to stop a running result.

For a known successfully started container still running, cleanup issues one
`podman stop --time=5 FULL_ID` with a 10-second command budget, then rechecks
identity and requires `exited` with `Running:false`. A container already exited
needs no stop. Only confirmed inactive containers receive `podman rm FULL_ID`
(20-second command budget), followed by an exact-ID absence check. A concurrent
start can make non-force removal fail; it never triggers escalation. Start,
stop and removal intents are fsynced before their respective commands. A failed
or timed-out stop/removal, failed post-check, or unknown/inconsistent state
returns `UNVERIFIED`, retains evidence and never blindly retries cleanup.

Names are never mutation targets; there is no broad enumeration, global
prune, image deletion or volume deletion. Conflicting/foreign identities, missing
or invalid IDs, unresolved late creation and failed cleanup return `UNVERIFIED`
and preserve the run directory. An absent name during reconciliation is not proof
that an in-flight create cannot finish later. No cleanup success or watchdog is
claimed in that case; the operator must review the durable intended identity.

A create-command failure now reports the fixed label
`podman_create_failed_or_timed_out`. If reconciliation/cleanup remains uncertain,
the label also retains `container_cleanup_UNVERIFIED_preserve_project`. No stderr
is disclosed, no absence is inferred from a command failure, and neither create
nor ambiguous cleanup is retried. The existing bounded read-only reconciliation
and exact-ID cleanup rules remain unchanged.

On success, only the two known overlay/firmware files are unlinked after container
absence is verified. On failure they remain for review; they are disposable,
never a production disk. Receipts, the HTTPS manifest snapshot, verified base
and prepared image remain for review/reuse. The operator must inspect retained
exact IDs before any manual removal. Nothing recursively deletes project or
personal files. The project remains MIT licensed.

## Local verification without a VM

```sh
python3 -B -m unittest discover -s tests/host-vm -p 'test_*.py' -v
python3 -B -m unittest discover -s tests/account-preview -p 'test_*.py' -v
python3 -B -m unittest discover -s tests/service-boundary -p 'test_*.py' -v
bash -n tests/host-vm/prepare.sh
python3 -B - <<'PY'
from pathlib import Path
for path in Path('tests/host-vm').glob('*.py'):
    compile(path.read_bytes(), str(path), 'exec')
PY
cargo fmt --all --check
cargo test --workspace --locked --offline
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
git diff --check
```

The VM tests prohibit unmocked subprocess, HTTPS and KVM operations. One separate
test executes only the extracted builtin-only Bash map-check function against
temporary fictional map files; it never executes the preparation script. Temporary
fictional files exercise hash rejection and file safety; command assertions and
mocked errors cover limits, network/SSH/QEMU shapes, fail-closed checks, streaming
overflow/noisy guest output, stale/missing receipts, boot gates, late creation,
trickling HTTPS bodies, immutable image identity, unexpected running containers,
ambiguous stop/removal and non-force exact-ID cleanup. Passing mocks does not validate an installed Podman schema,
DNF availability, firmware layout, resource delegation, boot or real containment.

Initial implementation record on 2026-12-30 in this macOS checkout: 27 host-vm, 25 account-preview and
22 service-boundary Python tests passed (74 total). Python compilation and Bash
syntax checks passed. Cargo formatting, 120 workspace tests plus two compile-fail
doctests, and warning-denied Clippy passed with locked/offline dependencies.
Tracked and new-file whitespace/diff checks passed. The seven preexisting
modified/untracked lifecycle model and documentation files retained their exact
SHA-256 fingerprints. Only `tests/host-vm/` was added by that implementation task.
Those checks did not hash the real cache or execute target stages and do not
establish VM support. Later target results are separate evidence.

NO-GO follow-up on the same lifecycle branch (2026-12-30): 48 host-vm,
25 account-preview and 22 service-boundary Python tests passed (95 total), using
the three `unittest discover` commands above. Python compilation and `bash -n`
passed. `cargo fmt --all --check`, `cargo test --workspace --locked --offline`
(120 tests plus two compile-fail doctests), and
`cargo clippy --workspace --all-targets --locked --offline -- -D warnings` passed.
Tracked and untracked-file diff/whitespace checks passed. SHA-256 comparisons
confirmed all 13 existing host-probe source and lifecycle documentation files
were unchanged; `prepare.sh` was also unchanged. That follow-up changed only
`run.py`, `guest.py`, `test_run.py` and this README under `tests/host-vm/`.
That follow-up's checks did not execute laptop/SSH/Podman/KVM/VM stages.
Late-creation and cleanup evidence is deterministic mocked coverage, not real
runtime proof.

Second independent NO-GO follow-up (2026-12-30): changed only `run.py`,
`test_run.py` and this README. The three `unittest discover` commands above
passed 65 host-vm, 25 account-preview and 22 service-boundary tests (112 total).
Coverage includes trickling bodies under an external elapsed deadline, live
manifest overflow, curl failure/late completion, late running creation with and
without a cidfile, unexpected running state, immutable image mismatch, stop and
remove timeouts/post-check failures, and no force/global targeting or blind
cleanup retries. Existing conmon deadlines and probe/source gates remain intact.
Python compilation, `bash -n`, `cargo fmt --all --check`,
`cargo test --workspace --locked --offline` (120 tests plus two compile-fail
doctests), `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`,
and tracked/untracked-file diff/whitespace checks passed. SHA-256 comparisons
confirmed all 69 existing non-ignored repository files outside `tests/host-vm/`
unchanged, including the other #240 work; `guest.py` and `prepare.sh` were also
byte-identical. That follow-up's checks did not perform live HTTPS retrieval,
laptop access, Podman, KVM or VM operations. They do not validate actual
curl/Podman schemas or VM behavior on the disposable target, and do not establish
support.

For later target runs, record the tested source revision or hashes, image pins,
stage, outcome, blockers and cleanup result in sanitized evidence. Keep private
operator paths, host/account identifiers and credentials out of public records.
A `verify`, `prepare` or `probe` result does not establish `boot` success; even a
successful `boot` result does not establish lifecycle or shared-computer support.

## Reported target failure and compatibility correction (2026-12-30)

Operator-provided evidence, not a target run performed by this correction:
the first approved laptop `prepare` returned
`container_cleanup_UNVERIFIED_preserve_project` before a cidfile existed.
Independent read-only manual reconciliation found the exact intended container
absent, no corresponding events and no running create. A separate bounded
diagnostic `podman create` with the same flags returned exactly:

```text
Error: must provide at least one UID or GID mapping to configure a user namespace
```

The reported target uses rootless Podman 6.2.1 and crun; its default maps
container UID 0 to the invoking account's UID 1000 and the subordinate range
100000–165535. Explicit `--userns=private` without mappings caused this failure.
The correction above also requires the corresponding GID map; it does not
assume that the reported UID evidence proves GID mapping, successful preparation,
KVM or VM execution. The manual reconciliation is separate operator evidence,
not a retroactive launcher cleanup success or permission to retry. Retain the
durable intent and report; future manual reconciliation must check that exact
intended identity and outstanding create activity before considering any action.
No automatic force cleanup, retry or broad search/removal is introduced.

This correction was made locally on the existing PR #8 branch. No laptop,
SSH, Podman or VM action, commit, push or PR update was performed. Changed
guest/preparation sources invalidate old prepared-image receipts, and launcher
changes invalidate old probe receipts through the existing source gates.

Local correction validation: the three `unittest discover` commands above passed
74 host-vm, 25 account-preview and 22 service-boundary tests (121 total).
Coverage includes default and explicit inspection maps, host/shared/unknown maps,
UID/GID mismatches, unreadable/replaced process evidence, both mutation gates and
fixed create-failure reporting without retries. `bash -n`, Python compilation,
`cargo fmt --all --check`, `cargo test --workspace --locked --offline`
(120 tests plus two compile-fail doctests),
`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`, and
`git diff --check` passed. Diff review confirmed changes only to `run.py`,
`guest.py`, `prepare.sh`, `test_run.py` and this README. These checks do not prove
the target's GID map, procfs permissions, runtime inspection schema or VM support.

## Second reported target mismatch: single manifest versus index (2026-12-30)

Parent-provided live evidence, not execution by this correction: the next
approved laptop `prepare` created the exact intended container, then failed
closed with cleanup `UNVERIFIED`. Read-only inspection found pinned Fedora
`sha256:1ace973b…` in the local image's `RepoDigests` and `Digest`, while the
container's `ImageDigest` was `sha256:540a478f…`. Its `ImageName` was the pinned
reference and its `Image` config ID matched the local pinned image.

The parent independently fetched the exact HTTPS registry blobs and reported
matching SHA-256 hashes: `1ace973b…` is a **571-byte OCI amd64 single manifest**;
`540a478f…` is a **1413-byte OCI multiarch index** whose `linux/amd64` descriptor
points exactly to the pinned `1ace973b…` manifest. These are the full digest pins
in the input table above. The previous description reversed this relationship.
This correction relies on that supplied independent observation; no registry
request or blob hashing was performed in this local correction.

The parent independently verified the exact name, label and `created` state,
local pinned repository digest and image ID, then removed only the exact full
container ID **without force** and confirmed absence. That is separate manual
cleanup evidence; the launcher result remains `UNVERIFIED`. It does not prove
successful package preparation, KVM, boot, lifecycle or shared-computer support.

Independent review rejected the initial uncommitted digest fix because appending
an arbitrary container digest to `RepoDigests` was enough to pass. This correction
pins both digests explicitly and implements the exact binding above. It changes
only `run.py`, `test_run.py` and this README. It does not introduce retry,
alternate image selection or force removal. No laptop, SSH, Podman, external network,
KVM or VM operation, commit, push or PR update was performed for this correction.
The corrected inspection contract still needs a separately approved target run;
mocked results do not establish that all required fields pass there. Existing
probe receipts are invalidated by the launcher source change.

Local regression evidence: before the exact-pin fix, the mocked tests reproduced
three failures: accepting an arbitrary extra repository digest, allowing cleanup
with that changed digest, and accepting coincident manifest/index digests.
After the fix, all 82 host-vm tests passed. Coverage includes reversed digest
relationships, missing exact digests, forged references/config IDs, malformed
image inspection, wrong architecture, changed cleanup evidence, reconciliation
and non-force removal with exact-ID absence confirmation.

Final local validation: the three `unittest discover` commands above passed
82 host-vm, 25 account-preview and 22 service-boundary tests (129 total).
Python compilation, `bash -n tests/host-vm/prepare.sh`, `cargo fmt --all --check`,
`cargo test --workspace --locked --offline` (120 tests plus two compile-fail
doctests), `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`,
and `git diff --check` passed. Existing Rust HTTP tests use local loopback
fixtures; no external network or target execution was performed. Diff review
confirmed only the three already modified files listed above remain changed.

## Third reported target mismatch: null cgroup namespace metadata (2026-12-30)

Parent-provided evidence, not execution by this correction: the approved laptop
`prepare` at commit `307d1bd` failed with `proof_failed_preserve_project`, while
exact cleanup succeeded. The run directory contained `resolved-container.json`
and `remove-intent.json`, with no `start-intent.json`; the exact container was
absent. This is a prestart failure, not a package preparation or VM result.

A separate bounded create-only diagnostic using the same flags and bind mount
reported `HostConfig.CgroupnsMode=null` on Podman 6.2.1 despite explicit
`--cgroupns=private`. All other relevant inspection fields matched. That diagnostic
container was never started, was removed only by exact full ID without force,
and its absence was verified. This establishes the observed inspection schema;
it does not establish the running container's actual cgroup namespace.

The correction accepts only the narrowly gated omission described above and
requires live kernel namespace separation and a stable reread before releasing
preparation/probe/boot gates. Existing user mappings, resource/device/network and
mount checks, image identity, exact cleanup and receipt gates remain in place.
The launcher source change invalidates existing probe receipts. No laptop access,
SSH, Podman, KVM or VM execution, commit, push or PR operation was performed for
this correction. A separately approved target run is still needed to verify
procfs access, running isolation, package preparation, probe and boot; no lifecycle
or shared-computer support is claimed.

Local correction validation: the three `unittest discover` commands above passed
90 host-vm, 25 account-preview and 22 service-boundary tests (137 total).
New cases cover omitted/null prestart metadata with and without the fixed private
request, explicit shared/unknown modes, live private/host/changed/unreadable
namespaces, PID/configuration/image reread changes, preparation/probe/boot gate
order and exact non-force cleanup after a running namespace denial.
Python compilation, `bash -n tests/host-vm/prepare.sh`, `cargo fmt --all --check`,
`cargo test --workspace --locked --offline` (120 tests plus two compile-fail
doctests), `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`,
and `git diff --check` passed. Rust HTTP fixtures use local loopback; the namespace
and container tests are mocked. Diff review found changes only to `run.py`,
`test_run.py` and this README on the existing PR #8 branch.

## Fourth reported target mismatch: empty device metadata (2026-12-30)

Parent-provided bounded live evidence, not execution by this correction: the
approved `prepare` passed and recorded the immutable prepared image ID beginning
`495cd425…`; the exact preparation container was confirmed absent. The following
`probe` failed with `unexpected_device` before start. Cleanup of that exact probe
container succeeded, and no probe receipt was published.

A separate bounded, create-only runtime diagnostic used the same flags and exact
two mounts. Podman 6.2.1 reported `HostConfig.Devices=[]` despite the sole explicit
`--device=/dev/kvm:/dev/kvm:rw` option. `Config.CreateCommand` contained the exact
`podman create` argv, and all other runtime inspection fields matched. The
parent reported that this diagnostic never started, was removed by its exact
full ID without force, and was confirmed absent. This establishes only the
reported prestart inspection behavior; it supplies no live KVM node, ioctl,
probe, boot or lifecycle evidence.

The correction implements the exact-argv alternate assertion and live descriptor
checks described above. Explicit device metadata, network, mount, resource,
capability, namespace, image and receipt gates remain; exact-ID non-force cleanup
is unchanged. Changed `guest.py` bytes invalidate the old prepared-image receipt
(including `495cd425…`), and source changes invalidate any old probe receipt.
This correction does not rewrite or remove receipts or authorize another run.
Fresh preparation needs separate operator handling of the retained receipt;
preparation continues to refuse overwrite. A separately authorized target run
must still establish the new image, running node/descriptor checks and probe
before boot can be considered. Shared-computer support remains unverified.

Local correction validation: `python3 -B -m unittest discover -s tests/host-vm
-p 'test_*.py'` passed **99 tests**; the same discovery command for
`tests/account-preview` and `tests/service-boundary` passed **25** and **22**
respectively (**146 Python tests**). New cases cover omitted/empty metadata,
immutable intent, missing/malformed commands, mutation of every argv position,
extra/duplicate devices and flags, explicit device denial, other runtime gates,
changes after start/before permit, false/symlink/wrong-number/wrong-mode KVM nodes,
changed descriptor/path identity, unreadable evidence and exact non-force cleanup.
The controller scenarios use mocked Podman/procfs/KVM; no live proof is claimed.

`python3 -m py_compile tests/host-vm/run.py tests/host-vm/guest.py
tests/host-vm/test_run.py`, `bash -n tests/host-vm/prepare.sh`,
`cargo fmt --all --check`, `cargo test --workspace --locked --offline`
(**120 tests plus two compile-fail doctests**),
`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`,
and `git diff --check` passed. Rust HTTP fixtures use local loopback.
Diff review found only `run.py`, `guest.py`, `test_run.py` and this README changed
on the existing PR #8 branch. No laptop, SSH, Podman, KVM or VM operation,
commit, push or PR update was performed. Account switching, offline expiry,
parent recovery and uninstall on a disposable target remain untested.

## Reported boot failure: missing virtio-vga module (2026-12-30)

Parent-provided evidence, not execution by this correction: an approved isolated
boot with a matching KVM probe failed with `command_failed`. The exact container
was removed, no QEMU remained running, and the private run overlay and UEFI vars
were retained. No guest login was observed.

The parent separately created a bounded rootless, network-none diagnostic
container using the same image and overlay, with QEMU `-S` (CPUs frozen; no guest
execution). It reported the exact error:

```text
qemu-system-x86_64: -device virtio-vga: virtio-vga is not a valid device model name
```

The diagnostic was removed by exact ID without force and absence was verified.
The parent identified Fedora 43's official `qemu-device-display-virtio-vga`
package as the module provider. This correction uses that supplied finding;
no package repository or target was contacted locally.

The fix adds that package to the existing signed DNF install list and adds the
bounded exact-device/backend preflight described above. `-display none`, the
private overlay, runtime and boot gates, and exact-ID cleanup remain unchanged.
The optional host-side `command_failed` classification was left unchanged.
Passing help queries establishes advertised capabilities only; it does not
prove device initialization, UEFI boot or guest SSH.

Both `guest.py` and `prepare.sh` changed, so existing prepared-image receipts and
probe receipts are stale under the existing source-hash checks. No retained
receipt, overlay or UEFI vars was rewritten or removed. Preparation still refuses
receipt overwrite; a future separately authorized target run needs operator
handling of the old receipt, fresh preparation and a matching fresh probe before
boot. This local correction supplies no authorization or evidence for that run.

Local correction validation: `python3 -B -m unittest discover -s tests/host-vm
-p 'test_*.py'` passed **107 tests**; the same discovery command with `-v` for
`tests/account-preview` and `tests/service-boundary` passed **25** and **22**
respectively (**154 Python tests**). New regressions failed before the fix and
now cover every missing boot device, misleading device names/descriptions,
missing or similar backend names, empty/unrecognized listings, command failure,
timeout, live output overflow and fixed error reporting. Missing capabilities
deny before overlay/firmware/credential mutations or VM launch. A separate test
checks that either changed preparation source rejects the old image receipt
before base verification or container creation. QEMU and runtime operations are
mocked; the tests execute no real QEMU, SSH, Podman or KVM operation.

`bash -n tests/host-vm/prepare.sh`, in-memory Python compilation of the host-vm
scripts, `cargo fmt --all --check`, `cargo test --workspace --locked --offline`
(**120 tests plus two compile-fail doctests**),
`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`, and
`git diff --check` passed. Rust HTTP fixtures use local loopback; no external
network or laptop access occurred. Diff review found changes only to
`prepare.sh`, `guest.py`, `test_run.py` and this README on the existing PR #8
branch. No commit, push or PR operation was performed. Live package installation,
capability-query output, UEFI boot and SSH remain unverified by this correction;
account switching, offline expiry, parent recovery and uninstall remain untested
on a disposable target.

## Reported target proof after package fix (2026-12-30)

Parent-provided real target evidence for #240 / PR #8, recorded here without
rerunning target operations: the laptop checkout advanced from `c295dc2` to
`4c19606` after the signed Fedora `qemu-device-display-virtio-vga` package fix.
The earlier failed boot and bounded diagnostics above remain failure evidence.
Verification passed on the initial launcher revision `25cd248`; it was not
rerun at `4c19606`. The later preparation, probe and boot passed at `4c19606`
with unchanged base pins:

| Command (`python3 -B tests/host-vm/run.py …`) | Source revision | Reported result |
| --- | --- | --- |
| `verify --test-only` | `25cd248` | Passed; base image SHA-256 and size matched the fixed input pins above. |
| `prepare --test-only` | `4c19606` | Passed with the signed Fedora virtio-vga package fix. |
| `probe --test-only` | `4c19606` | Passed; `stage_base` rehashed the base; receipt bound to the current source, host, limits and image. |
| `boot --test-only --allow-boot` | `4c19606` | Passed; `stage_base` rehashed the base; UEFI boot and guest SSH proven, lifecycle unverified. |

The last boot returned:

```json
{"passed":true,"result":"uefi_ssh_proven_lifecycle_unverified","lifecycle_supported":false}
```

An independent read-only follow-up confirmed the exact boot container was absent,
no project containers remained, that boot's work overlay directory was empty and
no QEMU process remained. It also invoked `require_probe(binding)` and checked
the base size via `stat(base)`, confirming the probe receipt's current bindings
and the pinned base size. It did not independently rehash the base: the hash
evidence comes from verification at `25cd248` and the probe/boot `stage_base`
rehashes at `4c19606`. This is scoped boot cleanup evidence, not
uninstall proof or a claim that retained base images, prepared images and receipts
were removed.

This proves only the reported target stages and disposable UEFI/SSH boot. It
does not establish real account protection or account switching, a root helper,
reboot persistence/recovery, offline expiry/counters, parent recovery, uninstall
or shared-computer support. The lifecycle blockers remain unresolved.
This documentation finalization performed no SSH, Podman, network or VM operation.
