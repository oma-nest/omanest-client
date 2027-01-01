# Fizzy #249: local package source and offline preflight

**Source slice only. No real Arch package has been built or installed.**
The [PKGBUILD](PKGBUILD) packages the existing unprivileged preview as
`omanest-preview`, from source commit `2d74a519c5ec0c0b200ac97a115394fae5a9371d`.
It does not package a service, host probes, account setup, enforcement, enrollment
data, hooks, signing keys or this development inspector. The CLI binary still
reports its upstream `0.1.0` version; `r249` identifies this experimental recipe.
The previous [feasibility assessment](../../docs/offline-distribution-feasibility.md)
remains the record for #246; its caller-supplied signature booleans are **not used**.

## Source and build contract

The [source manifest](source-manifest.json) pins the source archive, Cargo.lock,
target and requested Rust/Cargo versions. Reproduce the source bytes locally:

```sh
mkdir -p -m 0700 "$HOME/.cache/omanest-build"
chmod 0700 "$HOME/.cache/omanest-build"
git archive --format=tar --prefix=omanest-client/ \
  --output="$HOME/.cache/omanest-build/omanest-client-2d74a519.tar" \
  2d74a519c5ec0c0b200ac97a115394fae5a9371d
```

The archive SHA256 is
`cd3094a32331f43b8b37791f3e05dfc401c18547bc199b3a48c0011b105507a8`.
The source test regenerates it from the pinned commit and checks the actual hash.
The source pin intentionally excludes these uncommitted packaging files. Review
and record the recipe digest separately before any future build.

`build()` refuses root and non-Linux/non-x86_64 hosts, checks compiler versions and
the lock digest, and selects only `omanest-cli` with Cargo `--frozen`. Source is a
local archive; the recipe has no download or dependency-install step. Missing
offline dependencies fail the build. Cargo offline mode does not sandbox build
scripts: a future approved builder must independently disable networking and
exclude signing keys, household data, host mounts and host Docker sockets.

`package()` only stages the binary and MIT license into makepkg's empty canonical
`$startdir/pkg/omanest-preview`. It refuses root, wrong destinations, aliases and
nonempty staging. Local tests call **only this staging function**, using fictional
non-executable bytes. This is neither a pacman installation nor a privileged
mutation. Same-user concurrent filesystem interference is not isolated by these
checks. The two payload paths are:

- `usr/bin/omanest-preview`
- `usr/share/licenses/omanest-preview/LICENSE`

The recipe produces uncompressed `.pkg.tar` for this bounded inspector. The planned
`.pkg.tar.zst` distribution format is not implemented here. The pinned Linux Rust
toolchain's availability, Arch dependency resolution, immutable builder/snapshot,
system package inventory and dependency-cache provenance remain unverified. Their
missing values are explicit `null` entries, not invented pins. Do not treat this
as a reproducible or release-ready recipe, and do not run it on a daily-use host.

## Read-only CLI

Use an ordinary account, Python >=3.10 and absolute canonical paths without
symlinks, `.` or `..`. Python 3.15.3 was used locally. No third-party Python modules
are required. Inputs must be singly linked, regular, current-user-owned files
without group/world write permissions. Root execution is refused.

The [artifact manifest example](artifact-manifest.example.json) deliberately has
unusable `null` size/digest fields: no real package exists. After a future approved
build, record the actual package byte count and lowercase SHA256 in a separate
copy. These fields are untrusted integrity expectations, **not signatures**. The
source manifest is build documentation, not a substitute artifact manifest.

```sh
python3.15 -B packaging/arch/preflight.py inspect-package \
  --manifest /absolute/canonical/artifact-manifest.json \
  --package /absolute/canonical/omanest-preview-0.1.0.r249-1-x86_64.pkg.tar

python3.15 -B packaging/arch/preflight.py plan install \
  --manifest /absolute/canonical/artifact-manifest.json \
  --package /absolute/canonical/omanest-preview-0.1.0.r249-1-x86_64.pkg.tar

python3.15 -B packaging/arch/preflight.py plan uninstall \
  --observed-installed-version 0.1.0.r249-1
```

`inspect-package` checks strict JSON (including duplicate/unknown-field rejection),
source/lock/target identity pins, actual size/SHA256, a bounded uncompressed tar
layout, exact package name/version/architecture in `.PKGINFO`, and the ELF64
little-endian x86_64 executable header. It rejects links, special files, duplicate
members, hooks, non-allowlisted paths, unexpected modes and PAX extensions. It
opens file descriptors without following symlinks and reads at most 64 MiB for
the package and 16 KiB for JSON. It never extracts, executes or modifies inputs.
`.BUILDINFO` and `.MTREE` are opaque bounded metadata, not verified provenance or
pacman validation. An ELF header does not establish executable correctness.

Exit **0** means only that bytes and structural checks match the untrusted
manifest. Output still has `release_authenticated:false`,
`build_provenance_verified:false` and `mutation_authorized:false`. Source strings
matching reviewed pins do not prove that the binary was built from that source.
The complete package and manifest remain unauthenticated. No signature flag,
caller signer, trusted-key option, force switch or executor exists. Invalid input
returns **2** with a fixed error code; rejected argument values are not echoed.

`plan install|upgrade|rollback|uninstall` emits descriptive required steps,
preservation requirements, an empty mutation list and explicit blockers. Every
well-formed plan exits **3**, including on Linux x86_64. Host OS/architecture come
from the running platform, with no CLI override; a match does not prove Arch,
Omarchy or login compatibility. Plans are not durable receipts or authorization
tokens and must never be used as input to a future executor.

For upgrade/rollback, `--observed-installed-version` is an untrusted observation.
Direction checks recognize only `0.1.0.rN-R` integer tuples, not general pacman
version ordering. Unknown ordering denies; equal/reversed upgrades and rollbacks
add blockers. A properly directed rollback still lacks independent parent
approval, protected security floor and state compatibility. Uninstall takes no
package or invitation and cannot remove any file.

For install only, optional `--invitation-metadata` accepts exactly
`{"schema":1,"issued_at":10,"expires_at":40}` with nonnegative integer timestamps
and strictly increasing expiry. **Never supply an invitation token, identity,
parent credential or device secret.** Host wall time can flag expiry/future issue,
but cannot prove validity. Renewing this metadata does not change package bytes
or remove the redemption/authorization blockers. Protected time, single use,
replacement/revocation and device-bound redemption remain external requirements.

## Safety gates still open

Every operation remains blocked by external parent authentication, protected
identity/time and installed state, durable journal/recovery and the Arch/login/
account-isolation VM matrix. Package operations additionally lack release signature
authority. No verification or signature custody is implemented or faked. Key
bootstrap/rotation/revocation, independent anti-rollback state, recovery without
the Hub, and account lifecycle authority are not supplied.

There is no privileged executable mutation, pacman wrapper, service activation,
account creation, filesystem transaction, applied ACK or access grant. Real
install/upgrade/rollback/uninstall, account switching, offline expiry, reboot,
fault recovery, protected counters and prior-setting restoration are **UNRUN**.
`/usr/share/omarchy`, personal files, policy, counters, freshness, security floor
and independent parent recovery are explicit preservation requirements, not
claims that a future installer has met them. Local fixtures verify zero changes
to fictional copies. No actual protected host path was touched.

The current host is Darwin arm64. A separately authorized disposable Arch x86_64
builder/VM, real release trust and parent authorization sources are the concrete
blockers to advancing beyond this slice. No supported platform or release matrix
is established. See [local test evidence](../../tests/arch-installer/README.md).

## Unsigned Actions CLI candidate (separate from the Arch recipe)

`candidate_manifest.py` (Python >=3.11, standard library only) takes **no arguments**.
The main-only workflow runs it after building the CLI and redirects its stdout:

```sh
python -B packaging/arch/candidate_manifest.py >> "$GITHUB_OUTPUT"
```

The script anchors reads and staging to its own checkout, independent of the
calling directory. Required environment: `GITHUB_SHA` (40 lowercase hex characters,
exactly equal to `git rev-parse HEAD`), positive decimal `GITHUB_RUN_NUMBER`,
`GITHUB_RUN_ATTEMPT` and `GITHUB_RUN_ID`, `GITHUB_REPOSITORY=oma-nest/omanest-client`,
`TARGET=x86_64-unknown-linux-gnu` and `RUST_TOOLCHAIN=1.101.0`. Optional `ImageOS`
and `ImageVersion` are recorded as untrusted strings. The workspace Cargo version
must be a numeric `major.minor.patch`; it becomes
`<version>-preview.<run>.<attempt>-<first-12-SHA-characters>`.

Only `target/x86_64-unknown-linux-gnu/release/omanest` is read as binary input.
The script checks its ELF64 little-endian x86_64 header, stages that exact byte
snapshot, rereads it to detect copy alteration and hashes the actual staged bytes.
Cargo.lock is hashed from bytes too. Success creates exactly these two paths:

- `target/client-candidate/omanest-<candidate-version>-x86_64-unknown-linux-gnu`
- The adjacent filename with `.manifest.json` appended.

Stdout contains only `artifact=`, `binary=` and `manifest=` step outputs on success.
There is no output-path argument, and the script never opens `GITHUB_OUTPUT`;
only the workflow's shell appends stdout to the runner-provided command file.
Existing staging, symlink path components, linked/nonregular binary input, invalid
identity and server/Arch target/version labels are rejected. No existing path is
removed or overwritten. Partial failures leave their new staging for inspection
and emit no step outputs; retries require a fresh workspace. Tests clean only
fixture-owned temporary directories under `target/candidate-manifest-tests/`.

The manifest fixes `artifact_kind: unprivileged-cli-preview`, `signed: false` and
`release_ready: false`; the artifact name ends in `unsigned-nonrelease`. Header,
checkout and checksum checks do not prove source-to-binary provenance or identify
arbitrary ELF payloads as client code. The CI build selects `omanest-cli --bin
omanest`; this is not a server release or an Arch installer. Same-user concurrent
filesystem interference is not isolated. No signing, installation, tag, Release,
secret or supported-platform claim is added. See the
[exact local test commands and limitations](../../tests/arch-installer/README.md).
