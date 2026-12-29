# OmaNest Client

[Full OmaNest plan](PLAN.md) · Release 1 scope, architecture, rollout and acceptance tests.

A Rust command-line preview for testing [OmaNest Hub](https://github.com/oma-nest/omanest-server) on the **same Linux machine**. Enroll once, download a computer's assigned profiles, then watch changes without modifying the desktop.

**No restrictions are enforced.** This is not an installed system service. It does not create accounts, track usage, filter apps or websites, lock sessions, start at boot or call `/api/ack`. The dashboard should continue to show **Pending**. Downloading a policy is not proof that it was applied.

## Try it locally

Use a trusted development host with Rust and Cargo (tested on Linux with Rust 1.100.1) and a running Hub preview. Use fictional profiles. Do not run as root. From this checkout:

```sh
cargo build --locked
./target/debug/omanest doctor
```

1. In the Hub at `http://127.0.0.1:8787`, create two test profiles and assign them to one test computer. Choose **Create invitation** for that computer.
2. Run `./target/debug/omanest enroll`. Paste the **one-time invitation**, not the parent key, at the hidden prompt. Do not pass it on the command line. The command also accepts one line on standard input. For a different local port, use `enroll --port 18787` instead.
3. Start `./target/debug/omanest watch 5`. In the dashboard, pause one profile or edit its daily allowance. After the watcher prints a new revision, run `./target/debug/omanest profiles` in a second terminal. Check that the other profile is unchanged.
4. Press Ctrl+C to stop polling. To disconnect, revoke the test computer in the Hub, then run `./target/debug/omanest sync` once. The expected access-denied response removes the local enrollment and snapshot. A new invitation is required to pair again.

| Command | Behavior |
| --- | --- |
| `enroll [--port PORT]` | Exchange the invitation for the device credential, save it and fetch the first snapshot. Refuse to overwrite an existing enrollment. |
| `status` | Show local enrollment, cached device revision, profile count and age of the last successful sync. No network check. |
| `profiles` | Show cached names, layouts, requested pause state, minutes and allowed apps/sites. Treat output as private. |
| `account-preview` | Fetch policy and complete UID approvals online; print only the effective UID’s selected profile/rules with **PREVIEW NOT ENFORCED**. No identity arguments or offline fallback. |
| `sync` | Fetch once. Exit unsuccessfully on a rejected policy, connectivity failure, access denial or storage error. |
| `watch [SECONDS]` | Poll immediately, then every 15 seconds by default (1–3600). Back off on connectivity and policy errors. Stop on local errors or denied access. |
| `doctor` | Check local state access and `/healthz` on the saved port, or 8787 before enrollment. This does not authenticate the device. |
| `version` | Print the build version. |

## Boundaries and recovery

- The client contacts only `127.0.0.1` over HTTP. Proxy discovery and redirects are disabled. The local service is **not authenticated**: do not use an untrusted machine, expose the port, or point it at another service. HTTPS and per-device certificates are future work.
- The device token and snapshot are stored together in plaintext in `state.json` under `$XDG_STATE_HOME/omanest` (default `~/.local/state/omanest`). Use `OMANEST_STATE_DIR` for a dedicated, trusted, absolute path. The directory and file must belong to the current user and be private (normally `0700` and `0600`). Never share, commit or copy this file between clients. This does not protect against the same user or an administrator.
- A writer locks the state directory and replaces the file atomically. The client checks the device ID, schema, assignments, app and hostname formats, limits, and device and retained-profile revisions. Responses over 1 MiB are rejected. Older or conflicting snapshots do not replace the cache.
- During outages, `status` and `profiles` still work. Revocation is observable only on the next authenticated request. A policy response of 401 or 403 clears the cache and device credential. If initial sync failed after enrollment, retry `sync`; if the Hub paired but the credential was lost, revoke there and issue a fresh invitation.

## Development

The workspace separates `omanest-core` (policy validation and an isolated account-binding model), `omanest-api` (local HTTP), `omanest-agent` (storage and sync) and `omanest-cli` (commands and foreground polling).

### Fizzy #240: trusted model and separate online preview

`omanest_core::account_binding` remains an isolated pure model for a future service. Its trust-bearing types have private fields, no production constructors and no deserializers. Synthetic unit tests assert trusted inputs; they do not establish real account or parent authority. The model rejects missing inputs, duplicate UID/profile mappings, foreign devices/profiles, mismatched revisions, malformed policy, root, admin accounts and unknown privilege status. Its original RED→GREEN evidence was 11 failures / 1 pass, then 12 passes. **This trusted resolver remains disconnected from HTTP, storage and the CLI.**

The distinct `omanest account-preview` command consumes the sibling, uncommitted Hub #240 preview API. It reads the kernel effective UID with `geteuid`, rejects root, loads the existing private enrollment and makes fresh device-bearer requests to `/api/policy` and `/api/uid-approvals` through the existing fixed `127.0.0.1` HTTP transport. It takes no UID, username or identity environment override. The Hub requires a local parent claim, current device enrollment and CLI-approved asserted mappings; see its exact `bindings-approve` contract.

The preview validates both device IDs, schema, policy against the existing cached-policy baseline, exact device/profile revision pins and the **entire** approval set before selecting one profile. Missing, false/revoked, empty, duplicate, foreign and stale/mismatched assignments fail closed, including invalid mappings for another UID. The selected profile retains its requested pause state and rules. Every call requires both online responses. The preview never uses an offline approval cache, saves approvals, changes the existing state snapshot, modifies OS settings or sends an applied-policy ACK. Schema 1 and the existing commands remain unchanged; `profiles` can still show cached rules offline and `sync` retains its existing revocation cleanup behavior.

**PREVIEW NOT ENFORCED.** This is unprivileged display selection, not a protected service or access grant. User-owned state and unsigned, server-unauthenticated loopback HTTP do not supply trusted provenance. The two responses can race: mismatched pins deny selection, but matching responses do **not** prove a linearizable decision or cancel an overlapping revocation. Approval revisions are validated as positive bounded numbers, not used as a protected freshness anchor. A replay or whole-Hub-database restore can roll back policy, mappings and revocations together. Preview reads do not advance the saved policy baseline. No durable anti-rollback, non-admin checks, UID-reuse protection, session isolation, enforcement, counters, offline expiry or parent recovery is claimed.

Still required for the trusted service: an OS-authenticated account/session source with current privilege checks; protected current parent approvals; authentic policy delivery; protected service-owned persistent policy/counters and a separately recoverable parent route. The preview deliberately supplies none of these trust-bearing inputs.

### Reproduce the Docker-only preview

Use ordinary local Docker containers and fictional data. The runner builds **the explicit current source paths, including uncommitted bytes**, rather than Git HEAD or a prebuilt Hub. It stages allowlisted source into temporary contexts, reports SHA-256 source fingerprints, creates a random project and cleans only that project's containers, volumes, network and image tags. It has a 900-second overall build/scenario budget, per-command timeouts and bounded cleanup.

Replace the example source paths below with absolute paths to your client and Hub #240 checkouts.

```sh
cargo fmt --all --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
git diff --check
python3 tests/account-preview/run.py \
  --client-source /absolute/path/to/omanest-client-240 \
  --hub-source /absolute/path/to/omanest-server-240 \
  --report target/account-preview-report.json
```

The harness uses a Hub and two synthetic desktop containers on an internal network, without host ports, host bind mounts, Docker socket mounts, privileged mode or added capabilities. Runtime filesystems are read-only except disposable state volumes. A fixed, container-local `127.0.0.1:8787` relay forwards to the isolated Hub. Fictional accounts 1001/1002 exist only in the image. To test one enrolled device from both private user directories, the harness copies **only its synthetic enrollment** between those directories over stdin; this is test plumbing, not a supported multi-user credential provisioning design. No host accounts or household services are used. Dependency/image downloads may occur during builds; runtime networking is internal.

See [the runner notes](tests/account-preview/README.md) for checks, evidence and limits. Existing `tests/hub_smoke.py` remains the older Stage 0 test; it was not substituted for this account-preview integration.

## License

[MIT](LICENSE) © 2026 OmaNest contributors.
