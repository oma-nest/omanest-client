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

The workspace separates `omanest-core` (policy validation), `omanest-api` (local HTTP), `omanest-agent` (storage and sync) and `omanest-cli` (commands and foreground polling).

```sh
cargo fmt --all --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --locked
python3 tests/hub_smoke.py
```

The last command requires Python 3, local Docker, port 18787 free and a trusted `omanest-server-hub:latest` image. Build that image with `docker compose -p omanest-server build hub` in the Hub checkout first. The script uses its own disposable container, anonymous volume and temporary client directory. It checks enrollment and replay, a separate unassigned child, automatic updates, no false acknowledgements, offline reads, restart, revocation and re-enrollment. It does not use the household instance on port 8787.

**Next:** prove [shared-computer isolation and parent recovery](https://github.com/oma-nest/omanest/blob/main/docs/shared-computer.md) in a disposable Omarchy VM before testing privileged features. See [AGENTS.md](AGENTS.md) for repository conventions.

## License

[MIT](LICENSE) © 2026 OmaNest contributors.
