# omanest-client — contributor instructions

This repository owns the Omarchy agent and desktop integrations. Start with `README.md` and the shared-computer test plan in `oma-nest/omanest`.

- Keep the system service separate from the unprivileged interface. Bind each child to an authenticated local account. A desktop layout is never a permission boundary.
- Persist verified policy and counters across reboots. Reject stale updates. Preserve a separate offline recovery route for parents. Never overwrite `/usr/share/omarchy` or remove personal files.
- Use a disposable VM for privileged tests. Once the Rust manifest exists, run `cargo fmt --check`, `cargo test` and `cargo clippy --all-targets -- -D warnings`. Test switching accounts, offline expiry, recovery and uninstall before reporting support.

## Working agreement

- Use a separate branch and open a pull request for every change, including documentation. Never commit or push directly to `main` or `master`. Leave merging to the maintainer.

- Inspect status and existing changes before editing. Preserve unrelated work. Keep each change small, with tests and documentation appropriate to the feature.
- Never use real child information in tests, issues, public commits or screenshots. No keylogging, screenshots of child activity or collection of full browsing histories.
- Distinguish planned behavior from verified functionality. Report the commands run, what passed and anything not checked. Keep the project MIT licensed.
