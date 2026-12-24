# OmaNest Client

[Full OmaNest plan](PLAN.md) · Release 1 scope, architecture, rollout and acceptance tests.

The planned Omarchy client for OmaNest Hub. **Design stage: not an installed service or an enforcement tool yet.**

## First milestone

Follow `docs/shared-computer.md` in the sibling `omanest` repository. Prove that two siblings can use one Omarchy computer with separate rules and that the parent can recover without the Hub.

## Proposed design

- One Rust system service per computer. Bind each authenticated Linux account to a parent-approved child profile. Never select a profile based on an unverified name supplied by the desktop.
- Persist verified settings and usage locally. Reject stale policy revisions and retain the last valid state while disconnected. Rebooting must not grant a new allowance.
- Enforce limits separately from presentation. Guided offers large approved launch targets; Standard keeps Omarchy’s familiar desktop. Both expose remaining time and requests through an unprivileged interface.
- Start with one managed browser and explicit app and site allowlists. Test direct launches, file handlers and alternate web clients, not just menu visibility.
- Keep a separate parent recovery path. Never modify the packaged Omarchy tree or remove child files during uninstall.

Do not install experimental restrictions on a daily-use machine. Begin with a disposable system and a tested rollback path.

## License

[MIT](LICENSE) © 2026 OmaNest contributors.
