# AGENTS.md — `oags-browser-guard`

> Contributor and agent engineering rules for `Mindpool-Labs/oags-browser-guard`.

## Scope & Hard Guardrails

- **Not a browser:** Never fork Chromium, Blink, V8, Gecko, or WebKit. Always wrap unmodified upstream browser binaries.
- **Pure safe Rust:** Every crate in this workspace MUST declare `#![forbid(unsafe_code)]`.
- **Sans-IO core boundary:** `crates/oags-browser-core` MUST remain strictly sans-IO (no `tokio`, no network sockets, no filesystem I/O, no KVM/hypervisor dependencies) so it can be embedded cleanly in both standalone CLIs and isolated microVM/CVM guests.
- **Public OSS hygiene:** All code, docs, tests, and commits must use neutral, public-facing engineering language. Never include internal business strategy, private repository paths, or proprietary code.
- **DCO required:** Every commit MUST include `Signed-off-by: Name <email>` (`git commit -s`).

## Branch & Verification Hygiene

- Develop on `dev` (or feature branches off `dev`); merge to `main` only for releases.
- Keep green before committing:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
