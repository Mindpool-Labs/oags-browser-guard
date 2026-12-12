# Contributing to `oags-browser-guard`

Thank you for your interest in contributing to `oags-browser-guard`.

## Developer Certificate of Origin (DCO)

All commits must be signed off under the [Developer Certificate of Origin (DCO 1.1)](https://developercertificate.org/) using `git commit -s`:

```text
Signed-off-by: Your Name <your.email@example.com>
```

## Engineering Requirements

- All workspace crates enforce `#![forbid(unsafe_code)]`.
- `oags-browser-core` must remain strictly sans-IO with zero async runtime or OS-specific hypervisor dependencies.
- New wire contracts or protocol changes must include deterministic golden test vectors in `spec/vectors/`.
- Run before opening a pull request:
  ```bash
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  ```
