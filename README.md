# oags-browser-guard

`oags-browser-guard` is **not a browser** and **not an enterprise-browser replacement**. It is a vendor-neutral, Apache-2.0 OAGS governance boundary that wraps unmodified browsers when autonomous agents invoke them as a tool.

## Why This Exists

Modern browsers expose automation interfaces (Chrome DevTools Protocol, W3C WebDriver BiDi, and emerging agent tool surfaces), yet open-source browser automation lacks a cryptographically verifiable governance boundary:

- Agents commonly receive raw, unrestricted protocol access (`file://`, arbitrary JavaScript evaluation, ambient host cookies).
- Untrusted web content can attempt to prompt-inject agents into unauthorized `POST`/`PUT`/`PATCH`/`DELETE` mutations or cross-origin exfiltration.
- Browser actions produce no offline-verifiable audit trail bound to an explicit capability grant and approval decision.

`oags-browser-guard` implements the **OAGS Browser Governance Profile (`oags-browser-v1`)** in pure Rust (`#![forbid(unsafe_code)]`) without forking Chromium, Blink, V8, Gecko, or WebKit.

## Protocol and compatibility

Read the [v1 protocol and guard architecture](spec/oags-browser-v1.md) for
the trust model, request checks and ledger verification rules. The
[wire compatibility policy](spec/wire-compatibility.md) lists the frozen
schemas and the checks for independent implementations.

## Explicit Non-Goals

- **No browser fork:** The guard uses unmodified upstream binaries. Supply `--chromium-sha256` to pin the launcher executable.
- **No human workforce browser:** Employee tab DLP, bookmark sync, and human browsing UX are out of scope.
- **No replacement for local execution authority:** Enforces locally verified OAGS grants and issuer-signed approvals and emits hash-chained Ed25519 receipts; policy authority and human approval UX remain in the caller's OAGS runtime.

## Workspace Layout

```text
oags-browser-guard/
├── crates/
│   ├── oags-browser-core/       # Pure sans-IO Rust library (grants, approvals, URL/IP policy, receipts, AX filter)
│   ├── oags-browser-transport/  # Async browser adapters (private FD 3/4 CDP pipe in v0.1; W3C BiDi read-only in v0.2)
│   └── oags-browser-cli/        # Standalone CLI, MCP stdio server, guard-owned forward egress proxy, supervisor
└── spec/
    └── vectors/                 # Canonical JSON & Ed25519 golden test vectors
```

## License & Provenance

Licensed under the [Apache License, Version 2.0](LICENSE). All contributions require a Developer Certificate of Origin (`Signed-off-by`) commit trailer.
