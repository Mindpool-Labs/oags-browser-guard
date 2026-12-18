# Changelog

This file follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.0]

### Added

- Added closed `BrowserGuardReasonCode`, `AllowedAlternativeCode`, and
  `BrowserGuardInterceptV1` wire types in `oags-browser-core` with pair-coherence
  validation so governed runtimes can surface deterministic browser intercept
  codes without raw DOM or URL leakage.

## [0.2.0]

### Added

- Added the fail-closed read-only W3C WebDriver BiDi transport adapter
  (`WebDriverBidiReadOnly`) in `oags-browser-transport` with full read-only
  conformance parity (`network.beforeRequestSent` interception, `bodySize: 0`
  enforcement, popup blocking, child-iframe isolation, navigation-scoped
  opaque `ref_id`s, and signed receipt chaining).
- Added preload hardening, startup probe verification, `script.realmCreated`
  worker-realm termination, and fatal-error request-failure draining for the
  BiDi read-only transport.
- Documented `webdriver_bidi_readonly` in `spec/wire-compatibility.md` with
  zero breaking changes to `oags.browser.*.v1` wire schemas.

## [0.1.0]

### Added

- v0.1.0 introduces the OAGS Browser Governance Profile v1, a sans-IO Rust core,
  a Chromium pipe transport and the `oags-browser-guard` CLI.
- Added signed session grants, request approvals, execution budgets and
  bounded accessibility snapshots with navigation-scoped references.
- Added a loopback CONNECT proxy with session authentication, address
  checks and connection pinning.
- Added `serve-mcp`, `doctor` and offline `verify-ledger` commands, signed
  receipt chains, durable mutation checkpoints and conformance vectors.
- Added Linux and macOS checks, dependency and secret scans, release
  archives, a CycloneDX SBOM, signed checksums and provenance attestations.

### Security

- Reject unknown browser switches and lossy JSON body previews. Recheck
  grant and approval deadlines after the operator acknowledges the intent.
- Use curve25519-dalek 5.1.0 for the locked Ed25519 implementation.

[Unreleased]: https://github.com/Mindpool-Labs/oags-browser-guard/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Mindpool-Labs/oags-browser-guard/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Mindpool-Labs/oags-browser-guard/releases/tag/v0.1.0
