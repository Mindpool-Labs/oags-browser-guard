# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Email `security@mindpool.io` with:
- A concise description of the vulnerability and affected component (`oags-browser-core`, `oags-browser-transport`, or `oags-browser-cli`).
- Minimal reproduction steps or a failing test case.
- Any relevant threat-model assumptions (`standalone` vs isolated microVM/CVM deployment).

We acknowledge reports within 48 hours and coordinate disclosure once a fix is verified.

## Trust-Boundary Scope

- In `standalone` mode, the guard protects a single-user trusted workstation or single-tenant runner; host root and other local OS users on the same machine are inside the trust boundary.
- Multi-tenant or untrusted workloads require OS/microVM/CVM network isolation enforcing that browser processes can reach only the session egress proxy.
