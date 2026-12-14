# Supported versions

The rule is in [SECURITY.md](../SECURITY.md), "What is supported": the **latest release** gets every security fix; the **previous minor release** gets fixes for High and Critical problems for 30 days after the new minor release; anything older gets none. A new patch release (0.7.1 after 0.7.0) replaces the one before it: update.

| Release | Date | Status |
|---|---|---|
| **0.13.0** | 2026-12-14 | supported: the latest. Clients that offer no ALPN protocol are refused from this release ([upgrading.md](upgrading.md)) |
| 0.12.4 | 2026-12-12 | previous minor: High and Critical fixes only, **until 2027-01-13**; then not supported |
| 0.12.3 | 2026-12-12 | replaced: update. `sys/health` tells its version only to a client with a verified certificate from 0.12.4 |
| 0.12.2 | 2026-12-09 | replaced: update. Built with Go 1.26.11 (images 1.27.4): four `net/http` vulnerabilities, fixed from 0.12.3 |
| 0.12.1 | 2026-12-08 | replaced: update. A reader of the audit on standard output that stops reading hangs every call |
| 0.12.0 | 2026-12-07 | replaced: update. `hsmgate check` tries the PIN of a `pin_file` on the card |
| 0.11.0 | 2026-12-01 | High and Critical fixes only, **until 2027-01-06** (the date set when 0.12.0 came out); then not supported |
| 0.10.2 | 2026-11-29 | High and Critical fixes only, **until 2026-12-31** (the date set when 0.11.0 came out); then not supported |
| 0.10.1, 0.10.0 | 2026-11-28, 2026-11-27 | replaced: update |
| 0.9.4 | 2026-11-20 | previous minor: High and Critical fixes only, **until 2026-12-27**; then not supported |
| 0.9.3, 0.9.2, 0.9.1 | 2026-11-19, 2026-11-15 | replaced: update (0.9.0 was tagged but never released) |
| 0.8.0 | 2026-11-13 | High and Critical fixes only, **until 2026-12-15**; then not supported |
| 0.7.3 | 2026-11-11 | High and Critical fixes only, **until 2026-12-13** (the date set when 0.8.0 came out); then not supported |
| 0.7.2, 0.7.1, 0.7.0 | 2026-11-10, 2026-11-09, 2026-11-03 | replaced: update. 0.7.2 and earlier have GO-2026-6859 (net/http), fixed from 0.7.3 |
| 0.6.0 | 2026-10-23 | High and Critical fixes only, **until 2026-12-03** (the date set when 0.7.0 came out); then not supported |
| 0.5.x and older | 2026-10-20 to 2026-10-23 | not supported |

How to read it: while the project is 0.x a minor release may change the configuration or the formats; [upgrading.md](upgrading.md) lists what each one changed, and `hsmgate check -config ...` with the new binary tells whether your file still loads (it needs no PIN). What is sealed in a format that is still supported (`ecies2`, `ecies3`, `ecies4`: every suite is always read, [key-management.md](key-management.md)) stays readable across releases. The old `ecies1` was dropped at 0.4: `rewrap` such texts with 0.3.x first ([upgrading.md](upgrading.md)).

The Helm chart has the version of the release it was made with (`helm install ... --version 0.13.0` starts the image of the same release). Releases, their signatures and their SBOM: [GitHub releases](https://github.com/zystem/hsmgate/releases), [verifying-releases.md](verifying-releases.md).

This page is updated by each release ([releasing.md](releasing.md)).
