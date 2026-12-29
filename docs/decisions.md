# Decisions and authorship

## Who wrote what

| Part | Written by |
|---|---|
| Project brief | Owner |
| Project setup, CI, context files | Claude |
| HDR-01 and the local HTTPS test server | Claude |
| HTTP client, `wsa scan`, `Target` and the tests for `check_scope` | Claude |
| `check_scope` | Claude (first reserved for the owner, see 2026-12-29) |
| CKE-01 | Claude (first reserved for the owner, see 2026-12-29) |
| COR-01 | Claude (first reserved for the owner, see 2026-12-29) |

## Decisions

| Date | Decision | Reason | Proposed by | Decided by |
|---|---|---|---|---|
| 2026-12-29 | TLS-03 lowers the OpenSSL security level for its own probe only. If old TLS cannot be tried, it reports `NOT TESTED`. A local old-TLS server must first prove the check can fail. | On this machine, default settings cannot make TLS 1.0 or 1.1 connections, so every server would look safe. | Claude; the owner added the `NOT TESTED` rule and the proof | Owner |
| 2026-12-29 | Every target except localhost needs an authorisation file. | The brief contradicted itself. | Claude | Owner |
| 2026-12-29 | `wsa init` creates an authorisation file for a site the user owns. It never replaces ownership verification. | New users need an easy start. | Owner | Owner |
| 2026-12-29 | LIB-01 reports `NEEDS REVIEW` for a version read from a URL, never `PASS` or a confirmed problem. | A URL is weak evidence of what a file contains. | Claude; the owner set the status | Owner |
| 2026-12-29 | Demo ports bind to `127.0.0.1` only. | Vulnerable demos must not be reachable from the network. | Owner | Owner |
| 2026-12-29 | CI starts in M1 on Python 3.12, 3.13 and 3.14. | Every PR gets tested. | Claude; the owner chose the versions | Owner |
| 2026-12-29 | Claude merges PRs when CI passes, except PRs with owner-written functions. Work stops at the end of each milestone. | Speed, while the owner keeps control of their own code. | Both | Owner |
| 2026-12-29 | HDR-01 fails a max-age under one year, with severity LOW. | The current OWASP guide (WSTG-CONF-06) recommends at least 31536000 seconds. The risk needs an attacker on the visitor's network. | Claude | Claude, for the owner to review |
| 2026-12-29 | Checks receive a snapshot of the site and never send requests. | One place controls all traffic, and checks can be tested without a network. | Claude | Claude, for the owner to review |
| 2026-12-29 | The host is resolved once per scan, and every connection goes to those checked addresses. | A later DNS change cannot move the scan to another machine. | Claude | Claude, for the owner to review |
| 2026-12-29 | Ports 80 and 443 count as one site. Any other port must match exactly. | An HTTP to HTTPS redirect on the same host should work. | Claude | Claude, for the owner to review |
| 2026-12-29 | Until authorisation files arrive in M4, `wsa scan` refuses every site except localhost. | It keeps the permission rule true from the first version. | Claude | Claude, for the owner to review |
| 2026-12-29 | Claude finishes the project alone, including `check_scope`, CKE-01 and COR-01, and does not stop after each milestone. | The owner prefers to study the finished project line by line. | Owner | Owner |
| 2026-12-29 | Levels 2 to 4 of real-world testing stay open until the owner supplies a target and its permission. | Nobody else can give that permission, and the brief forbids guessing it. | Claude | Claude, following the brief |
