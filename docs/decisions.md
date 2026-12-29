# Decisions and authorship

## Who wrote what

| Part | Written by |
|---|---|
| Project brief | Owner |
| Project setup, CI, context files | Claude |
| HDR-01 and the local HTTPS test server | Claude |
| `check_scope` | Reserved for the owner, not written yet |
| CKE-01 | Reserved for the owner, not written yet |
| COR-01 | Reserved for the owner, not written yet |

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
