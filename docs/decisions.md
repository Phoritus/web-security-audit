# Decisions and authorship

## Who wrote what

| Part | Written by |
|---|---|
| Project brief | Owner |
| Project setup, CI, context files | Claude |
| All other checks, the crawler, the demo sites and their tests | Claude |
| HTTP client, `wsa scan`, `Target` and the tests for `check_scope` | Claude |
| Reports, compare, evaluate, checklist, verification, gateway and ZAP | Claude |
| Documentation | Claude |
| Choice of Level 1 targets and their answer lists | Claude |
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
| 2026-12-29 | A missing Referrer-Policy alone does not fail HDR-03. | Current browsers already use `strict-origin-when-cross-origin`, so the real effect is small. | Claude | Claude |
| 2026-12-29 | CKE-01 recognises session cookies by name and reports `NOT TESTED` when it sees none. | A site may set the cookie only after login, so silence is not a pass. | Claude | Claude |
| 2026-12-29 | TLS-03 passes only when the server sends a TLS alert. A dropped connection is `NOT TESTED`. | A firewall or this computer can also drop a connection. | Claude | Claude |
| 2026-12-29 | LIB-01 uses a bundled copy of the RetireJS database (Apache 2.0). | The brief names no source, and downloading it during a scan would contact another host. | Claude | Claude |
| 2026-12-29 | INF-02 names the kind of detail it found and never copies the text. | Error pages can hold passwords and personal data. | Claude | Claude |
| 2026-12-29 | A scan visits 10 pages by default, one address per path. | It takes under a minute and stays gentle. `max_pages` can raise it. | Claude | Claude |
| 2026-12-29 | `wsa compare` has a fourth group, "Not checked again", for a problem that the second scan could not test. | Unknown is not a pass, so it must not count as fixed. | Claude | Claude |
| 2026-12-29 | Each check has two titles, one for a safe site and one for a problem. | "Session cookies are protected" under "Problems found" would mislead the reader. | Claude | Claude |
| 2026-12-29 | `in_scope` accepts only exact host names. Wildcards work only in `out_of_scope`. | A wildcard could match a host that the policy never listed. | Claude, from the brief's rule | Claude |
| 2026-12-29 | A training target must be a private IP address, not a name. | A name could resolve to a machine outside the training network. | Claude, from the brief's rule | Claude |
| 2026-12-29 | After Level 1, CKE-01 and INF-01 report less certain signs as `NEEDS REVIEW`. | They missed real problems on Gitea. A person can judge a likely sign, but only if it is shown. | Claude | Claude |
| 2026-12-29 | The missed stack trace on Juice Shop stays missed. | Finding it needs a path written for one product, which the brief forbids. | Claude, from the brief's rule | Claude |
| 2026-12-29 | `admin` is a separate feature in the settings file. | The brief has admin questions but no matching feature, so a blog without an admin area would be asked for no reason. | Claude | Claude |
| 2026-12-29 | The published token is a hash of a secret, the host and the date. It works for 7 days. | The token is public once it is on the site. Without the secret, a copy of it proves nothing. | Claude | Claude, for the owner to review |
| 2026-12-29 | An active scan asks the site for the token again just before it starts. | A local file that says "verified" could be edited by hand. | Claude | Claude, for the owner to review |
| 2026-12-29 | `dnspython` reads the DNS TXT record. | Python has no built-in way to read one. The package is small and needs no others. | Claude | Claude |
| 2026-12-29 | All of ZAP's traffic goes through a gateway in this tool, with the same scope check, checked addresses and speed limit as other requests. | ZAP and its browser contact other hosts. In the first real run the gateway blocked more than 170 such requests. | Claude | Claude, for the owner to review |
| 2026-12-29 | An active scan of `localhost` runs at up to 100 requests per second. Real sites keep one per second. | ZAP sends hundreds of requests, and nobody else uses a site on this computer. | Claude | Claude, for the owner to review |
| 2026-12-29 | A ZAP alert is left out if our own check already found the same problem. Informational alerts are only named. | The brief asks for no duplicates, and long lists hide what matters. | Claude, from the brief's rule | Claude |
| 2026-12-29 | Reports never include the text that ZAP quotes from a page. | It can hold passwords or personal data. The address, parameter and test input are enough to repeat the request. | Claude | Claude |
| 2026-12-29 | During an active scan, the tool also looks at the site every 15 seconds and stops ZAP if the site is in trouble. | The gateway cannot read status codes inside HTTPS. | Claude | Claude |
| 2026-12-29 | `compare` calls a ZAP alert fixed only if the second active scan ran to the end. | ZAP lists only problems, so a missing alert proves nothing on its own. | Claude | Claude |
| 2026-12-29 | `evaluate` says "Not in the answer list" instead of "False alarms". | Several unlisted alerts could be real problems that the list lacks. Only a person can tell. | Claude | Claude, for the owner to review |
| 2026-12-29 | If any ZAP job fails, the active scan is `NOT TESTED`, even when ZAP writes a report. | One round looked complete although the browser crawl had never started. | Claude, from the brief's rule | Claude |
| 2026-12-29 | The release is `v1.0.0-rc.1`, not `v1.0.0`. | The brief puts tests on real sites before the release, and those need the owner. | Claude | Claude, for the owner to review |
| 2026-12-29 | Claude does the work that was waiting for the owner, where it can: the ZAP alerts, the README section and the open decisions. | The owner asked for it. "For the owner to review" above now means that Claude decided and the owner has not reviewed it. | Owner | Owner |
| 2026-12-29 | The README says "How this was built" instead of "What I built and what I learned". | Claude cannot say what the owner learned. The owner can add that later. | Claude | Claude |
| 2026-12-29 | Active Level 1 scans may run for 60 minutes. | Gitea needs about 50. Drupal did not finish even then, so its active scan stays `NOT TESTED`. | Claude | Claude |
| 2026-12-29 | The release is `v1.0.0`, before any test on a real site. | The owner wants a complete version. The README says that no real site was tested. | Claude | Claude, from the owner's request |
