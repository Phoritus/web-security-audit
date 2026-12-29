# Real-world results

This page shows how well `wsa` worked on software that nobody planted problems in for this project.
The numbers come from real scans. The raw results are in [`evaluations/results/`](../evaluations/results/).

| Level | Target | State |
|---|---|---|
| 1. Known answers | Three vulnerable applications, run locally | Measured, see below |
| 2. Real site with permission | The owner's live site, then one with written permission | Waiting for the owner |
| 3. Training platform | A retired Hack The Box web machine | Waiting for the owner |
| 4. Bug bounty | One public program | Waiting for the owner |

**No real website has been tested yet.** Levels 2 to 4 need a person who chooses the target, reads its rules and gives permission.
Use [the case study template](case-studies/template.md) for each one.

## Level 1: passive scans

### Targets

| Target | Technology | Why this version |
|---|---|---|
| OWASP Juice Shop 20.5.0 | Node.js | Built to be vulnerable, with a public list of its problems |
| Drupal 7.57 | PHP and Apache | From 2018, with published CVEs |
| Gitea 1.4.0 | Go | From 2018, with published CVEs |

The tool has no code for any of these products.

### Method

1. The expected answers were written from each product's source code and advisories.
2. The answers were committed before the first scan, so the results could not influence them.
3. GitHub Actions started the three applications, scanned them and ran `wsa evaluate`.
4. The misses were studied, three checks were improved, and everything was measured again.

Each answer key is next to its target, for example [`evaluations/gitea/answers.yaml`](../evaluations/gitea/answers.yaml).

### Results

| Measure | Meaning | Round 1 | Round 2 |
|---|---|---|---|
| Found | Real problems the tool reported | 8 | 11 |
| Missed | Real problems within its checks that it did not report | 4 | 1 |
| False alarms | Reported problems that were not real | 0 | 0 |
| Out of reach | Known problems that no check was designed to find | 13 | 13 |

| Target | Found | Missed | Out of reach |
|---|---|---|---|
| Juice Shop | 2, then 2 | 1, then 1 | 5 |
| Drupal | 4, then 4 | 0, then 0 | 4 |
| Gitea | 2, then 5 | 3, then 0 | 4 |

### Correction: Drupal was not fully installed

In rounds 1 and 2, and in active rounds 1 to 3, Drupal's installer failed at its last step. The front page worked, so the
script did not notice. The script now stops when the installation fails. A third passive round with a complete Drupal gave the
same numbers as round 2 for all three targets.

### What changed after round 1

| Miss | Cause | Improvement |
|---|---|---|
| LIB-01 on Gitea | The crawler skipped a script that a page also linked to as a normal link | It now reads the script |
| CKE-01 on Gitea | The check knew session cookies only by common names, and `i_like_gitea` is not one | An `HttpOnly` cookie with a random-looking value is now `NEEDS REVIEW` |
| INF-01 on Gitea | The check read headers only, and Gitea shows its version in the page footer | A version in the footer is now `NEEDS REVIEW` |

Each improvement has a regression test that failed before the change.

### What the tool still misses

- **Juice Shop, INF-02.** A stack trace appears only under `/api` and `/rest`. The tool asks for one page that
  does not exist, and Juice Shop answers that one safely. Finding the trace would need a path written for this product,
  which the project rules forbid.
- **All 13 problems out of reach.** These include remote code execution, SQL injection and broken access control.
  They are the most serious problems on these sites. A passive scan cannot see them.

### How to read these numbers

- Round 2 used the same three targets that guided the improvements. It proves the fixes work. It does not predict
  the result on a new site.
- The answer keys list the problems known before the scan. They are not complete lists.
- "Found" includes `NEEDS REVIEW`, where the tool asks a person to decide. In round 2 that applies to three problems:
  COR-01 on Juice Shop, and CKE-01 and INF-01 on Gitea.
- The three sites ran over plain HTTP, so the TLS checks, HSTS and mixed content were `NOT APPLICABLE` here.
  Only the demo sites and the automated tests cover those checks.

## Level 1: active scans

The same three applications were then attacked with OWASP ZAP, inside GitHub Actions.
Juice Shop has a second answer key, [`answers-active.yaml`](../evaluations/juice-shop/answers-active.yaml). It was also written
before the first active scan, and it moves the problems that ZAP has rules for from "out of reach" to "expected".

| Round | What was different | Juice Shop: found | Juice Shop: missed |
|---|---|---|---|
| 1 | ZAP's simple crawler only | 2 | 5 |
| 2 | A browser crawl was added, but it never ran | 2 | 5 |
| 3 | The browser crawl works | 3 | 4 |
| 4 | Drupal is fully installed, and ZAP may run for 60 minutes instead of 10 | 3 | 4 |

Results of round 4:

| Target | Found | Missed | Not in the answer list | Out of reach | Did ZAP finish? |
|---|---|---|---|---|---|
| Juice Shop | 3 | 4 | 5 | 2 | Yes |
| Drupal | 4 | 0 | 7 | 4 | No, stopped after 60 minutes |
| Gitea | 5 | 0 | 3 | 4 | Yes |

### What the rounds taught us

- **Juice Shop builds its pages with JavaScript.** The simple crawler never saw the address that the product search uses.
  With a browser, ZAP found the SQL injection there.
- **Round 2 looked fine and was not.** ZAP had refused to start the browser crawl because the start address had no slash at the
  end. It wrote that in its output, but the tool ignored it and reported a complete scan. A failed job now makes the
  result `NOT TESTED`, and a test covers it.
- **On Drupal and Gitea, ZAP found no known CVE.** Their entries under "Found" come from the passive checks.

### What the active scan missed on Juice Shop

- The SQL injection in the login form
- The cross-site scripting in the search field
- The file list under `/ftp`. ZAP visited the folder but did not report it
- The stack traces under `/api` and `/rest`

### Alerts that are not in the answer list

Round 4 has 15 of them. Claude repeated the requests on local copies of the applications, and read the source code or
the vendor's security notices where the reply was not enough. The owner has not repeated them.

| Verdict | Number |
|---|---|
| Real problem that the answer list lacked | 4 |
| True, but with little risk here | 6 |
| False alarm | 5 |

| Target | Alert | Verdict | Why |
|---|---|---|---|
| Drupal | PHP version with known vulnerabilities | Real | PHP 7.0.28 lacks the security fixes in 7.0.29 to 7.0.33, and PHP 7.0 support ended in January 2019 |
| Drupal | Apache version with known vulnerabilities | Real | Debian added fixes to this version, but the installed package (`deb8u11`) is older than [DSA-4164](https://security-tracker.debian.org/tracker/DSA-4164-1) (`deb8u12`) |
| Drupal | No anti-CSRF token | Real | The login form accepted a login with another site's `Origin` and no token. An attacker could log a visitor in to the attacker's account |
| Drupal | Cookie without SameSite | Real | The session cookie has no `SameSite` value. Low risk, because some browsers use `Lax` by default |
| Drupal | No clickjacking header | Little risk | Only `install.php` and `xmlrpc.php` lack it. The front page has it |
| Drupal | No `X-Content-Type-Options` | Little risk | Only static files lack it, and the ones checked have a correct content type |
| Drupal | Debug error messages | False alarm | The words "internal server errors" are in the text of `CHANGELOG.txt` |
| Gitea | SQL injection in the search for organisations | False alarm | Gitea's SQL log shows `LIKE ?` with the search text as a separate value |
| Gitea | Directory browsing | False alarm | The address returns a JavaScript file that contains the word "Directory". The folder itself returns 404 |
| Gitea | No integrity check | Little risk | It is a Google Fonts style sheet, not a script |
| Juice Shop | No clickjacking header | Little risk | Only the `/socket.io/` messages lack it. The main page has it |
| Juice Shop | No `X-Content-Type-Options` | Little risk | The same `/socket.io/` messages |
| Juice Shop | Private IP address | Little risk | `192.168.99.100` is an example address in the public settings, not the address of the server |
| Juice Shop | Session ID in the address | False alarm | `sid` is a Socket.IO connection number that every visitor gets before any login |
| Juice Shop | Timestamps | False alarm | The numbers checked are page numbers in links to Steam |

ZAP showed no more than three addresses for each alert, so other cases of the same alert were not checked.
In round 2, ZAP also reported an SQL injection in the parameter `tab` on Gitea. The code behind that page
(`routers/home.go`) never reads `tab`, so that was a false alarm too.

## Repeat it

Start the "Level 1 evaluation" workflow in GitHub Actions. With Docker and `wsa` on your own computer, run:

```sh
uv run sh evaluations/run.sh /tmp/level-1
uv run sh evaluations/run.sh /tmp/level-1 juice-shop --active
```

These applications are vulnerable on purpose. Their ports open on `127.0.0.1` only.
