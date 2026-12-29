# Web security audit

Give `wsa` your website address and get a clear security report: what is wrong, why it matters, how to fix it,
and whether your fix worked.

![The start of a report: 11 problems found, and the three to fix first](docs/report.png)

It is for developers who check a site before release, small businesses without a security team, and students who learn
web security. It works with any website, whatever language or framework it uses.

It does not replace a scanner such as OWASP ZAP or a professional test. It adds one simple command, plain explanations,
questions that a scanner cannot answer, and a before-and-after comparison.

## Before you scan: permission

**Scan only a site that you own or have written permission to test.** Scanning other sites can be illegal.

The tool refuses every site except `localhost` until you give it an authorisation file. `wsa init` creates one for a site that you own.

## Quick start

You need [uv](https://docs.astral.sh/uv/getting-started/installation/).

```sh
uv tool install git+https://github.com/Phoritus/web-security-audit
wsa init
wsa scan https://example.com --auth authorisation.yaml --html report.html
```

Replace `example.com` with your site and open `report.html` in a browser. The scan takes about a minute, or longer if your site has many pages or scripts.
A site on your own computer needs no file: `wsa scan http://localhost:3000 --html report.html`.

See [a sample report](docs/sample-report.html) from the demo site. Download it to view it.

## Passive and active scans

| | Passive scan | Active scan |
|---|---|---|
| What it does | Reads up to 10 pages, like a visitor | Also sends test attacks with OWASP ZAP |
| Risk | Very low | It can change data, so use a copy of your site |
| Speed | One request per second | One request per second, or faster on `localhost` |
| Allowed for | Any site you have permission for | `localhost`, a site you verified, or a training machine |
| Needs | Nothing else | Docker, and `--active` |
| Time | About a minute | Often 5 to 20 minutes. Set `active_scan_minutes` to change the limit |

To run an active scan of a real site, first prove that you control it:

```sh
wsa verify https://example.com --auth authorisation.yaml
wsa scan https://example.com --auth authorisation.yaml --active --html report.html
```

`wsa verify` shows a token to put on your site or in its DNS. Run it a second time to check the token.
You cannot skip this step, and a bug bounty target never gets an active scan.

## Commands

| Command | What it does |
|---|---|
| `wsa scan` | Audits a site |
| `wsa init` | Creates an authorisation file for your own site |
| `wsa verify` | Proves that you control a site |
| `wsa checklist` | Asks about things that a scanner cannot judge |
| `wsa report` | Turns a result into HTML, with your checklist answers if you add them |
| `wsa compare` | Shows what was fixed between two scans |
| `wsa evaluate` | Measures a scan against a list of known problems |

Add `--help` to any command to see its options. Optional settings go in a YAML file:

```yaml
target: https://example.com
max_pages: 30
requests_per_second: 1
exclude_paths:
  - /logout
features:            # Used only to choose the checklist questions
  login: true
  admin: false
  file_upload: false
  payments: false
  ai_chat: false
```

Use it with `--config settings.yaml`.

## What it checks

| ID | Question |
|---|---|
| TLS-01 | Is HTTPS available, and does HTTP redirect to it? |
| TLS-02 | Is the certificate valid and not close to expiry? |
| TLS-03 | Are old TLS versions refused? |
| HDR-01 | Is HSTS set? |
| HDR-02 | Is there a Content Security Policy without obvious weaknesses? |
| HDR-03 | Are the clickjacking, content type and referrer protections set? |
| CKE-01 | Are session cookies protected? |
| COR-01 | Can unknown websites read the responses? |
| INF-01 | Are exact software versions hidden? |
| INF-02 | Do error pages hide internal details? |
| CNT-01 | Do secure pages load everything over HTTPS? |
| CNT-02 | Which scripts come from other sites, and do they have integrity checks? |
| LIB-01 | Do the JavaScript libraries have known vulnerabilities? |

[docs/checks.md](docs/checks.md) explains how each check decides.

### Known limits

- It does not log in, so it sees only public pages.
- It cannot judge access rules or business logic. The checklist asks about them, and you test them by hand.
- It reads HTML but does not run JavaScript, except during an active scan.
- A result can be wrong. `NEEDS REVIEW` means that a person must decide, and `NOT TESTED` is not a pass.
- A clean report does not prove that a site is secure.

## Before and after

The repository has two versions of a small demo shop, one vulnerable and one fixed.
This is the real output of `wsa compare` for them:

```text
Note: The scans are of different sites: https://localhost:8443 and https://localhost:8444
Fixed (12)
  TLS-02  The certificate is valid and not close to expiry
  TLS-03  Old TLS versions are not accepted
  HDR-01  Browsers are told to always use HTTPS (HSTS)
  HDR-02  A Content Security Policy limits which scripts can run
  HDR-03  Clickjacking, content type and referrer protections are set
  CKE-01  Session cookies are protected
  COR-01  Other websites cannot read private responses (CORS)
  INF-01  Responses do not reveal exact software versions
  INF-02  Error pages do not show stack traces or internal paths
  CNT-01  Secure pages do not load content over HTTP
  CNT-02  External scripts are known and protected
  LIB-01  JavaScript libraries have no known vulnerabilities
New (0)
Still open (0)
Not checked again (0)
```

To run the demo yourself, clone the repository and start Docker:

```sh
docker compose --file demo/compose.yaml up --detach
uv run wsa scan https://localhost:8443 --ca-file demo/certificates/ca.pem -o before.json
uv run wsa scan https://localhost:8444 --ca-file demo/certificates/ca.pem -o after.json
uv run wsa compare before.json after.json
```

## Real-world results

The tool was measured on three applications with known problems. The expected answers were written before the first scan.

| Target | Technology | Found | Missed | False alarms | Out of reach |
|---|---|---|---|---|---|
| OWASP Juice Shop 20.5.0 | Node.js | 2 | 1 | 0 | 5 |
| Drupal 7.57 | PHP | 4 | 0 | 0 | 4 |
| Gitea 1.4.0 | Go | 5 | 0 | 0 | 4 |
| **Total** | | **11** | **1** | **0** | **13** |

The first round found 8 and missed 4, and three checks were improved because of it. The same applications were then measured again.
"Out of reach" counts known problems that a passive scan cannot see, such as SQL injection. They are the most serious ones.

An active scan of Juice Shop found one more, the SQL injection in the product search, and missed four others that ZAP has rules for.
Active scans also reported 15 things that were not in the answer lists. Claude repeated each by hand: 4 were real problems,
6 were true but with little risk, and 5 were false alarms. The scan of Drupal did not finish in 60 minutes.

[docs/real-world-results.md](docs/real-world-results.md) has the method and its limits. Real websites have not been tested yet.

## Add a check

1. Write a test in `tests/` that describes a site with the problem, and one without it. `tests/builders.py` has helpers.
2. Write a function in `src/wsa/checks/` that takes a `SiteSnapshot` and returns a `Finding`.
3. Add the function to `CHECKS` in `src/wsa/checks/__init__.py`.

The crawler and the reports need no change. `check_hsts` in `checks/headers.py` is a good example to copy.

## Development

```sh
uv run pytest
uv run ruff check .
uv run mypy
```

[docs/how-it-works.md](docs/how-it-works.md) explains the whole project, and [docs/decisions.md](docs/decisions.md) records each
decision and who made it. LIB-01 uses data from [RetireJS](https://retirejs.github.io/retire.js/), under the Apache 2.0 licence.

## How this was built

The repository owner wrote the brief, set the safety rules and approved the plan. Claude, an AI assistant, wrote the code, the tests
and the documentation, and ran the measurements. [docs/decisions.md](docs/decisions.md) records who decided what.

Three lessons from the measurements:

- **A tool must say what it could not do.** One active scan looked complete although its browser crawl had never started.
- **Check the test target too.** The practice Drupal site was only partly installed for several rounds, and nothing reported it.
- **A scanner alert is a question.** Of the 15 alerts checked by hand, 5 were false alarms, including one "SQL injection".
