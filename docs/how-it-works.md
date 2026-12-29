# How the project works

This page explains the whole project: what happens during a scan, where each part lives, and how it was built.
It is written for a reader who knows some Python and is new to security testing. Read it with the code open.

- For what each check looks for, see [checks.md](checks.md).
- For measured accuracy, see [real-world-results.md](real-world-results.md).
- For why things are the way they are, and who decided, see [decisions.md](decisions.md).

## The idea in one minute

A person gives the tool the address of their website. The tool first makes sure that it is allowed to look.
It then sends a few ordinary requests, keeps the replies, and asks a list of questions about them.
Each question produces one finding. The findings become a report that says what is wrong and how to fix it.

## What happens during a scan

```mermaid
flowchart TD
    A[Address] --> B{Permission?}
    B -- no --> X[Stop. No request is sent]
    B -- yes --> C[Client: scope check, speed limit, certificate check]
    C --> D[Crawler collects a snapshot of the site]
    D --> E[13 checks read the snapshot]
    E --> F{--active?}
    F -- no --> R[JSON result]
    F -- yes --> G[ZAP attacks through the gateway]
    G --> R
    R --> H[HTML report]
    R --> I[Compare with an earlier result]
    M[Manual checklist] --> H
```

### 1. Permission

[`cli.py`](../src/wsa/cli.py) reads the address. [`authorisation.py`](../src/wsa/authorisation.py) then decides whether the
scan may start.

| Target | Passive scan needs | Active scan also needs |
|---|---|---|
| `localhost` | Nothing | Nothing |
| Your own site, or one with written permission | An authorisation file | A token on the site, checked by `wsa verify` |
| A training machine | A `training` file and a private IP address | Nothing |
| A bug bounty target | A file whose policy allows automated tools | Never allowed |

An authorisation file is a statement. It records who allows the test, of which hosts, and until when.
The token is proof. Only a person who controls the site can put it there.

### 2. Every request passes one gate

[`client.py`](../src/wsa/client.py) is the only place that sends web requests. Before each one, `check_scope` in
[`scope.py`](../src/wsa/scope.py) asks four questions:

1. Is the scheme `http` or `https`?
2. Is the host exactly the target's host?
3. Is the port right?
4. Is the IP address of the right kind: this computer, a private machine or a public one?

The fourth question stops a trick called **DNS rebinding**. A host name can point to a public address first and to
`127.0.0.1` a second later. The client therefore looks up the name once, checks the addresses, and connects only to those.

Redirects pass the same gate. A redirect to another host is written in the report and not followed.

The client also waits between requests, limits the size and time of each reply, and stops when the site asks it to
slow down (status 429 or 503) or fails three times in a row.

### 3. The crawler takes a snapshot

[`crawler.py`](../src/wsa/crawler.py) visits the home page and up to ten pages in total. It follows links in the order it finds
them, once per path. It also reads the script files, asks for a page that does not exist, and sends one request on behalf
of an unknown website. [`tls.py`](../src/wsa/tls.py) reads the certificate and tries old TLS versions.

Everything goes into a `SiteSnapshot`, defined in [`models.py`](../src/wsa/models.py). If something could not be read, the snapshot
holds the reason instead.

### 4. The checks read the snapshot

Each check in [`src/wsa/checks/`](../src/wsa/checks/) is a function from a snapshot to a finding:

```python
def check_hsts(site: SiteSnapshot) -> Finding: ...
```

A check cannot send a request. This has two advantages. All traffic stays behind one gate, and a test can describe a
site in one line without a server.

### 5. The active scan, only with `--active`

[`integrations/zap.py`](../src/wsa/integrations/zap.py) starts OWASP ZAP in a container. ZAP sends attacks, so it must not leave
the target. The tool does not simply trust it. All of its traffic goes through
[`integrations/gateway.py`](../src/wsa/integrations/gateway.py), a small proxy that uses the same client, and so the same four questions.

ZAP's alerts become findings with the status `NEEDS REVIEW`. An alert about something that our own checks already found is left out.

### 6. Reports and comparison

- [`reporters/html.py`](../src/wsa/reporters/html.py) fills a template. Text from a website is untrusted, so the template escapes all of it.
- [`compare.py`](../src/wsa/compare.py) puts each finding in one of four groups: fixed, new, still open, or not checked again.
- [`checklist/`](../src/wsa/checklist/) asks the questions that a program cannot answer.
- [`evaluate.py`](../src/wsa/evaluate.py) compares a result with a list of known problems, to measure the tool itself.

## Rules that shape the code

| Rule | Where you can see it |
|---|---|
| Unknown is not a pass | `Unavailable` in `models.py`, and `NOT TESTED` in every check |
| Private data stays out of reports | `url_for_report` in `client.py`, cookie values in `cookies.py`, error texts in `disclosure.py` |
| Certificate checking stays on | `ScopedClient` has no option to turn it off. Only the TLS probes differ |
| Nothing is written for one website | The checks contain no site names or product paths |
| No single score | The report lists problems. A score could give false confidence |

## How it is tested

| Kind | What it proves | Where |
|---|---|---|
| Unit tests | Each check passes, fails, and handles missing data | `tests/test_checks_*.py` |
| Scope tests | Look-alike hosts, other ports, private addresses and changed DNS are refused | `tests/test_scope.py`, `tests/test_client.py` |
| Permission tests | Every refusal sends zero requests | `tests/test_authorisation.py`, `tests/test_active_scan.py` |
| End to end | The real command scans a real local server | `tests/test_scan.py`, `tests/test_demo_sites.py` |
| Real ZAP | ZAP finds the planted problem in one demo site and not in the other | `.github/workflows/active-scan.yml` |
| Accuracy | Found, missed and false alarms on software with known problems | `.github/workflows/level-1.yml` |

Tests use local servers only. No automated test contacts a real website.

## How it was built

Each step was one pull request. To see an earlier version, open the closed pull requests on GitHub in this order.

| Pull request | What it added |
|---|---|
| 1 | Project setup, CI, and the files that keep the context |
| 2 | The first check, HDR-01, with a local HTTPS server for tests |
| 3 | The scope check, the client and `wsa scan` |
| 4 | The crawler, all 13 checks and both demo sites |
| 5 | The HTML report and `wsa compare` |
| 6 | Authorisation files, `wsa init` and `wsa evaluate` |
| 7 | Level 1 measurements, and three checks improved because of them |
| 8 | The manual checklist |
| 9 | Ownership verification with `wsa verify` |
| 10 | The active scan with OWASP ZAP |
| 11 | README, documentation and the sample report |
| 12 | Corrected Drupal measurements, 15 ZAP alerts checked by hand, and version 1.0.0 |

Each step followed the same loop:

1. Write a test that describes the behaviour, and watch it fail.
2. Write the smallest code that makes it pass.
3. Run the checks: Ruff, mypy, Bandit, pytest and pip-audit.
4. Open a pull request. CI repeats the checks on Python 3.12, 3.13 and 3.14.
5. Merge, and update [STATUS.md](STATUS.md).

## How to study the code

Read in this order. Each file builds on the one before it.

1. `models.py`: the words of the project, as data
2. `scope.py`: the most important rule, in about 110 lines
3. `client.py`: how that rule is applied to every request
4. `checks/headers.py`: start with `check_hsts`, the simplest check
5. `crawler.py`: where the snapshot comes from
6. `scan.py` and `cli.py`: how the parts are joined
7. `authorisation.py` and `verification.py`: who may scan what
8. `integrations/`: the active scan

For each file, open its test as well. The names of the tests say what the code promises.

### Questions to practise

Try to answer before you open the hint.

<details><summary>Why is checking the host name not enough to stay in scope?</summary>

The name can point to another machine a moment later. The client checks the IP address and connects to exactly that address.
</details>

<details><summary>Why does the published token contain a hash and not the secret?</summary>

Everybody can read the token on the site. If it were the secret, another person could copy it and claim to control the site.
</details>

<details><summary>What is the difference between authorisation and verification?</summary>

Authorisation says that somebody allows the test. Verification proves that the person controls the site.
An active scan of a real site needs both.
</details>

<details><summary>Why are scanner alerts not reported as confirmed problems?</summary>

A scanner guesses from the reply. The reply can look the same for a harmless reason, so a person must repeat it.
</details>

<details><summary>The tool found 11 of 12 problems on the test applications. Is it 92 percent accurate?</summary>

No. The second round used the same applications that guided the improvements, and 13 more problems were out of reach.
The numbers describe those three applications only.
</details>

<details><summary>What was the worst bug, and what did it teach?</summary>

An active scan looked complete although one of its steps had never started. ZAP said so in its output, and the tool ignored it.
A tool must report what it could not do as clearly as what it found.
</details>

<details><summary>What is the tool's biggest weakness?</summary>

It cannot judge access rules or business logic, and it does not log in. The most serious problems are often there.
The checklist asks about them, but a person has to test them.
</details>
