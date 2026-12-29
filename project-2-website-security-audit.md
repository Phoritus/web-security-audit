# Project 2: Website Security Audit Tool

You are helping me build this project in Claude Code. This file is the full brief. Follow it for the whole project.

## 1. Current state

- Nothing is built. Start from an empty repository.
- Working name: `web-security-audit`. The command is `wsa`.
- Me: Computer Science student. Comfortable with Python, FastAPI, Docker and GitHub Actions. New to formal web security testing, so explain it as we go.
- Purpose: a portfolio project for a Security Intern application. The role scans web apps for vulnerabilities, helps fix them and documents the work.

## 2. Goal

Build a general command-line tool that website owners can use to audit their own site. It must work with any website, whatever language, framework or host it uses.

One-sentence pitch: "Give it your website address and get a clear security report: what is wrong, why it matters, how to fix it, and whether your fix worked."

### Who it is for

- Developers checking a site before release
- Small businesses without a security team
- Students learning web security

### What makes it useful

Scanners such as OWASP ZAP already exist. This tool does not replace them. It adds:

1. One simple command and one report
2. Plain-English explanations and fixes
3. A guided checklist for problems scanners cannot judge
4. A before-and-after comparison to prove a fix worked
5. Published test results from realistic and real targets, including what the tool missed

### Success looks like

1. It audits at least three sites built with different technologies, with no code changes for any of them.
2. It finds the planted problems in the demo site and does not report them in the fixed version.
3. A new user gets a first report using only the README.
4. It has been tested on real targets with permission, and the results are measured and published where allowed (section 8).
5. I can explain every check in an interview without notes.

### Not in scope

- Exploiting vulnerabilities, stealing data, password guessing or denial-of-service testing
- Scanning lists of websites or searching for targets
- Avoiding firewalls, rate limits or bot protection
- A hosted scanning service or user accounts
- Claiming that a site is "fully secure" or compliant with a standard

## 3. Rules

1. **Permission first.** The user must own the site, have written permission, or be following a published policy that allows the test, such as a bug bounty program or training platform.
2. **Passive by default.** A normal audit makes a small number of ordinary requests and sends no attack payloads.
3. **Active scans are restricted.** Allow them only for:
   - `localhost`
   - a site whose owner has proved control with a one-time token in a DNS TXT record or at `/.well-known/wsa-verification.txt`, or
   - a training machine I am allowed to attack, such as a Hack The Box target, using a `training` authorisation file and a private IP address.
   There must be no option to skip this check. Bug bounty targets never get an active scan from this tool.
4. **Stay in scope.** Only contact the exact host requested. Do not follow redirects or links to another host. Report them instead.
5. **Be gentle.** Default to one request per second, a page limit, a timeout and a clear User-Agent. Stop when the site returns repeated errors or asks the tool to slow down.
6. **Protect data.** Remove cookies, tokens, passwords and personal data from logs and reports.
7. **No invented results.** Everything in the docs must come from a real run. Scanner alerts are labelled `NEEDS REVIEW` until confirmed.
8. **Unknown is not a pass.** If something could not be checked, say `NOT TESTED` and why.
9. **Platform rules win.** If a training platform or bug bounty policy is stricter than this brief, follow the policy. If it is unclear, do not test.
10. **Nothing project-specific.** Do not hard-code a site, framework, page path or cloud provider. Site-specific settings belong in a config file.

## 4. How it works

```text
Website address
  -> confirm permission and scope
  -> passive checks
  -> optional active scan (localhost or verified site only)
  -> guided manual checklist
  -> one combined report
  -> fix, scan again and compare
```

### Commands

```text
wsa scan https://example.com              # Passive audit
wsa verify https://example.com            # Prove control of the site
wsa scan http://localhost:3000 --active   # Active scan, restricted by rule 3
wsa checklist https://example.com         # Guided manual questions
wsa report results.json --format html
wsa compare before.json after.json
wsa scan https://example.com --auth authorisation.yaml   # Real target, see section 8
wsa evaluate results.json --expected answers.yaml        # Measure accuracy
```

### Optional config file

```yaml
target: https://example.com
max_pages: 30
requests_per_second: 1
exclude_paths:
  - /logout
features:            # Used only to choose relevant checklist questions
  login: true
  file_upload: false
  payments: false
  ai_chat: false
```

The tool must also work without a config file.

## 5. What to check

### Automatic passive checks

| ID | Check |
|---|---|
| TLS-01 | HTTPS is available and HTTP redirects to it |
| TLS-02 | Certificate is valid and not close to expiry |
| TLS-03 | Old TLS versions are not accepted |
| HDR-01 | HSTS is set on HTTPS sites |
| HDR-02 | Content Security Policy exists and has no obvious weaknesses |
| HDR-03 | Clickjacking, content-type and referrer protections are set |
| CKE-01 | Session cookies use `Secure`, `HttpOnly` and a suitable `SameSite` value |
| COR-01 | CORS does not trust any origin, especially with credentials |
| INF-01 | Responses do not reveal exact software versions |
| INF-02 | Error pages do not show stack traces or internal paths |
| CNT-01 | HTTPS pages do not load content over HTTP |
| CNT-02 | External scripts are listed, with a note when integrity checks are missing |
| LIB-01 | Known vulnerable JavaScript libraries are flagged, with the version evidence |

Context matters. A missing header is not automatically a serious vulnerability, so severity must reflect the real effect.

### Optional active scan

Run OWASP ZAP in Docker and import its results. Do not write custom attack payloads. Remove duplicates, link each alert to its evidence and label it `NEEDS REVIEW`.

### Guided manual checklist

Ask only questions that match the site's features.

| Area | Example question |
|---|---|
| Login | Is there rate limiting and a safe password reset? |
| Access control | Can one user open another user's data by changing an ID? |
| Admin | Are admin pages protected on the server, not only hidden? |
| Input | Are database queries parameterised and output escaped? |
| File upload | Are file type, size and storage location controlled? |
| Payments | Does the server recalculate prices? |
| AI chat | Can user input reach private data or trigger actions? |
| Privacy | What personal data is collected, why, and for how long? |
| Operations | Are backups tested and security events logged? |

Each question needs: why it matters, how to test it safely on your own site, and what a good answer looks like. Answers are `PASS`, `FAIL`, `NOT TESTED` or `NOT APPLICABLE`.

Map checks to the current OWASP Top 10 and the OWASP Web Security Testing Guide. Check the official pages for current names and versions. Do not rely on memory.

## 6. Technical design

| Area | Choice |
|---|---|
| Language | Python 3.12+, type hints throughout |
| CLI | Typer |
| HTTP | HTTPX |
| HTML parsing | Beautiful Soup |
| Data models | Pydantic |
| Reports | JSON and HTML through Jinja2 |
| Active scan | OWASP ZAP in Docker |
| Tests | pytest |
| Quality | Ruff, mypy, Bandit, pip-audit |
| CI | GitHub Actions |

```text
web-security-audit/
  src/wsa/
    cli.py
    models.py
    scope.py           # Permission, host limits, redirects
    crawler.py
    checks/            # One small module per group
    integrations/zap.py
    checklist/         # Questions stored as YAML
    reporters/
    compare.py
    authorisation.py   # Reads and enforces authorisation files
    evaluate.py        # Found, missed and false alarms
  demo/
    vulnerable-site/
    fixed-site/
    compose.yaml
  tests/
  docs/
    checks.md
    decisions.md
    sample-report.html
    real-world-results.md
    case-studies/
  README.md
```

Adding a check must not require changes to the crawler or reports.

### Finding format

Each result has: `id`, `title`, `status` (`PASS`, `FAIL`, `NEEDS REVIEW`, `NOT TESTED`, `NOT APPLICABLE`), `severity` (`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), `confidence`, `url`, `evidence`, `why_it_matters`, `how_to_fix`, `how_to_retest`, `reference`.

## 7. Report

Readable by a site owner who is not a security expert:

1. Short summary and the top three things to fix
2. Site, date, scan type and settings
3. Findings sorted by severity, each with evidence and a fix
4. Items that need human review
5. What was not tested
6. Before-and-after changes, when comparing: fixed, new and still open
7. A reminder that a clean report does not prove a site is secure

Do not give a single "security score". It can create false confidence.

## 8. Real-world testing

This is a main part of the project, not an extra. The demo sites prove that the checks work. Real targets show whether the tool is useful.

### Four levels

Go in order. Do not start a level until the one before it works.

| Level | Target | What it proves | Scan type |
|---|---|---|---|
| 1. Known answers | OWASP Juice Shop, plus old versions of real open-source software with published CVEs, run locally | Accuracy, because the problems are already documented | Passive and active |
| 2. Real site with permission | My own live site, then one belonging to someone who agrees in writing | It works on a real host, CDN and framework, and the owner understands the report | Passive |
| 3. Training platform | Hack The Box web machines | It helps on a target I have not seen before | As the platform allows |
| 4. Bug bounty | One public program whose policy allows my testing method | I can follow a real scope and find or rule out something that matters | Passive, only if automated tools are allowed. Otherwise manual only |

### Authorisation file

Levels 2 to 4 need one. The tool must refuse to scan if it is missing, expired or does not match the target.

```yaml
type: bug_bounty          # own_site, written_permission, training or bug_bounty
program: Example Program
policy_url: https://example.com/security
policy_read_on: 2027-01-15
expires_on: 2027-02-15
in_scope:
  - app.example.com
out_of_scope:
  - payments.example.com
automated_tools_allowed: false
requests_per_second: 1
required_headers: {}      # Some programs ask researchers to identify themselves
publication: ask_first    # allowed, ask_first or never
```

- If `automated_tools_allowed` is `false` or missing, the tool must not send any request. It only shows the manual checklist.
- `out_of_scope` always wins over `in_scope`. No wildcard may match a host that is not listed in the policy.
- I read the policy and fill in this file myself. Do not fill in permissions by guessing.

### Rules for Hack The Box

- Attack only the machine assigned to me, through the platform's VPN.
- Publish write-ups only for content the platform allows, such as retired machines. Never publish solutions for active ones.
- Check the current platform rules before starting and before publishing.

### Rules for bug bounty

- Read the whole policy first: scope, banned methods, rate limits, safe harbour and disclosure.
- Use only test accounts I created. Never open, change or keep another person's data.
- Prove a problem with the smallest safe step, then stop and report it.
- Do not submit raw tool output. Reproduce the problem by hand and show its real impact.
- Many programs reject reports such as "missing security header" with no demonstrated impact. Treat most passive results as leads, not as bugs to submit.
- Never publish details, or say publicly that a program is vulnerable, without the permission its policy requires.
- Finding nothing is an acceptable result. Record what I tested and learned.

### From lead to confirmed problem

```text
Tool result -> can I reproduce it by hand? -> what could an attacker really do?
  -> is it in scope and eligible? -> report privately -> record the outcome
```

### Measure the tool

For Level 1, write the expected answers before scanning. Then record:

| Measure | Meaning |
|---|---|
| Found | Real problems the tool reported |
| Missed | Real problems within its checks that it did not report |
| False alarms | Reported problems that were not real |
| Out of reach | Known problems the tool was never designed to find |

For Levels 2 to 4 the full answer is unknown, so never claim an accuracy percentage. Record confirmed results, false alarms, and problems I found by hand that the tool missed.

Use each miss or false alarm to improve one check, add a regression test on a local copy, and measure again.

### Case study template

```text
Target type and permission:
What I was allowed to do:
What the tool reported:
What I confirmed by hand, and how:
What was a false alarm:
What the tool missed:
Real impact:
What the owner did, if I may say:
What I changed in the tool:
```

## 9. Milestones

Stop after each milestone, show me what works, and wait for my go-ahead.

### M1: One check, end to end
Repo setup, scope rules, HDR-01, JSON output and tests.
**Done when:** `wsa scan` checks a local site and refuses to leave the requested host.

### M2: Passive audit
The crawler, all passive checks and both demo sites.
**Done when:** vulnerable and fixed demo scans match the expected results.

### M3: Report and compare
HTML report and `wsa compare`.
**Done when:** a non-specialist can tell what to fix first and what has been fixed.

### M4: Real-world round 1
Authorisation files, `wsa evaluate`, Level 1 with passive scans only, and my own live site from Level 2. Level 1 active scans come after M6.
**Done when:** `docs/real-world-results.md` shows real found, missed and false-alarm counts for Level 1, one case study covers my live site, and at least one check has been improved because of the results.

### M5: Manual checklist
YAML questions, feature-based selection and answers in the report.
**Done when:** a simple blog and a shop with login get different, relevant questions.

### M6: Active scan
Ownership verification and ZAP integration.
**Done when:** an unverified public site is always refused and the local demo is scanned.

### M7: Real-world round 2
One site whose owner gave written permission, one retired Hack The Box web machine, then one bug bounty program.
**Done when:** each has a case study, published only if allowed. A bug bounty reward or accepted report is not required.

### M8: Release
Confirm that at least three sites with different technologies work without site-specific code. Add CI, the README and a v1.0.0 tag.
**Done when:** a new user gets a first report using only the README.

**Minimum version I can apply with: M1 to M4, plus a README and one real sample report.**

## 10. Testing

- Every check: passing, failing and missing-data cases.
- Scope tests: redirects to another host, look-alike hostnames, redirects to private IP addresses, and changed DNS results.
- Treat website content as untrusted. Escape it in reports and limit response size.
- Automated tests and CI use local servers only. Real targets are tested by hand under section 8.
- Authorisation tests: missing, expired, wrong host, out-of-scope host, and automated tools not allowed. Each must send zero requests.
- Record false positives and missed problems honestly in the README.
- Run Ruff, mypy, Bandit and pytest before saying a milestone is done, and show the actual output.

## 11. README must include

1. What it does, who it is for, and a real screenshot
2. A quick start that takes three commands or fewer
3. The permission rule, clearly shown before the first scan command
4. Passive and active scans explained simply
5. The list of checks and known limits
6. A before-and-after example
7. Real-world results: targets, method, found, missed and false alarms
8. How to add a new check
9. "What I built and what I learned", written by me

## 12. How to work with me

The job application asks which parts I did myself, so I must understand and own this code.

- Before each milestone, give a short plan and explain any new security idea in plain English.
- Leave the core logic of the scope check, CKE-01 and COR-01 for me to write. Give me the function signature, failing tests and hints, then review my attempt.
- I choose every real target, read its policy and confirm permission. Never start a scan of a real target without asking me first.
- I do the manual confirmation in section 8 myself. Guide me with questions, then review my notes.
- After each check, ask me one interview-style question about it.
- Record design choices and who made them in `docs/decisions.md`.
- Make small commits. Ask before pushing, publishing or adding a large dependency.
- If something in this brief is wrong or impractical, say so and suggest an alternative.

## 13. First action

Do not write code yet. First:

1. Check my operating system, Python version and Docker installation.
2. Point out anything in this brief that will not work on my machine.
3. Give me a short plan for M1.
4. Wait for my approval.
