# The checks

This page explains what each check looks at, how it decides, and what it cannot see.
The code is in [`src/wsa/checks/`](../src/wsa/checks/). Each check is one function that reads data and returns one finding.

## How to read a result

| Status | Meaning |
|---|---|
| `PASS` | The tool looked, and found no problem |
| `FAIL` | The tool saw the problem itself |
| `NEEDS REVIEW` | There is a sign of a problem, and a person must decide |
| `NOT TESTED` | The tool could not look. This is not a pass |
| `NOT APPLICABLE` | The question makes no sense for this site |

Severity describes the real effect. Most missing headers are `LOW`, because they only make another attack easier.

## Encryption

### TLS-01: HTTPS is available and HTTP redirects to it

**Idea.** Anyone on the same network can read and change plain HTTP.

**How it decides.** It opens the site on port 80 and on port 443. It fails when HTTP answers without a redirect to HTTPS,
or when port 443 is closed. A closed port 80 is a pass.

**Limits.** A site on a custom port is `NOT TESTED`, because the tool cannot know which other port belongs to it.

**Interview question.** Why is a redirect alone not enough? *The first request still travels over HTTP, and an attacker on the
network can catch it. HSTS (HDR-01) closes that gap for later visits.*

### TLS-02: The certificate is valid and not close to expiry

**Idea.** The certificate proves that the browser is talking to the right site.

**How it decides.** It connects with normal certificate checking. An invalid certificate fails with severity `HIGH`.
A valid one fails when little time is left: 14 days, or a quarter of its lifetime if that is shorter.

**Limits.** It does not look at revocation or the strength of the key.

**Interview question.** Why not always warn at 14 days? *Some certificates live for only six days. A fixed limit would always warn about them.*

### TLS-03: Old TLS versions are not accepted

**Idea.** TLS 1.0 and 1.1 use outdated cryptography and were retired in 2021.

**How it decides.** It offers only one old version at a time and looks at the reply. A completed connection fails the check.
A clear refusal by the server passes it.

**Limits.** A dropped connection is `NOT TESTED`, because a firewall or this computer could be the reason.

**Interview question.** Why does this probe lower a security setting? *Modern OpenSSL refuses to offer old TLS, so without
the change every server would look safe. The change applies to this probe only, and no page is requested through it.*

## Browser protections

### HDR-01: HSTS is set

**Idea.** HSTS tells the browser to use only HTTPS for this site from now on.

**How it decides.** It reads `Strict-Transport-Security`. The `max-age` must be at least one year, as the OWASP guide recommends.

**Limits.** Browsers ignore HSTS over HTTP and for IP addresses, so the check does not apply there.

**Interview question.** What happens on the very first visit? *HSTS cannot help, because the browser has not seen the header yet.
A preload list solves that.*

### HDR-02: Content Security Policy

**Idea.** A policy lists which scripts may run. If an attacker inserts a script, the browser can refuse it.

**How it decides.** It fails when there is no policy, when scripts are not limited, or when the policy allows `'unsafe-inline'`,
`'unsafe-eval'` or almost any address. If a site sends several policies, a weakness counts only when all of them share it.

**Limits.** It reads the home page only. A policy that passes can still allow a site that hosts dangerous scripts.

**Interview question.** Why is a missing policy only `LOW`? *The policy is a second line of defence. Without another bug, such as
cross-site scripting, its absence harms nobody.*

### HDR-03: Clickjacking, content type and referrer

**Idea.** Three small headers: who may put the page in a frame, whether the browser may guess file types, and how much of the
address other sites see.

**How it decides.** Framing needs `frame-ancestors` or `X-Frame-Options`. The content type needs `nosniff`.
The referrer fails only when the site chose a leaky value.

**Limits.** It reads the home page only.

**Interview question.** Why does a missing Referrer-Policy pass? *Current browsers already use a safe default.*

## Data and access

### CKE-01: Session cookies

**Idea.** The session cookie is the key to an account. `Secure` keeps it off plain HTTP, `HttpOnly` hides it from scripts,
and `SameSite` stops other sites from using it.

**How it decides.** It recognises session cookies by common names. A missing `Secure` or `HttpOnly` is `MEDIUM`, and a missing
`SameSite` is `LOW`. An `HttpOnly` cookie with an unknown name and a random-looking value is `NEEDS REVIEW`.
The value never appears in the report.

**Limits.** The tool does not log in. If it sees no session cookie, the result is `NOT TESTED`.

**Interview question.** Does `HttpOnly` stop cross-site scripting? *No. The script still runs and can act as the user.
It only cannot read the cookie.*

### COR-01: Cross-origin requests

**Idea.** Browsers stop one website from reading another. CORS headers relax that rule, and a wrong setting removes it.

**How it decides.** It asks for the page as an unknown website, using the reserved name `wsa-cors-check.example`.

| Reply | Result |
|---|---|
| Trusts the unknown site, with credentials | `FAIL`, `HIGH` |
| Trusts the unknown site or everyone, without credentials | `NEEDS REVIEW` |
| `*` with credentials, which browsers refuse | `FAIL`, `LOW` |
| Does not trust it | `PASS` |

**Limits.** It tests one address. An API under another path can have other settings.

**Interview question.** Why are credentials so important here? *With them, another site can read a page as the logged-in visitor.
Without them, it sees only what everyone can see.*

## Information leaks

### INF-01: Software versions

**Idea.** An exact version tells an attacker which known problems to try first.

**How it decides.** It looks for version numbers in headers such as `Server` and in the generator tag. A version in the page
footer is `NEEDS REVIEW`.

**Limits.** Hiding a version repairs nothing. Updating does.

**Interview question.** Is a hidden version a defence? *Only a weak one. It slows down automatic attacks but does not fix the problem.*

### INF-02: Error details

**Idea.** A stack trace shows how the code is built and sometimes shows secrets.

**How it decides.** It asks for one page that does not exist and looks for traces of Python, Node.js, Java, .NET, PHP and Django,
and for internal file paths. The report names the kind of detail and never copies the text.

**Limits.** It does not provoke other errors. It missed a real trace on Juice Shop for this reason, see
[the results](real-world-results.md).

**Interview question.** Why not try harder to cause errors? *That would send unusual input, and a passive scan must not do that.*

## Page content

### CNT-01: Mixed content

**Idea.** A secure page is only as safe as the files it loads.

**How it decides.** It lists everything that an HTTPS page loads over HTTP. Scripts, styles and forms are `MEDIUM`, images and media are `LOW`.

**Limits.** It reads the HTML only. It does not see what a script loads later.

**Interview question.** Why is an image less serious than a script? *A changed image can mislead. A changed script controls the whole page.*

### CNT-02: External scripts

**Idea.** A script from another site has full control of the page.

**How it decides.** It lists the scripts from other hosts. If one has no `integrity` value, the result is `NEEDS REVIEW`.

**Limits.** It never downloads those scripts, because they are out of scope.

**Interview question.** Why is this not a failure? *Many services change their script often, so an integrity value would break them.
The owner must decide whether to trust them.*

### LIB-01: JavaScript libraries

**Idea.** Problems in old libraries are public, and so are the attacks.

**How it decides.** It reads the script files on the same host and compares versions with a copy of the RetireJS database.
A version found inside a file is a `FAIL`. A version found only in an address is `NEEDS REVIEW`, because the address can be wrong.

**Limits.** A site that packs its libraries into one file can hide them. The database copy gets old, so run
`uv run python tools/update_libraries.py` from time to time.

**Interview question.** Does a vulnerable library make the site vulnerable? *Not always. It matters only if the site uses the affected feature.*

## Active scan: ZAP-*

Findings that start with `ZAP-` come from [OWASP ZAP](https://www.zaproxy.org/) and need `--active`.

- Each one is `NEEDS REVIEW`. Repeat the request by hand before you believe it.
- An alert is left out if one of the checks above already found the same problem.
- The finding called `ZAP` says whether the attack ran to the end. If it did not, that finding is `NOT TESTED`.

**Interview question.** Why does ZAP's traffic go through a gateway? *The tool cannot trust an outside program to stay on the target.
The gateway applies the same scope check and speed limit to every connection.*

## Manual checklist: MAN-*

`wsa checklist` asks about things that no scanner can judge, such as access rules, prices and backups.
The questions are in [`questions.yaml`](../src/wsa/checklist/questions.yaml). The settings file decides which ones appear.

## What no check here covers

- Pages behind a login
- Business rules, for example whether a discount can be used twice
- Known vulnerabilities in server software
- Content that JavaScript adds after the page has loaded

A clean report does not prove that a site is secure.
