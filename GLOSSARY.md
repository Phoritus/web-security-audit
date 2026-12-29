# Web security audit

The language of a tool that audits one website with its owner's permission.

## Language

**Target**:
The one website the user asked to audit, identified by scheme, exact host and port.
_Avoid_: Victim, domain

**Scope**:
The set of addresses a scan may contact for its target.
_Avoid_: Allowlist

**Authorisation file**:
A record of who permits a scan, of which hosts, and until when. It is not proof of control.
_Avoid_: Permission config, licence

**Ownership verification**:
Proof of control of a site through a one-time token. Active scans of public sites need it.
_Avoid_: Authorisation

**Passive scan**:
A small number of ordinary requests with no attack payloads.
_Avoid_: Safe scan

**Active scan**:
A scan by OWASP ZAP that sends attack payloads.
_Avoid_: Full scan, deep scan

**Gateway**:
The local proxy that an outside scanner must use, so that scope and speed limits also apply to it.
_Avoid_: Interceptor

**Alert**:
A sign of a problem that OWASP ZAP reports. It becomes a finding that needs review.
_Avoid_: Vulnerability

**Check**:
One question about a site with a fixed ID, such as HDR-01.
_Avoid_: Rule, test, plugin

**Finding**:
The recorded answer to a check, with its status and evidence. A `PASS` is also a finding.
_Avoid_: Issue, vulnerability, alert
