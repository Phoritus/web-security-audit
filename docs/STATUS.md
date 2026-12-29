# Status

**Milestone:** M8, release `v1.0.0`. Everything that does not need the owner is done.

## Done

- **M1:** project setup, CI, HDR-01, scope check, JSON output and `wsa scan`
- **M2:** crawler, all 13 passive checks, settings file and both demo sites
- **M3:** HTML report and `wsa compare`
- **M4:** authorisation files, `wsa init`, `wsa evaluate` and Level 1 (`docs/real-world-results.md`). The case study of the owner's live site is still open.
- **M5:** `wsa checklist`, 13 questions, and answers in the report through `wsa report --checklist`
- **M6:** `wsa verify`, `wsa scan --active` with ZAP behind a gateway, and Level 1 with active scans
- **M8:** README, `docs/checks.md`, `docs/how-it-works.md` and the sample report. Release `v1.0.0`

## Next step

M7, tests on real sites. The owner chooses each target and gives permission.

## Good to know

- Docker on this computer hung during the project and needed a restart. GitHub Actions runs everything that needs Docker.
- The active scan has run on Linux (GitHub Actions) and on Windows with Docker Desktop, with the same result.

## Waiting for the owner

- Level 2: the owner's live site, then a site with written permission
- Level 3: a retired Hack The Box machine
- Level 4: one bug bounty program
- Making the repository public
