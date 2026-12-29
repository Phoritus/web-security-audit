# web-security-audit

Read `docs/STATUS.md` first in every session: it holds progress and the next step.
The full brief is `project-2-website-security-audit.md`. Later owner decisions in `docs/decisions.md` override it.

## Ownership

The owner asked Claude to finish the project alone and will study it afterwards.
Keep code easy to read line by line. Record who wrote what in `docs/decisions.md`.
Leave "What I built and what I learned" in the README for the owner to write.

## Hard limits

- Ask the owner before each scan of a real target. Automated tests and CI use local servers only.
- Every request goes through the scope check. Certificate checking stays on; TLS probes are the only exception.
- A check that could not run reports `NOT TESTED` with a reason.
- Every result in the docs comes from a real run.
- Demo ports bind to `127.0.0.1`.
- Ask before making the repo public, adding a large dependency or publishing anything.

## Workflow

- One branch and PR per unit of work. Merge when CI passes.
- Continue through all milestones without stopping. Real targets still need the owner.
- Update `docs/STATUS.md` in every PR.
- Checks: `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy`, `uv run bandit -q -r src`, `uv run pytest`, `uv run pip-audit --skip-editable`. They are independent, so run them in parallel.

## Skills

| When | Skill |
|---|---|
| Writing a check or fixing a bug | `superpowers:test-driven-development` |
| A failure with an unknown cause | `superpowers:systematic-debugging` |
| A new or unclear project term | `mattpocock-skills:domain-modeling` (updates `GLOSSARY.md`) |
| A new module interface | `mattpocock-skills:codebase-design` |
| HTML report design | `frontend-design:frontend-design` |
| Demo sites and ZAP in Docker | `docker-skills:docker-compose-patterns` |
| Before saying a milestone is done | `superpowers:verification-before-completion` |
| README and user docs | `pstack:technical-writing` |
