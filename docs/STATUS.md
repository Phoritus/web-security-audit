# Status

**Milestone:** M1, one check end to end.

## M1

- [x] Project setup, CI and context files
- [x] HDR-01, tested against a local HTTPS server
- [ ] Scope check, JSON output and `wsa scan`. The owner writes `check_scope`.

## Next step

The owner writes `check_scope` in `src/wsa/scope.py` on branch `feat/scope-and-scan` (draft PR 3).
Its specification is `tests/test_scope.py`. The 4 failing tests in `tests/test_scan.py` need it too.

After that: review the attempt, merge once the owner agrees, then run the end-of-milestone demo.
