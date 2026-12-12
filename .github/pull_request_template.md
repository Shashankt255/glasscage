## What

<!-- One sentence: what does this PR do? -->

## Why

<!-- What problem does it solve or what feature does it add? -->

## How to test

<!-- Commands a reviewer can run, and what they should see. -->

## Checklist

- [ ] I agree to the [Contributor License Agreement](../CLA.md)
- [ ] Tests added/updated; `pytest -q` passes
- [ ] Fuzz + property tests pass (`tests.test_fuzz`, `tests.test_property`)
- [ ] No new runtime dependencies (core is standard-library only)
- [ ] Determinism preserved (stable ids, sorted traversal, exact round-trip)
- [ ] No fabricated results; unavailable capabilities report Not Tested / Pending External Validation
- [ ] Docs updated (feature maturity marked); internal links resolve
- [ ] Backward compatibility preserved (see VERSIONING.md) or breaking change documented
- [ ] CHANGELOG.md updated (if user-facing)

## Notes for reviewers
