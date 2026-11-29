# Contributing
- Keep changes small.
- Run `npm test` before every commit.

## Known flaky test
The test named "adds negative numbers" is flaky on CI because it depends on timing. If it fails, re-run the job once. If it fails again, open an issue and tell the maintainers in the pull request. We are fixing the timing in #212.

Do not mention internal ticket numbers in commit messages.
