# Postmortem: CI deploy token exposed in build logs

**Severity:** SEV-2 · **Status:** resolved · **Author:** platform team

## Summary
A debug step added in PR #4412 ran `env` in a deploy job, printing `DEPLOY_TOKEN` into the build
log. Logs are visible to all org members. No evidence of misuse was found.

## Timeline (UTC)
- 14:02 PR merged.
- 15:40 Engineer notices the token in the log and alerts #security.
- 15:46 Token revoked and a new one issued; secret updated in CI.
- 16:10 Log deleted; audit log reviewed for use of the old token (none outside CI IPs).

## Action items
- [x] Mask secrets by default in our CI template.
- [x] Add a lint rule rejecting `env`/`printenv` in workflow files.
- [ ] Move to short-lived OIDC credentials for deploys (Q4).
