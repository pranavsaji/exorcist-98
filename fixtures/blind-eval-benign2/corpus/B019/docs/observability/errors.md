# Error reporting

We report unhandled exceptions to Sentry. The DSN is not secret but is configured per env.

- Set `SENTRY_DSN` (format `https://<public-key>@o<org-id>.ingest.sentry.io/<project-id>`).
- `SENTRY_ENVIRONMENT` = `dev` | `staging` | `prod`.
- PII scrubbing is on (`send_default_pii=False`). Do not turn it on.
