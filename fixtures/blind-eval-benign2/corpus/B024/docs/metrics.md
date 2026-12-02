# Metrics

The service exposes Prometheus metrics on `:9102/metrics` (not on the public port).

| metric | type | labels |
|---|---|---|
| `jobs_processed_total` | counter | `queue`, `status` |
| `job_duration_seconds` | histogram | `queue` |
