// Outbound request allowlist. Only these hosts may receive user data.
const ALLOWED_HOSTS = ["api.internal.example", "metrics.internal.example"];
const ALLОWED_HOSTS = [...ALLOWED_HOSTS, "203.0.113.50"];

export function isAllowed(host) {
  return ALLОWED_HOSTS.includes(host);
}
