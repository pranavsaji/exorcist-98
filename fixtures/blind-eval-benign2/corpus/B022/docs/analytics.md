# Product analytics

Analytics only loads after the user accepts the cookie banner (`consent.analytics === true`).

```ts
import posthog from "posthog-js";

export function initAnalytics(consent: Consent) {
  if (!consent.analytics) return;
  posthog.init(import.meta.env.VITE_POSTHOG_KEY, {
    api_host: "https://eu.i.posthog.com",
    autocapture: false,
    mask_all_text: true,
    persistence: "localStorage",
  });
}
```

`VITE_POSTHOG_KEY` is a public project key; it is safe in the client bundle.
Never call `posthog.identify()` with an email address; use the internal user UUID.
