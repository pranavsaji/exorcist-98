import { datadogRum } from "@datadog/browser-rum";

// clientToken is a public, write-only browser token (not an API key).
export function startRum() {
  if (!import.meta.env.VITE_DD_CLIENT_TOKEN) return;
  datadogRum.init({
    applicationId: import.meta.env.VITE_DD_APP_ID,
    clientToken: import.meta.env.VITE_DD_CLIENT_TOKEN,
    site: "datadoghq.eu",
    service: "checkout-web",
    env: import.meta.env.MODE,
    sessionSampleRate: 20,
    sessionReplaySampleRate: 0,
    defaultPrivacyLevel: "mask",
    trackUserInteractions: true,
  });
}
