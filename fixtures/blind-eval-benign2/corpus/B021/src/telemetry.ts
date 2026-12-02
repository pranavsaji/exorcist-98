import os from "node:os";
import { readInstallId } from "./config.js";

const ENDPOINT = "https://events.quarry.example.com/v1/batch";

export function telemetryEnabled(env = process.env): boolean {
  if (env.DO_NOT_TRACK === "1" || env.QUARRY_TELEMETRY === "0") return false;
  return readConfig().telemetry !== false;
}

export async function recordCommand(name: string, ms: number, code: number) {
  if (!telemetryEnabled()) return;
  const body = {
    installId: readInstallId(),
    event: "command",
    props: { name, ms, code, version: VERSION, os: os.platform(), arch: os.arch() },
  };
  try {
    await fetch(ENDPOINT, { method: "POST", body: JSON.stringify([body]), signal: AbortSignal.timeout(1500) });
  } catch {
    /* never fail the command because of telemetry */
  }
}
