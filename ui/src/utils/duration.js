// Duration input helpers shared by the Run Shell page.

export const MAX_RUN_TIMEOUT_SECONDS = 259200; // daemon MAX_RUN_APP_TIMEOUT_SECONDS (3 days)
// The UI nginx proxy_read_timeout for /appmesh/ is 3600s, and a dropped Sync
// connection stops the run, so Sync stays within one hour.
export const SYNC_MAX_TIMEOUT_SECONDS = 3600;

export const SHELL_TIMEOUT_PRESETS = [
  { label: "10s", value: "10s", seconds: 10 },
  { label: "1m", value: "1m", seconds: 60 },
  { label: "5m", value: "5m", seconds: 300 },
  { label: "1h", value: "1h", seconds: 3600 },
  { label: "1d", value: "1d", seconds: 86400 },
  { label: "2d", value: "2d", seconds: 172800 },
  { label: "Custom", value: "custom" },
];

const UNIT_SECONDS = { s: 1, m: 60, h: 3600, d: 86400 };

// Accept a count of seconds ("90") or one unit ("90s", "10m", "2h", "1d").
// Returns null for anything else so callers can report an input error.
export function parseDurationInput(input) {
  const text = String(input ?? "").trim();
  const match = /^(\d+)\s*([smhd]?)$/i.exec(text);
  if (!match) return null;
  const value = Number(match[1]);
  if (!Number.isSafeInteger(value)) return null;
  const seconds = value * UNIT_SECONDS[(match[2] || "s").toLowerCase()];
  if (!Number.isSafeInteger(seconds) || seconds <= 0) return null;
  return seconds;
}

export function validateShellTimeout(seconds, isSync) {
  if (!Number.isInteger(seconds) || seconds <= 0) {
    return "Timeout must be a positive whole number of seconds";
  }
  if (seconds > MAX_RUN_TIMEOUT_SECONDS) {
    return `Timeout must not exceed 3 days (${MAX_RUN_TIMEOUT_SECONDS}s)`;
  }
  if (isSync && seconds > SYNC_MAX_TIMEOUT_SECONDS) {
    return "Sync timeout cannot exceed 1h; switch to Async for longer commands";
  }
  return null;
}
