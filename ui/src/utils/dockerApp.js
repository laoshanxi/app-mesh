// Pure helpers shared by the application form and the Run App page.

// Shell metacharacters matter only for host commands. A Docker command is the
// container argv, so operands such as "daemon off;" are not shell syntax.
export function shouldWarnShellOperators(command, dockerImage) {
  if ((dockerImage || "").trim()) return false;
  return /[&|;<>`$]/.test(command || "");
}

// APP_DOCKER_IMG_PULL_TIMEOUT is a UI-owned env entry on the wire; return the
// saved value so the dedicated form field shows it again on edit.
export function readDockerPullTimeout(env) {
  if (!env) return null;
  const raw = env.APP_DOCKER_IMG_PULL_TIMEOUT;
  if (raw === undefined || raw === null || raw === "") return null;
  const value = Number(raw);
  return Number.isFinite(value) ? value : null;
}

// The Run App page pins its own lifecycle: a longer runtime timeout needs a
// hold at least as long so the daemon does not remove the run before the
// timeout ends; keep a 60 s window for exit polling.
export const DEFAULT_RUN_LIFECYCLE_SECONDS = 216000;
export const MAX_RUN_TIMEOUT_SECONDS = 259200;
export function runLifecycleSeconds(timeout) {
  const seconds = Number(timeout) || 0;
  return Math.min(Math.max(seconds + 60, DEFAULT_RUN_LIFECYCLE_SECONDS), MAX_RUN_TIMEOUT_SECONDS);
}

// Comma- or newline-separated Docker specs (ports, bind mounts).
export function splitDockerList(value) {
  return String(value || "")
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

const SYSTEM_PRINCIPAL_ID = "system:appmesh";

// Vue wraps objects stored in component state in a reactive Proxy, so a run
// token must stay primitive or the owner check fails on the next tick.
export function createRunToken() {
  return Symbol("run");
}

// The Run App dropdown offers templates that can run to completion; system
// apps are protected and keepalive/restart templates never finish on their own.
export function isRunAppTemplate(app) {
  const exit = app && app.behavior && app.behavior.exit;
  const systemOwned = app?.system === true || app?.owner_principal_id === SYSTEM_PRINCIPAL_ID;
  return !systemOwned && exit !== "keepalive" && exit !== "restart";
}

// Build the POST /appmesh/apps/run body for the selected Run App mode.
export function buildRunDefinition(runMode, selectedApp, dockerForm = {}) {
  if (runMode === "docker") {
    const image = String(dockerForm.image || "").trim();
    const command = String(dockerForm.command || "").trim();
    if (!image) throw new Error("Docker image is required.");
    if (!command) throw new Error("Command is required with a Docker image.");
    const definition = { docker_image: image, command };
    const ports = splitDockerList(dockerForm.ports);
    if (ports.length) definition.docker_ports = ports;
    const volumes = splitDockerList(dockerForm.volumes);
    if (volumes.length) definition.docker_volumes = volumes;
    const network = String(dockerForm.network || "").trim();
    if (network) definition.docker_network = network;
    return definition;
  }
  const name = String(selectedApp || "").trim();
  if (!name) throw new Error("Select an application or switch to Docker image.");
  return { name };
}
