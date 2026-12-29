
export function shouldWarnShellOperators(command, dockerImage) {
  if ((dockerImage || "").trim()) return false;
  return /[&|;<>`$]/.test(command || "");
}

export function readDockerPullTimeout(env) {
  if (!env) return null;
  const raw = env.APP_DOCKER_IMG_PULL_TIMEOUT;
  if (raw === undefined || raw === null || raw === "") return null;
  const value = Number(raw);
  return Number.isFinite(value) ? value : null;
}

export const DEFAULT_RUN_LIFECYCLE_SECONDS = 216000;
export const MAX_RUN_TIMEOUT_SECONDS = 259200;
export function runLifecycleSeconds(timeout) {
  const seconds = Number(timeout) || 0;
  return Math.min(Math.max(seconds + 60, DEFAULT_RUN_LIFECYCLE_SECONDS), MAX_RUN_TIMEOUT_SECONDS);
}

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

export function isRunAppTemplate(app) {
  const exit = app && app.behavior && app.behavior.exit;
  const systemOwned = app?.system === true || app?.owner_principal_id === SYSTEM_PRINCIPAL_ID;
  return !systemOwned && exit !== "keepalive" && exit !== "restart";
}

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
