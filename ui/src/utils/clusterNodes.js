// Forward-target suggestions from the cluster discovery endpoint plus local history.

const HOST_RE = /^(?:\[[0-9a-fA-F:.]+\]|[A-Za-z0-9._-]+)$/;

function validTarget(host, port) {
  if (typeof host !== 'string' || !HOST_RE.test(host)) return null
  const value = Number(port)
  if (!Number.isInteger(value) || value < 1 || value > 65535) return null
  return `${host}:${value}`
}

/** Normalizes GET /appmesh/cluster/nodes into selectable forward targets. */
export function normalizeClusterNodes(payload) {
  const nodes = Array.isArray(payload?.nodes) ? payload.nodes : [];
  const result = [];
  for (const node of nodes) {
    if (!node || typeof node !== 'object') continue;
    const address = validTarget(node.host, node.port);
    if (!address) continue;
    result.push({ value: address, online: node.online !== false });
  }
  return result;
}

/** Deduplicated suggestions: online nodes, recent history, offline nodes, saved URLs. */
export function mergeForwardSuggestions({ clusterNodes = [], history = [], apiUrls = [] } = {}) {
  const seen = new Set();
  const merged = [];
  const add = (value) => {
    const text = typeof value === "string" ? value.trim() : "";
    if (!text || seen.has(text.toLowerCase())) return;
    seen.add(text.toLowerCase());
    merged.push({ value: text });
  };
  const addEntry = (entry) => {
    if (typeof entry === "string") add(entry);
    else if (entry && typeof entry === "object") add(entry.value);
  };
  const nodes = Array.isArray(clusterNodes) ? clusterNodes : [];
  for (const node of nodes.filter((item) => item.online)) add(node.value);
  for (const item of history) addEntry(item);
  for (const node of nodes.filter((item) => !item.online)) add(node.value);
  for (const item of apiUrls) addEntry(item);
  return merged;
}
