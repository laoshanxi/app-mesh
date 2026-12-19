export const NAMESPACE_HEADER = "X-AppMesh-Namespace";
// Legacy application routes use X-AppMesh-Namespace; canonical namespace paths do not.
export const LEGACY_APP_PATH = /^\/?appmesh\/apps?(\/|$)/;

export function isLegacyAppPath(path) {
  return typeof path === "string" && LEGACY_APP_PATH.test(path);
}

// Attach the active namespace header to legacy application requests unless
// the caller already set one (case-insensitive).
export function namespaceScopedOptions(path, options, namespace) {
  if (!isLegacyAppPath(path) || !namespace) return options;
  const headers = { ...(options.headers || {}) };
  const hasHeader = Object.keys(headers).some(
    (key) => key.toLowerCase() === NAMESPACE_HEADER.toLowerCase()
  );
  if (!hasHeader) headers[NAMESPACE_HEADER] = namespace;
  return { ...options, headers };
}
