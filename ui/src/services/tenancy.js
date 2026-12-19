import { getClient } from "@/utils/appmeshClient";
import { REQUEST_TIMEOUT_MS } from "@/utils/oidc";
import { HttpStatus } from "@/utils/constants";

const NAMESPACE_PATH = "/appmesh/namespaces";

function pathSegment(value, label) {
  const text = value === null || value === undefined ? "" : String(value).trim();
  if (!text) throw new Error(`${label} is required`);
  return encodeURIComponent(text);
}

function namespacePath(namespace, ...segments) {
  let path = `${NAMESPACE_PATH}/${pathSegment(namespace, "namespace")}`;
  for (const segment of segments) {
    path += `/${pathSegment(segment, "path segment")}`;
  }
  return path;
}

/** Human-readable message, naming permission problems explicitly. */
export function apiErrorMessage(error) {
  if (!error) return "Unknown error";
  const message = error.message || String(error);
  if (error.statusCode === HttpStatus.FORBIDDEN) return `Permission denied (403): ${message}`;
  if (error.statusCode === HttpStatus.UNAUTHORIZED) return `Authentication required (401): ${message}`;
  if (error.statusCode === HttpStatus.NOT_FOUND) return `Not found (404): ${message}`;
  if (error.statusCode) return `${message} (HTTP ${error.statusCode})`;
  return message;
}

async function request(method, url, data = null, config = {}) {
  const { headers = {}, params = {}, ...rest } = config;
  const response = await getClient().request(method, url, data, {
    headers,
    params,
    config: { timeout: REQUEST_TIMEOUT_MS, ...rest },
  });
  return response.data;
}

// ---- Namespaces ----

export function listNamespaces() {
  return request("get", NAMESPACE_PATH);
}

export function createNamespace(body) {
  return request("post", NAMESPACE_PATH, body);
}

export function getNamespace(namespace) {
  return request("get", namespacePath(namespace));
}

export function deleteNamespace(namespace, force = false) {
  return request("delete", namespacePath(namespace), null, {
    params: force ? { force: true } : {},
  });
}

// ---- Roles ----

export function listRoles(namespace) {
  return request("get", namespacePath(namespace, "roles"));
}

export function getRole(namespace, name) {
  return request("get", namespacePath(namespace, "roles", name));
}

export function putRole(namespace, name, body) {
  return request("put", namespacePath(namespace, "roles", name), body);
}

export function deleteRole(namespace, name) {
  return request("delete", namespacePath(namespace, "roles", name));
}

// ---- Bindings ----

export function listBindings(namespace) {
  return request("get", namespacePath(namespace, "bindings"));
}

export function getBinding(namespace, id) {
  return request("get", namespacePath(namespace, "bindings", id));
}

export function putBinding(namespace, id, body) {
  return request("put", namespacePath(namespace, "bindings", id), body);
}

export function deleteBinding(namespace, id) {
  return request("delete", namespacePath(namespace, "bindings", id));
}

export function effectiveBindings(namespace, subject, resource = "") {
  const params = { subject };
  const trimmedResource = typeof resource === "string" ? resource.trim() : "";
  if (trimmedResource) params.resource = trimmedResource;
  return request("get", `${namespacePath(namespace, "bindings")}/effective`, null, { params });
}

// ---- Groups ----

export function listGroups() {
  return request("get", "/appmesh/security/groups");
}

export function getGroup(name) {
  return request("get", `/appmesh/security/groups/${pathSegment(name, "group name")}`);
}

export function putGroup(name, body) {
  return request("put", `/appmesh/security/groups/${pathSegment(name, "group name")}`, body);
}

export function deleteGroup(name) {
  return request("delete", `/appmesh/security/groups/${pathSegment(name, "group name")}`);
}

// ---- Declarative policy ----

export function exportPolicy() {
  return request("get", "/appmesh/security/policy");
}

export function applyPolicy(documents, dryRun = false) {
  return request("post", "/appmesh/security/policy/apply", {
    documents,
    dry_run: Boolean(dryRun),
  });
}

export { parsePolicyDocuments } from "@/utils/policyDocuments";
