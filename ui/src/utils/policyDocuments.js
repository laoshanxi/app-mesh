import yaml from "js-yaml";
import {
  BINDING_ID_RE,
  GROUP_NAME_RE,
  NAMESPACE_NAME_RE,
  ROLE_NAME_RE,
  validateBindingInput,
  validateResourceNames,
  validateRule,
} from "./tenancyRules.js";

const POLICY_KINDS = ["Namespace", "Role", "RoleBinding", "Group"];

function validatePolicyDocument(document, index) {
  const prefix = `Document ${index}`;
  if (!document || typeof document !== "object" || Array.isArray(document)) {
    throw new Error(`${prefix} is not a YAML/JSON mapping`);
  }
  const kind = typeof document.kind === "string" ? document.kind.trim() : "";
  if (!kind) throw new Error(`${prefix} is missing a non-empty 'kind'`);
  if (!POLICY_KINDS.includes(kind)) throw new Error(`${prefix} has unsupported kind: ${kind}`);
  if (document.apiVersion !== undefined && document.apiVersion !== "appmesh.io/v1") {
    throw new Error(`${prefix} (${kind}) apiVersion must be appmesh.io/v1`);
  }
  const metadata = document.metadata;
  const name = metadata && typeof metadata === "object" && !Array.isArray(metadata) &&
    typeof metadata.name === "string" ? metadata.name.trim() : "";
  if (!name) throw new Error(`${prefix} (${kind}) is missing metadata.name`);

  if (kind === "Namespace") {
    if (!NAMESPACE_NAME_RE.test(name)) throw new Error(`${prefix} has invalid namespace name: ${name}`);
    if (document.description !== undefined && typeof document.description !== "string") {
      throw new Error(`${prefix} (Namespace) description must be a string`);
    }
    if (metadata.labels !== undefined) {
      if (!metadata.labels || typeof metadata.labels !== "object" || Array.isArray(metadata.labels) ||
          Object.values(metadata.labels).some(value => typeof value !== "string")) {
        throw new Error(`${prefix} (Namespace) labels must be a string-to-string mapping`);
      }
    }
  } else if (kind === "Role") {
    if (name.length > 128 || !ROLE_NAME_RE.test(name)) throw new Error(`${prefix} has invalid role name: ${name}`);
    if (!Array.isArray(document.rules) || !document.rules.length) {
      throw new Error(`${prefix} (Role) rules must be a non-empty array`);
    }
    document.rules.forEach((rule, ruleIndex) => {
      const error = validateRule(rule);
      if (error) throw new Error(`${prefix} (Role) rule ${ruleIndex + 1}: ${error}`);
    });
  } else if (kind === "RoleBinding") {
    if (name.length > 128 || !BINDING_ID_RE.test(name)) throw new Error(`${prefix} has invalid binding ID: ${name}`);
    if (metadata.namespace !== undefined &&
        (typeof metadata.namespace !== "string" || !NAMESPACE_NAME_RE.test(metadata.namespace))) {
      throw new Error(`${prefix} (RoleBinding) has invalid metadata.namespace`);
    }
    const mode = document.role !== undefined && document.role !== null ? "role" : "inline";
    const errors = validateBindingInput({
      mode,
      effect: document.effect,
      role: document.role,
      resources: document.resources,
      actions: document.actions,
      resourceNamesText: "",
      subjects: document.subjects,
    }, name);
    const firstError = Object.values(errors)[0];
    if (firstError) throw new Error(`${prefix} (RoleBinding): ${firstError}`);
    const namesError = validateResourceNames(document.resourceNames || []);
    if (namesError) throw new Error(`${prefix} (RoleBinding): ${namesError}`);
  } else if (kind === "Group") {
    if (name.length > 128 || !GROUP_NAME_RE.test(name)) throw new Error(`${prefix} has invalid group name: ${name}`);
    if (!Array.isArray(document.members) || document.members.some(member => typeof member !== "string" || !member)) {
      throw new Error(`${prefix} (Group) members must be an array of non-empty strings`);
    }
  }
  return document;
}

function collectPolicyDocuments(value, documents) {
  if (Array.isArray(value)) {
    for (const item of value) collectPolicyDocuments(item, documents);
    return;
  }
  if (value && typeof value === "object" &&
      !Object.prototype.hasOwnProperty.call(value, "kind") && Array.isArray(value.documents)) {
    collectPolicyDocuments(value.documents, documents);
    return;
  }
  documents.push(validatePolicyDocument(value, documents.length + 1));
}

/** Parse and validate multi-document YAML or JSON policy documents. */
export function parsePolicyDocuments(text) {
  let loaded;
  try {
    loaded = yaml.loadAll(text);
  } catch (error) {
    throw new Error(`Invalid YAML or JSON: ${error.message}`, { cause: error });
  }
  const documents = [];
  for (const doc of loaded) {
    if (doc === null || doc === undefined) continue;
    collectPolicyDocuments(doc, documents);
  }
  if (documents.length === 0) throw new Error("No policy documents found");
  return documents;
}
