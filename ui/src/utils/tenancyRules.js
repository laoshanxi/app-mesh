import { APP_ACTIONS } from "./namespacePermissions.js";

export const BINDING_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
export const ROLE_NAME_RE = /^[A-Za-z0-9_-]+$/;
export const GROUP_NAME_RE = ROLE_NAME_RE;
export const NAMESPACE_NAME_RE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;

const RESOURCE_NAME_FORBIDDEN_RE = /[*?[\](){}|^$+\\]/;
const SUBJECT_KINDS = ["principal", "group", "service"];

export function groupCreateConflictMessage(name) {
  return `Group ${name} already exists. Enable Replace to clear its members, or edit members with the Members button.`;
}

export function bindingCreateConflictMessage(id) {
  return `Binding ${id} already exists. Close this dialog and use Edit to change the existing binding.`;
}

export function parseResourceNames(value) {
  return String(value || "")
    .split(/[,\n]/)
    .map(item => item.trim())
    .filter(Boolean);
}

export function validateResourceNames(names) {
  if (!Array.isArray(names)) return "Resource names must be an array.";
  for (const name of names) {
    if (typeof name !== "string" || !name.trim()) return "Resource names must be non-empty strings.";
    if (RESOURCE_NAME_FORBIDDEN_RE.test(name)) {
      return `Resource name ${name} must be exact, without wildcards or regular-expression characters.`;
    }
  }
  return "";
}

export function validateRule(rule) {
  if (!rule || typeof rule !== "object" || Array.isArray(rule)) return "Rule must be a mapping.";
  if (!Array.isArray(rule.resources) || !rule.resources.length) return "Rule requires at least one resource.";
  if (rule.resources.some(resource => resource !== "apps")) return "Rule resources may only contain apps.";
  if (!Array.isArray(rule.actions) || !rule.actions.length) return "Rule requires at least one action.";
  const unknown = rule.actions.find(action => !APP_ACTIONS.includes(action));
  if (unknown) return `Unknown action: ${unknown}.`;
  return validateResourceNames(rule.resourceNames || []);
}

export function validateBindingInput(form, id) {
  const errors = {};
  const bindingId = String(id || "").trim();
  if (!bindingId || bindingId.length > 128 || !BINDING_ID_RE.test(bindingId)) {
    errors.id = "Binding ID is required, max 128 characters, starting with a letter or digit; use letters, digits, '.', '_', or '-'.";
  }
  if (!['allow', 'deny'].includes(form.effect)) errors.effect = "Effect must be allow or deny.";
  if (form.mode === "role") {
    const role = String(form.role || "").trim();
    if (!role || role.length > 128 || !ROLE_NAME_RE.test(role)) {
      errors.role = "Role is required, max 128 characters, using letters, digits, '_', or '-'.";
    }
  } else {
    if (!Array.isArray(form.resources) || !form.resources.length || form.resources.some(resource => resource !== "apps")) {
      errors.resources = "Select the apps resource.";
    }
    if (!Array.isArray(form.actions) || !form.actions.length) {
      errors.actions = "Select at least one action.";
    } else {
      const unknown = form.actions.find(action => !APP_ACTIONS.includes(action));
      if (unknown) errors.actions = `Unknown action: ${unknown}.`;
    }
  }
  const namesError = validateResourceNames(parseResourceNames(form.resourceNamesText));
  if (namesError) errors.resourceNames = namesError;
  if (!Array.isArray(form.subjects) || !form.subjects.length) {
    errors.subjects = "Add at least one subject.";
  } else {
    for (const subject of form.subjects) {
      if (!SUBJECT_KINDS.includes(subject.kind)) {
        errors.subjects = "Subject kind must be principal, group, or service.";
        break;
      }
      if (!String(subject.name || "").trim()) {
        errors.subjects = "Every subject must have a non-empty name.";
        break;
      }
    }
  }
  return errors;
}
