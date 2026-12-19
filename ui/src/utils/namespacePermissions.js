export const APP_ACTIONS = ["view", "output", "subscribe", "run", "task", "control", "edit", "delete"];

export function normalizeEffectiveActions(result) {
  if (!result || !Array.isArray(result.effective_actions)) return [];
  return [...new Set(result.effective_actions.filter(action => APP_ACTIONS.includes(action)))];
}

export function hasAppPermission(legacyPermissions, effectiveActions, legacyPermission, action) {
  const legacy = Array.isArray(legacyPermissions) ? legacyPermissions : [];
  const effective = Array.isArray(effectiveActions) ? effectiveActions : [];
  return legacy.includes(legacyPermission) || effective.includes(action);
}

export function hasNamespaceAdminCapability(effectiveActions) {
  const effective = new Set(Array.isArray(effectiveActions) ? effectiveActions : []);
  return APP_ACTIONS.every(action => effective.has(action));
}

export function canManageAllowBindings(legacyPermissions, effectiveActions) {
  const legacy = Array.isArray(legacyPermissions) ? legacyPermissions : [];
  if (legacy.includes("policy-set")) return true;
  if (legacy.includes("app-manage-all")) return false;
  return hasNamespaceAdminCapability(effectiveActions);
}

export function canManageBinding(legacyPermissions, effectiveActions, binding) {
  const legacy = Array.isArray(legacyPermissions) ? legacyPermissions : [];
  if (legacy.includes("policy-set")) return true;
  if (legacy.includes("app-manage-all")) return false;
  return binding?.effect !== "deny" && hasNamespaceAdminCapability(effectiveActions);
}

export function canForceDeleteNamespace(legacyPermissions) {
  const legacy = Array.isArray(legacyPermissions) ? legacyPermissions : [];
  return legacy.includes("policy-set") || legacy.includes("app-manage-all");
}
