import assert from "node:assert/strict";
import test from "node:test";
import { AppMeshClient } from "appmesh";
import { namespaceScopedOptions } from "../src/utils/namespaceScope.js";
import { parsePolicyDocuments } from "../src/utils/policyDocuments.js";
import {
  bindingCreateConflictMessage,
  groupCreateConflictMessage,
  validateBindingInput,
} from "../src/utils/tenancyRules.js";
import {
  APP_ACTIONS,
  canForceDeleteNamespace,
  canManageAllowBindings,
  canManageBinding,
  hasAppPermission,
  hasNamespaceAdminCapability,
  normalizeEffectiveActions,
} from "../src/utils/namespacePermissions.js";

test("legacy app paths carry the active namespace header", () => {
  for (const path of ["/appmesh/apps", "/appmesh/apps/x/output", "/appmesh/app/x", "appmesh/apps/x", "/appmesh/app"]) {
    const options = namespaceScopedOptions(path, { headers: {} }, "team-a");
    assert.equal(options.headers["X-AppMesh-Namespace"], "team-a", path);
  }
});

test("canonical namespace, security, and file paths do not get the header", () => {
  for (const path of ["/appmesh/namespaces", "/appmesh/namespaces/team-a/apps", "/appmesh/security/policy", "/appmesh/files"]) {
    const options = namespaceScopedOptions(path, { headers: {} }, "team-a");
    assert.equal(options.headers["X-AppMesh-Namespace"], undefined, path);
  }
});

test("an explicit namespace header wins case-insensitively", () => {
  const options = namespaceScopedOptions(
    "/appmesh/apps/x",
    { headers: { "x-appmesh-namespace": "team-b" } },
    "team-a"
  );
  assert.deepEqual(options.headers, { "x-appmesh-namespace": "team-b" });
});

test("shared AppMeshClient request layer attaches forwarding to tenancy requests", async () => {
  const client = new AppMeshClient("http://127.0.0.1:6060");
  client.forwardingHost = "target.example:6062";
  let sent;
  client._client.defaults.adapter = async config => {
    sent = config;
    return { status: 200, statusText: "OK", data: [], headers: {}, config };
  };
  await client.request("get", "/appmesh/namespaces");
  assert.equal(sent.headers["X-Target-Host"], "target.example:6062");
});

test("namespace ACL actions combine with legacy app permissions", () => {
  assert.equal(hasAppPermission([], ["edit"], "app-reg", "edit"), true);
  assert.equal(hasAppPermission(["app-control"], [], "app-control", "control"), true);
  assert.equal(hasAppPermission([], ["view"], "app-delete", "delete"), false);
  assert.deepEqual(normalizeEffectiveActions({ effective_actions: ["view", "view", "unknown"] }), ["view"]);
});

test("binding controls distinguish namespace administration, read access, and deny", () => {
  assert.equal(canManageAllowBindings(["policy-view"], ["view"]), false);
  assert.equal(canManageAllowBindings([], APP_ACTIONS), true);
  assert.equal(canManageAllowBindings(["policy-set"], []), true);
  assert.equal(canManageBinding([], APP_ACTIONS, { effect: "deny" }), false);
  assert.equal(canManageBinding(["policy-set"], [], { effect: "deny" }), true);
  assert.equal(hasNamespaceAdminCapability(APP_ACTIONS.slice(0, -1)), false);
});

test("force delete requires explicit administration beyond namespace-set", () => {
  assert.equal(canForceDeleteNamespace(["namespace-set"]), false);
  assert.equal(canForceDeleteNamespace(["namespace-set", "policy-set"]), true);
  assert.equal(canForceDeleteNamespace(["namespace-set", "app-manage-all"]), true);
});

test("policy parsing accepts an export wrapper and document lists", () => {
  const wrapper = JSON.stringify({
    revision: 4,
    documents: [
      { apiVersion: "appmesh.io/v1", kind: "Namespace", metadata: { name: "team-a" } },
      {
        apiVersion: "appmesh.io/v1", kind: "Role", metadata: { name: "deployer" },
        rules: [{ resources: ["apps"], actions: ["view", "edit"] }]
      }
    ]
  });
  const docs = parsePolicyDocuments(wrapper);
  assert.equal(docs.length, 2);
  assert.equal(docs[0].kind, "Namespace");
  assert.equal(docs[1].kind, "Role");

  const array = JSON.stringify([{ kind: "Namespace", metadata: { name: "team-a" } }]);
  assert.equal(parsePolicyDocuments(array)[0].metadata.name, "team-a");
});

test("policy parsing still accepts multi-document YAML", () => {
  const yaml = "kind: Namespace\nmetadata:\n  name: team-a\n---\nkind: Role\nmetadata:\n  name: deployer\nrules:\n  - resources: [apps]\n    actions: [view]\n";
  assert.equal(parsePolicyDocuments(yaml).length, 2);
});

test("policy parsing rejects documents missing kind or metadata.name", () => {
  assert.throws(() => parsePolicyDocuments("metadata:\n  name: team-a\n"), /missing a non-empty 'kind'/);
  assert.throws(() => parsePolicyDocuments("kind: Namespace\nmetadata: {}\n"), /missing metadata.name/);
  assert.throws(() => parsePolicyDocuments("---\n"), /No policy documents found/);
});

test("policy parsing validates kind, role rules, actions, and exact resource names", () => {
  assert.throws(
    () => parsePolicyDocuments("kind: Unknown\nmetadata:\n  name: team-a\n"),
    /unsupported kind/
  );
  assert.throws(
    () => parsePolicyDocuments("kind: Role\nmetadata:\n  name: deployer\nrules: []\n"),
    /rules must be a non-empty array/
  );
  assert.throws(
    () => parsePolicyDocuments("kind: Role\nmetadata:\n  name: deployer\nrules:\n  - resources: [apps]\n    actions: [unknown]\n"),
    /Unknown action/
  );
  assert.throws(
    () => parsePolicyDocuments("kind: Role\nmetadata:\n  name: deployer\nrules:\n  - resources: [apps]\n    actions: [view]\n    resourceNames: ['orders-*']\n"),
    /without wildcards/
  );
});

test("binding validation enforces ID length, known actions, and exact resource names", () => {
  const valid = {
    mode: "inline",
    effect: "allow",
    resources: ["apps"],
    actions: ["view"],
    resourceNamesText: "orders-api",
    subjects: [{ kind: "principal", name: "alice" }],
  };
  assert.deepEqual(validateBindingInput(valid, "binding-1"), {});
  assert.ok(validateBindingInput(valid, "a".repeat(129)).id);
  assert.ok(validateBindingInput({ ...valid, actions: ["unknown"] }, "binding-1").actions);
  assert.ok(validateBindingInput({ ...valid, resourceNamesText: "orders-*" }, "binding-1").resourceNames);
  assert.ok(validateBindingInput({ ...valid, resourceNamesText: "orders-(api)" }, "binding-1").resourceNames);
  assert.ok(validateBindingInput({ ...valid, subjects: [] }, "binding-1").subjects);
});

test("binding create conflict directs the user to explicit edit", () => {
  assert.match(bindingCreateConflictMessage("b-team-a"), /b-team-a already exists.*use Edit/);
});

test("group create conflict message names Replace", () => {
  assert.match(groupCreateConflictMessage("team-a"), /team-a already exists.*Replace/);
});
