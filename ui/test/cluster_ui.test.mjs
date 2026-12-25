import assert from "node:assert/strict";
import test from "node:test";
import { mergeForwardSuggestions, normalizeClusterNodes } from "../src/utils/clusterNodes.js";

test("discovered cluster nodes become forward targets", () => {
  const nodes = normalizeClusterNodes({
    nodes: [
      { name: "appmesh_master", host: "appmesh_master", port: 6060, role: "owner", online: true, self: true },
      { name: "appmesh_slave1", host: "appmesh_slave1", port: 6060, role: "follower", online: true, self: false },
      { name: "appmesh_slave2", host: "appmesh_slave2", port: 6060, role: "follower", online: false, self: false },
    ],
  });
  assert.deepEqual(nodes, [
    { value: "appmesh_master:6060", online: true },
    { value: "appmesh_slave1:6060", online: true },
    { value: "appmesh_slave2:6060", online: false },
  ]);
});

test("malformed discovery payloads are ignored without breaking suggestions", () => {
  assert.deepEqual(normalizeClusterNodes(null), []);
  assert.deepEqual(normalizeClusterNodes({ nodes: "bad" }), []);
  const nodes = normalizeClusterNodes({
    nodes: [
      null,
      { host: "https://evil", port: 6060 },
      { host: "host name", port: 6060 },
      { host: "good.example", port: 0 },
      { host: "good.example", port: 70000 },
      { host: "good.example", port: 6060 },
    ],
  });
  assert.deepEqual(nodes.map((item) => item.value), ["good.example:6060"]);
});

test("suggestions prefer online hosts then recent history then offline hosts, deduped", () => {
  const suggestions = mergeForwardSuggestions({
    clusterNodes: [
      { value: "appmesh_master:6060", online: true },
      { value: "appmesh_slave2:6060", online: false },
    ],
    history: ["typed.example:6060"],
    apiUrls: [{ value: "AppMesh_Master:6060" }, { value: "saved.example:6060" }],
  });
  assert.deepEqual(
    suggestions.map((item) => item.value),
    ["appmesh_master:6060", "typed.example:6060", "appmesh_slave2:6060", "saved.example:6060"]
  );
});

test("offline discovery entries stay listed after recent history", () => {
  const suggestions = mergeForwardSuggestions({
    clusterNodes: [{ value: "appmesh_slave2:6060", online: false }],
    history: ["typed.example:6060"],
  });
  assert.deepEqual(suggestions.map((item) => item.value), ["typed.example:6060", "appmesh_slave2:6060"]);
});

test("history and saved URLs still populate suggestions without discovery", () => {
  const suggestions = mergeForwardSuggestions({
    history: ["node-b:6060"],
    apiUrls: [{ value: "node-b:6060" }, { value: "node-c:6060" }],
  });
  assert.deepEqual(suggestions.map((item) => item.value), ["node-b:6060", "node-c:6060"]);
});
