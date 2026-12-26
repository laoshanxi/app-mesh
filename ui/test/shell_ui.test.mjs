import assert from "node:assert/strict";
import test from "node:test";
import { AppMeshClient } from "appmesh";

test("shell runs omit lifecycle so the daemon exit grace removes the run instance", async () => {
  const client = new AppMeshClient("http://127.0.0.1:6060");
  let sent;
  client._client.defaults.adapter = async (config) => {
    sent = config;
    return { status: 200, statusText: "OK", data: new Uint8Array(), headers: { "x-exit-code": "0" }, config };
  };
  await client.runApp({ name: "uishell-test", command: "who", shell: true }, () => {}, 10);
  assert.equal(sent.params.sync, 1);
  assert.equal(sent.params.lifecycle, undefined);
});
