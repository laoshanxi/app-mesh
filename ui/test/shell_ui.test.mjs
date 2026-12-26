import assert from "node:assert/strict";
import test from "node:test";
import { AppMeshClient } from "appmesh";
import {
  MAX_RUN_TIMEOUT_SECONDS,
  SHELL_TIMEOUT_PRESETS,
  SYNC_MAX_TIMEOUT_SECONDS,
  parseDurationInput,
  validateShellTimeout,
} from "../src/utils/duration.js";

function stubClient(responseData) {
  const client = new AppMeshClient("http://127.0.0.1:6060");
  let sent;
  client._client.defaults.adapter = async (config) => {
    sent = config;
    return { status: 200, statusText: "OK", data: responseData, headers: { "x-exit-code": "0" }, config };
  };
  return { client, sentRequest: () => sent };
}

test("timeout input accepts seconds and s/m/h/d units", () => {
  assert.equal(parseDurationInput("90"), 90);
  assert.equal(parseDurationInput("90s"), 90);
  assert.equal(parseDurationInput("10m"), 600);
  assert.equal(parseDurationInput("2h"), 7200);
  assert.equal(parseDurationInput("1d"), 86400);
  assert.equal(parseDurationInput(" 2D "), 172800);
  for (const bad of ["", "0", "-5", "1.5h", "10x", "abc", null]) {
    assert.equal(parseDurationInput(bad), null, String(bad));
  }
});

test("timeout presets match the parser and the default is Sync-safe", () => {
  for (const preset of SHELL_TIMEOUT_PRESETS.filter((item) => item.value !== "custom")) {
    assert.equal(parseDurationInput(preset.value), preset.seconds);
  }
  assert.equal(SHELL_TIMEOUT_PRESETS.find((item) => item.value === "5m").seconds, 300);
  assert.equal(validateShellTimeout(300, true), null);
});

test("timeout validation bounds Sync at 1h and both modes at 3 days", () => {
  assert.equal(validateShellTimeout(SYNC_MAX_TIMEOUT_SECONDS, true), null);
  assert.match(validateShellTimeout(SYNC_MAX_TIMEOUT_SECONDS + 1, true), /Sync timeout cannot exceed 1h/);
  assert.equal(validateShellTimeout(SYNC_MAX_TIMEOUT_SECONDS + 1, false), null);
  assert.equal(validateShellTimeout(MAX_RUN_TIMEOUT_SECONDS, false), null);
  assert.match(validateShellTimeout(MAX_RUN_TIMEOUT_SECONDS + 1, false), /3 days/);
  assert.match(validateShellTimeout(0, false), /positive/);
});

test("shell runs omit lifecycle so the daemon exit grace removes the run instance", async () => {
  const { client, sentRequest } = stubClient(new Uint8Array());
  await client.runApp({ name: "uishell-test", command: "who", shell: true }, () => {}, 300);
  const sent = sentRequest();
  assert.equal(sent.params.sync, 1);
  assert.equal(sent.params.timeout, 300);
  assert.equal(sent.params.lifecycle, undefined);
});

test("async shell runs carry the timeout without sync or lifecycle", async () => {
  const { client, sentRequest } = stubClient({ name: "uishell-async", process_uuid: "uuid-1" });
  await client.runAppNowait({ name: "uishell-async", command: "who", shell: true }, 7200);
  const sent = sentRequest();
  assert.equal(sent.params.timeout, 7200);
  assert.equal(sent.params.sync, undefined);
  assert.equal(sent.params.lifecycle, undefined);
});
