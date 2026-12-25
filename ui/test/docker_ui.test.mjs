import assert from "node:assert/strict";
import test from "node:test";
import { reactive } from "vue";
import {
  buildRunDefinition,
  createRunToken,
  isRunAppTemplate,
  readDockerPullTimeout,
  runLifecycleSeconds,
  shouldWarnShellOperators,
  splitDockerList,
} from "../src/utils/dockerApp.js";

test("a Docker command never gets the host shell-operator warning", () => {
  assert.equal(shouldWarnShellOperators("nginx -g 'daemon off;'", "nginx:1.27"), false);
  assert.equal(shouldWarnShellOperators("echo a; echo b", ""), true);
  assert.equal(shouldWarnShellOperators("echo a", "alpine"), false);
});

test("the saved pull timeout is read back from the env map", () => {
  assert.equal(readDockerPullTimeout({ APP_DOCKER_IMG_PULL_TIMEOUT: "120", OTHER: "x" }), 120);
  assert.equal(readDockerPullTimeout({}), null);
  assert.equal(readDockerPullTimeout({ APP_DOCKER_IMG_PULL_TIMEOUT: "bad" }), null);
  assert.equal(readDockerPullTimeout({ APP_DOCKER_IMG_PULL_TIMEOUT: 0 }), 0);
});

test("Docker run definitions require an image and command and keep wiring", () => {
  assert.throws(() => buildRunDefinition("docker", "", { image: "", command: "x" }), /image is required/);
  assert.throws(() => buildRunDefinition("docker", "", { image: "alpine", command: "" }), /Command is required/);
  assert.deepEqual(buildRunDefinition("docker", "", { image: " alpine:latest ", command: " echo hi " }), {
    docker_image: "alpine:latest",
    command: "echo hi",
  });
  assert.deepEqual(
    buildRunDefinition("docker", "", {
      image: "nginx",
      command: "nginx -g 'daemon off;'",
      ports: "8080:80, 8443:443",
      volumes: "/a:/b\n/c:/d:ro",
      network: " host ",
    }),
    {
      docker_image: "nginx",
      command: "nginx -g 'daemon off;'",
      docker_ports: ["8080:80", "8443:443"],
      docker_volumes: ["/a:/b", "/c:/d:ro"],
      docker_network: "host",
    },
  );
  assert.deepEqual(buildRunDefinition("app", "web", {}), { name: "web" });
  assert.throws(() => buildRunDefinition("app", "", {}), /Select an application/);
});

test("restart behavior templates are not offered for on-demand runs", () => {
  assert.equal(isRunAppTemplate({ name: "web", behavior: { exit: "standby" } }), true);
  assert.equal(isRunAppTemplate({ name: "web", behavior: { exit: "restart" } }), false);
  assert.equal(isRunAppTemplate({ name: "task", behavior: { exit: "keepalive" } }), false);
  assert.equal(isRunAppTemplate({ name: "agent", system: true }), false);
  assert.equal(isRunAppTemplate({ name: "py-exec", owner_principal_id: "system:appmesh" }), false);
  assert.equal(isRunAppTemplate({ name: "web", owner_principal_id: "user-123" }), true);
});

test("run handles stay identical when a Vue component stores them reactively", () => {
  const token = createRunToken();
  const comp = reactive({ runToken: null });
  comp.runToken = token;
  assert.equal(comp.runToken, token);
});

test("run lifecycle keeps the SDK default and covers a longer timeout", () => {
  assert.equal(runLifecycleSeconds(300), 216000);
  assert.equal(runLifecycleSeconds(250000), 250060);
  assert.equal(runLifecycleSeconds(259140), 259200);
});

test("Docker spec lists ignore blank entries", () => {
  assert.deepEqual(splitDockerList(" 8080:80, ,9090:90\n"), ["8080:80", "9090:90"]);
  assert.deepEqual(splitDockerList(""), []);
});
