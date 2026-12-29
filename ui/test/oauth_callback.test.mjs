import assert from "node:assert/strict";
import test from "node:test";
import { AppMeshClient } from "appmesh";

const storage = new Map();
const sessionStorage = {
  getItem: (key) => (storage.has(key) ? storage.get(key) : null),
  setItem: (key, value) => storage.set(key, String(value)),
  removeItem: (key) => storage.delete(key),
};
Object.defineProperty(globalThis, "sessionStorage", { value: sessionStorage, configurable: true });

let assigned = [];
let replaced = [];
let posted = null;
const location = {
  origin: "https://entry.example",
  search: "",
  hash: "",
  assign: (url) => assigned.push(url),
  replace: (url) => replaced.push(url),
};
const windowStub = {
  location,
  history: { replaceState: () => {} },
  screenX: 0,
  screenY: 0,
  outerWidth: 1000,
  outerHeight: 800,
  open: () => null,
  close: () => {},
  opener: null,
};
globalThis.window = windowStub;

AppMeshClient.prototype.getAuthConfig = async () => ({
  issuer: "https://entry.example/auth",
  browser_entry: "https://entry.example/auth",
  scopes: ["openid", "profile", "email"],
});

const { completeAuthorizationLogin, startAuthorizationLogin } = await import(
  "../src/utils/oidc.js"
);

function encodeState(origin) {
  return globalThis.btoa(JSON.stringify({ o: origin, s: "nonce" }))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function reset({ origin = "https://entry.example", search = "" } = {}) {
  assigned = [];
  replaced = [];
  posted = null;
  storage.clear();
  location.origin = origin;
  location.search = search;
  location.hash = "";
  windowStub.open = () => null;
  windowStub.opener = null;
}

test("entry callback never redirects to an origin taken from the state parameter", async () => {
  reset({ search: `?code=abc&state=${encodeState("https://evil.example")}` });
  await assert.rejects(completeAuthorizationLogin(), /Login state mismatch/);
  assert.deepEqual(replaced, []);
});

test("popup callback on the browser entry still relays the code to the opener origin", async () => {
  const other = "https://other.example";
  const state = encodeState(other);
  reset({ search: `?code=abc&state=${state}` });
  windowStub.opener = { postMessage: (...args) => { posted = args; } };
  assert.equal(await completeAuthorizationLogin(), "relayed");
  assert.deepEqual(posted, [{ type: "appmesh-oauth", code: "abc", state }, other]);
});

test("cross-origin sign-in fails loudly when the popup is blocked", async () => {
  reset({ origin: "https://other.example" });
  await assert.rejects(
    startAuthorizationLogin({ popup: true }),
    /requires an enabled pop-up window/
  );
  assert.deepEqual(assigned, []);
});

test("same-origin sign-in still falls back to a full-page redirect when the popup is blocked", async () => {
  reset({ origin: "https://entry.example" });
  assert.equal(await startAuthorizationLogin({ popup: true }), "redirect");
  assert.equal(assigned.length, 1);
  assert.match(assigned[0], /^https:\/\/entry\.example\/auth\/auth\?/);
});

test("popup sign-in completes without navigating the opener window", async () => {
  reset({ origin: "https://other.example" });
  windowStub.open = () => ({});
  assert.equal(await startAuthorizationLogin({ popup: true }), "popup");
  assert.deepEqual(assigned, []);
});
