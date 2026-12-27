import { AppMeshClient } from "appmesh";
import { ElMessage, ElMessageBox } from "element-plus";
import { HttpStatus } from "./constants";
import { REQUEST_TIMEOUT_MS, getAccessToken, hasSession, refreshSession, ensureFreshToken } from "./oidc";
import { requestNonce } from "./requestNonce";
import { namespaceScopedOptions } from "./namespaceScope";
import { useTenancyStore } from "@/store/tenancy";
import { useUserStore } from "@/store/user";
import { useSettingsStore } from "@/store/settings";
import router from "@/router";

// The installed npm SDK has no namespace option; scope its legacy app requests
// by attaching the active namespace header here without touching the package.
function scopedOptions(path, options) {
  return namespaceScopedOptions(path, options, useTenancyStore().activeNamespace);
}

/** Vue-specific AppMeshClient with UI integration. */
export class VueAppMeshClient extends AppMeshClient {
  constructor(options = {}) {
    super(options.baseURL, options.sslConfig);
    // The pinned npm SDK predates the X-Nonce replay header; attach a fresh
    // nonce to every unsigned attempt (including the 401 retry). A signed
    // request already carries the nonce its signature covers.
    this._client.interceptors.request.use(config => {
      const headers = config.headers;
      const signed = headers && (typeof headers.get === "function"
        ? headers.get("X-Signature") !== undefined
        : Object.keys(headers).some(k => k.toLowerCase() === "x-signature" && headers[k] !== undefined));
      if (!signed) {
        if (headers && typeof headers.set === "function") headers.set("X-Nonce", requestNonce());
        else config.headers = { ...headers, "X-Nonce": requestNonce() };
      }
      return config;
    });
  }

  async _sseRequest(method, path, options = {}) {
    return super._sseRequest(method, path, scopedOptions(path, options));
  }

  /**
   * Single interception point for every API call:
   * 1. refresh a near-expiry token BEFORE the request goes out (no 401 at all);
   * 2. on a 401, silently refresh and retry once — the user only sees an error
   *    when the refresh fails or the fresh token is still rejected.
   */
  async _request(method, path, body = null, options = {}) {
    if (hasSession()) {
      const token = await ensureFreshToken();
      if (token) this.setBearerToken(token);
    }

    const requestOptions = scopedOptions(path, options);
    const send = () => super._request(method, path, body, requestOptions);

    try {
      return await send();
    } catch (error) {
      if (error?.statusCode !== HttpStatus.UNAUTHORIZED || !hasSession()) throw error;

      // Bearer rejected: one silent refresh + retry; report only if that fails.
      const token = await refreshSession();
      if (!token) this._sessionExpired(error);
      this.setBearerToken(token);

      try {
        return await send();
      } catch (retryError) {
        if (retryError?.statusCode === HttpStatus.UNAUTHORIZED) {
          this._sessionExpired(retryError);
        }
        throw retryError;
      }
    }
  }

  // Identity calls sit behind spinners the user cannot dismiss, so they get a tight
  // transport timeout; sync run, file transfer and long polls stay slow by design.
  async getCurrentPrincipal() {
    return super.getCurrentPrincipal({ config: { timeout: REQUEST_TIMEOUT_MS } });
  }

  async getEffectivePermissions() {
    return super.getEffectivePermissions({ config: { timeout: REQUEST_TIMEOUT_MS } });
  }

  _markToasted(error) {
    if (error && typeof error === "object" && Object.isExtensible(error)) {
      Object.defineProperty(error, "_toasted", { value: true, writable: true, configurable: true });
    }
  }

  /** Refresh failed or a fresh token was still rejected: the session is dead. */
  _sessionExpired(error) {
    ElMessage({
      message: "Session expired, please sign in again",
      type: "error",
      duration: 5000,
      grouping: true,
    });
    this._markToasted(error);
    forceRelogin();
    throw error;
  }

  onError(error) {
    if (error?.statusCode === HttpStatus.UNAUTHORIZED) {
      // 401 = bearer missing/expired. With a session, _request owns the silent
      // refresh + retry, so stay quiet here; without one, go to login.
      if (hasSession()) return error;
      forceRelogin();
    }
    // 403/503 keep the session: the token is valid, only the action is not allowed.
    if (error?.statusCode === HttpStatus.EXPECTATION_FAILED) {
      // 417 is the daemon's answer when the app behind a request no longer
      // exists — what an in-flight output poll gets once its run is deleted.
      // Every caller already reads that as "the run is over" and reports it in
      // place, so a toast here is pure noise.
      return error;
    }

    // Grouped toast: poll loops can fire the same error repeatedly.
    ElMessage({
      message: error?.message || "Unknown error occurred",
      type: "error",
      duration: 5000,
      grouping: true,
    });
    this._markToasted(error);

    return error;
  }
}

/** Drop the local session and go to login (loop-guarded). */
export function forceRelogin() {
  // A modal confirm teleports to <body> and survives the route change to
  // /login; a background expiry must not strand it there.
  ElMessageBox.close();
  useUserStore().logout().catch((err) => console.error("Logout error:", err));
  const currentPath = router.currentRoute.value.path;
  if (!currentPath.startsWith("/login")) {
    const redirectParam = encodeURIComponent(router.currentRoute.value.fullPath);
    router.push(`/login?redirect=${redirectParam}`);
  }
}

const INSTANCE_KEY = "__APP_MESH_CLIENT__";

/** Client with the current Dex bearer re-attached per call (refresh picked up without rebuild). */
export function getClient() {
  if (!window[INSTANCE_KEY]) {
    window[INSTANCE_KEY] = new VueAppMeshClient();
  }

  const client = window[INSTANCE_KEY];
  // Always resync from the store: a cleared setting must clear the client (login clears forwarding).
  client.forwardingHost = useSettingsStore().forwarding || null;

  const token = getAccessToken();
  if (token) {
    client.setBearerToken(token);
  } else {
    client.clearBearerToken();
  }

  return client;
}

/** Clear the client instance. */
export function clearClient() {
  window[INSTANCE_KEY] = null;
}

/** Task-payload token: the engine authenticates from `token` INSIDE the payload; same Dex bearer token. */
export function getWorkflowToken() {
  return ensureFreshToken();
}
