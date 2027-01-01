import axios from 'axios';
import { StaticAccessTokenProvider, RefreshTokenProvider } from './token_provider.js';
import {
  RequestSigner, canonicalQueryFromEncoded, serializeQueryPurePercent, isEmptyBodyExemptPath,
} from './request_signature.js';

async function randomNonceHex() {
  const bytes = new Uint8Array(16);
  const webCrypto = typeof globalThis !== 'undefined' ? globalThis.crypto : undefined;
  if (webCrypto && typeof webCrypto.getRandomValues === 'function') {
    webCrypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i += 1) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

let _https = null;
let _fs = null;
let _httpsReady = null;

const CONSTANTS = Object.freeze({
  HTTP_USER_AGENT_HEADER_NAME: "User-Agent",
  HTTP_USER_AGENT: "appmesh/javascript",
  DEFAULT_RUN_APP_TIMEOUT_SECONDS: "P2D",
  // A sync-run reply of this size is a full page; the server keeps that run
  // readable for SYNC_RUN_TRUNCATED_RETENTION_SECONDS so the client can page the rest.
  SYNC_RUN_OUTPUT_PAGE_BYTES: 5 * 1024 * 1024,
  SYNC_RUN_TRUNCATED_RETENTION_SECONDS: 600,
  HTTP_HEADER_KEY_AUTH: "Authorization",
  HTTP_HEADER_KEY_X_TARGET_HOST: "X-Target-Host",
  HTTP_HEADER_KEY_X_FILE_PATH: "X-File-Path",
  HTTP_HEADER_KEY_X_FILE_OVERWRITE: "X-File-Overwrite",
  HTTP_HEADER_KEY_X_FILE_MODE: "X-File-Mode",
  HTTP_HEADER_KEY_X_FILE_USER: "X-File-User",
  HTTP_HEADER_KEY_X_FILE_GROUP: "X-File-Group",
  HTTP_HEADER_KEY_X_OUTPUT_POSITION: "X-Output-Position",
  HTTP_HEADER_KEY_X_EXIT_CODE: "X-Exit-Code",
  HTTP_HEADER_KEY_X_OUTPUT_TRUNCATED: "X-Output-Truncated",
  HTTP_HEADER_KEY_X_APP_NAME: "X-App-Name",
  HTTP_HEADER_KEY_X_INPUT_CLOSE: "X-Input-Close",
  HTTP_HEADER_KEY_X_SUBSCRIPTION_ID: "X-Subscription-Id",
  HTTP_HEADER_KEY_X_NAMESPACE: "X-AppMesh-Namespace",
});

const ENV = Object.freeze({
  isNode: !(typeof window !== 'undefined' && window.document !== 'undefined')
});

// Same absolute-URL test as axios's helpers/isAbsoluteURL.js: "<scheme>://" or
// a protocol-relative "//" URL bypasses baseURL combination.
const _ABSOLUTE_URL_RE = /^([a-z][a-z\d+\-.]*:)?\/\//i;

/**
 * The encoded request path exactly as axios puts it on the wire: baseURL + url
 * are concatenated (a baseURL path prefix stays in the path), then the Node
 * adapter sends the parsed pathname. Signing this value (instead of the
 * caller-supplied raw url) makes the signed path the wire path: a space or
 * non-ASCII character is percent-encoded on the wire and in the signature
 * alike, and a baseURL path prefix is included.
 * @private
 */
function _wireRequestPath(baseURL, url) {
  const base = String(baseURL || '');
  const rel = String(url || '');
  let fullPath = rel;
  if (base && !_ABSOLUTE_URL_RE.test(rel)) {
    let end = base.length;
    while (end > 0 && base.charCodeAt(end - 1) === 47 ) end--;
    fullPath = rel ? base.slice(0, end) + '/' + rel.replace(/^\/+/, '') : base;
  }
  try {
    return new URL(fullPath).pathname;
  } catch (_) {
    try {
      // Path-only url (no baseURL, no scheme): axios supplies a synthetic base
      // for such URLs; mirror that so the pathname is still computed.
      return new URL(fullPath, 'http://localhost').pathname;
    } catch (_e) {
      return rel;
    }
  }
}

/**
 * Base error for all App Mesh client failures; carries `statusCode`,
 * `responseData` and a machine-readable `errorCode`.
 */
class AppMeshError extends Error {
  /**
   * Create AppMesh error
   * @param {string} message - Error message
   * @param {number|null} statusCode - HTTP status code
   * @param {any} responseData - Raw response data
   * @param {string|null} errorCode - Machine-readable error code
   */
  constructor(message, statusCode = null, responseData = null, errorCode = null) {
    super(message);
    this.name = 'AppMeshError';
    this.statusCode = statusCode;
    this.responseData = responseData;
    this.errorCode = errorCode;
    this.timestamp = new Date().toISOString();
  }
}

/**
 * App removed before its async-run exit was observed. Distinct from a process
 * exit code, which may legitimately be negative.
 */
class AppRemovedError extends AppMeshError {
  /** @param {string} message - Error message */
  constructor(message) {
    super(message, null, null, 'APP_REMOVED');
    this.name = 'AppRemovedError';
  }
}

/**
 * Transport disconnected while waiting for an async run, or the server
 * delivered an unparseable exit code.
 */
class TransportDisconnectedError extends AppMeshError {
  /** @param {string} message - Error message */
  constructor(message) {
    super(message, null, null, 'TRANSPORT_DISCONNECTED');
    this.name = 'TransportDisconnectedError';
  }
}

/** The server rejected a request, or a stream ended with reason 'error'. */
class AppMeshRequestError extends AppMeshError {
  /**
   * @param {string} message - Error message
   * @param {number|null} [statusCode=null] - HTTP status code
   */
  constructor(message, statusCode = null) {
    super(message, statusCode, null, 'REQUEST');
    this.name = 'AppMeshRequestError';
  }
}

/** A call or stream exceeded its overall timeout. */
class AppMeshTimeoutError extends AppMeshError {
  /** @param {string} message - Error message */
  constructor(message) {
    super(message, null, null, 'TIMEOUT');
    this.name = 'AppMeshTimeoutError';
  }
}

const defaultOutputHandler = (output, position) => {
  if (ENV.isNode) {
    process.stdout.write(output);
  } else {
    console.log(output);
  }
};

function parseDuration(duration) {
  if (typeof duration === "number") {
    return duration;
  }

  if (typeof duration !== 'string') {
    throw new Error("Invalid input type. Expected number or ISO 8601 duration string.");
  } else if (/^\d+$/.test(duration)) {
    return parseInt(duration, 10);
  }

  if (!duration.trim()) {
    throw new Error('Duration string cannot be empty');
  }

  if (!duration.startsWith('P')) {
    throw new Error('Invalid ISO8601 duration: must start with P');
  }

  const numbers = "\\d+";
  const fractionalNumbers = `${numbers}(?:[\\.,]${numbers})?`;
  const datePattern = `(${numbers}Y)?(${numbers}M)?(${numbers}W)?(${numbers}D)?`;
  const timePattern = `T(${fractionalNumbers}H)?(${fractionalNumbers}M)?(${fractionalNumbers}S)?`;
  const iso8601 = `P(?:${datePattern}(?:${timePattern})?)`;
  const objMap = ["years", "months", "weeks", "days", "hours", "minutes", "seconds"];

  const matches = duration.replace(/,/g, ".").match(new RegExp(iso8601));
  if (!matches) {
    throw new RangeError("invalid duration: " + duration);
  }

  const slicedMatches = matches.slice(1);

  if (slicedMatches.filter(v => v != null).length === 0) {
    throw new RangeError("invalid duration: " + duration);
  }

  if (slicedMatches.filter(v => /\./.test(v || "")).length > 1) {
    throw new RangeError("only the smallest unit can be fractional");
  }

  const durationObject = slicedMatches.reduce((prev, next, idx) => {
    prev[objMap[idx]] = parseFloat(next || "0") || 0;
    return prev;
  }, {});

  let seconds = 0;

  seconds += durationObject.years * 31536000;
  seconds += durationObject.months * 2592000;
  seconds += durationObject.weeks * 604800;
  seconds += durationObject.days * 86400;
  seconds += durationObject.hours * 3600;
  seconds += durationObject.minutes * 60;
  seconds += durationObject.seconds;

  return seconds;
}

function _toBytes(data) {
  if (typeof Buffer !== "undefined" && Buffer.isBuffer(data)) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  return new TextEncoder().encode(data == null ? "" : String(data));
}

function _concatBytes(chunks) {
  if (typeof Buffer !== "undefined") {
    return Buffer.concat(chunks.map(c => Buffer.isBuffer(c) ? c : Buffer.from(c.buffer, c.byteOffset, c.byteLength)));
  }
  let total = 0;
  for (const chunk of chunks) total += chunk.byteLength;
  const joined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return joined;
}

function _responseContentType(response) {
  return _getHeader(response.headers, "content-type") || (response.contentType == null ? undefined : response.contentType);
}

function _charsetOf(contentType) {
  const match = /charset\s*=\s*"?([\w!#$%&*+\-.^`|~]+)"?/i.exec(String(contentType || ""));
  return match ? match[1] : null;
}

function _decodeBytes(bytes, charset) {
  for (const label of [charset, "utf-8"]) {
    if (!label) continue;
    try {
      return new TextDecoder(label).decode(bytes);
    } catch (error) {  }
  }
  return new TextDecoder("utf-8").decode(bytes);
}

function _getHeader(headers, name) {
  if (!headers) return undefined;
  const lower = name.toLowerCase();
  const key = Object.keys(headers).find(k => k.toLowerCase() === lower);
  return key === undefined ? undefined : headers[key];
}

/**
 * Advance the output cursor from the X-Output-Position response header (authoritative for
 * docker apps); falls back to position + pageLength with a warning when missing or invalid.
 */
function _nextOutputPosition(response, position, pageLength) {
  const raw = _getHeader(response.headers, CONSTANTS.HTTP_HEADER_KEY_X_OUTPUT_POSITION);
  const header = raw === undefined || raw === null ? '' : String(raw).trim();
  if (/^[+-]?\d+$/.test(header)) {
    return parseInt(header, 10);
  }
  console.warn(header
    ? `Warning: Invalid ${CONSTANTS.HTTP_HEADER_KEY_X_OUTPUT_POSITION} '${header}', advancing by page length ${pageLength}`
    : `Warning: Missing ${CONSTANTS.HTTP_HEADER_KEY_X_OUTPUT_POSITION} header, advancing by page length ${pageLength}`);
  return position + pageLength;
}

function _transformResponseJson(data, headers, status) {
  if (typeof data !== "string" || data === "") {
    return data;
  }
  const contentType = String(_getHeader(headers, "content-type") || "").toLowerCase();
  // Parse strictly only when the server declared JSON; every other body stays a
  // string (task replies are octet-stream, stdout is text/plain — both may look like JSON).
  if (!contentType.includes("json")) {
    return data;
  }
  try {
    return JSON.parse(data);
  } catch (error) {
    throw new AppMeshError(`Response body is not valid JSON: ${error.message}`, status ?? null, data, "JSON_PARSE");
  }
}

async function _resolveUid(user) {
  const num = parseInt(user, 10);
  if (!isNaN(num) && String(num) === user.trim()) return num;
  try {
    const { spawnSync } = await import('child_process');
    const result = spawnSync('id', ['-u', user], { encoding: 'utf8', timeout: 3000 });
    if (result.status !== 0 || !result.stdout) return null;
    return parseInt(result.stdout.trim(), 10);
  } catch (_) {
    return null;
  }
}

async function _resolveGid(group) {
  const num = parseInt(group, 10);
  if (!isNaN(num) && String(num) === group.trim()) return num;
  const record = await _lookupGroup('name', group);
  return record ? record.gid : null;
}

async function _lookupGroup(key, value) {
  try {
    const { spawnSync } = await import('child_process');
    const result = spawnSync('getent', ['group', String(value)], { encoding: 'utf8', timeout: 3000 });
    if (result.status === 0 && result.stdout) {
      const parts = result.stdout.trim().split(':');
      const gid = parts.length >= 3 ? parseInt(parts[2], 10) : NaN;
      return parts[0] && !isNaN(gid) ? { name: parts[0], gid } : null;
    }
    const macResult = spawnSync('dscacheutil', ['-q', 'group', '-a', key, String(value)],
      { encoding: 'utf8', timeout: 3000 });
    if (macResult.status !== 0 || !macResult.stdout) return null;
    const lines = macResult.stdout.split('\n');
    const nameLine = lines.find(entry => entry.startsWith('name:'));
    const gidLine = lines.find(entry => entry.startsWith('gid:'));
    if (!nameLine || !gidLine) return null;
    const name = nameLine.slice('name:'.length).trim();
    const gid = parseInt(gidLine.slice('gid:'.length).trim(), 10);
    return name && !isNaN(gid) ? { name, gid } : null;
  } catch (_) {
    return null;
  }
}

async function _resolveUserName(uid) {
  try {
    const { spawnSync } = await import('child_process');
    const result = spawnSync('id', ['-un', String(uid)], { encoding: 'utf8', timeout: 3000 });
    if (result.status !== 0 || !result.stdout) return null;
    const name = result.stdout.trim();
    return name || null;
  } catch (_) {
    return null;
  }
}

async function _resolveGroupName(gid) {
  const record = await _lookupGroup('gid', gid);
  return record ? record.name : null;
}

const DEFAULT_CA_FILE = '/opt/appmesh/ssl/ca.pem';

function _isReplayableBody(data) {
  return data === undefined || data === null || typeof data === 'string' ||
    (typeof Buffer !== 'undefined' && Buffer.isBuffer(data));
}

function _extractBearerToken(headers) {
  if (!headers) return null;
  const value = typeof headers.get === 'function'
    ? headers.get(CONSTANTS.HTTP_HEADER_KEY_AUTH)
    : (headers[CONSTANTS.HTTP_HEADER_KEY_AUTH] || headers.authorization);
  return (typeof value === 'string' && value.startsWith('Bearer ')) ? value.slice('Bearer '.length) : null;
}

function _loadPem(value, fsMod = _fs) {
  return (typeof value === 'string' && !value.includes('-----BEGIN')) ? fsMod.readFileSync(value) : value;
}

function _resolveDefaultCAFile(fsMod = _fs, env, platform) {
  const procEnv = env !== undefined
    ? env
    : (typeof process !== 'undefined' && process && process.env ? process.env : {});
  const plat = platform !== undefined
    ? platform
    : (typeof process !== 'undefined' && process ? process.platform : '');

  const envCA = typeof procEnv.APPMESH_CA === 'string' ? procEnv.APPMESH_CA.trim() : '';
  if (envCA) return envCA;

  const joinRel = (base, rel) => base.replace(/[\\/]+$/, '') + '/' + rel;
  const candidates = [];
  const workDir = typeof procEnv.APPMESH_WORK_DIR === 'string' ? procEnv.APPMESH_WORK_DIR.trim() : '';
  if (workDir) candidates.push(joinRel(workDir, 'ssl/ca.pem'));
  const homeDir = typeof procEnv.APPMESH_HOME === 'string' ? procEnv.APPMESH_HOME.trim() : '';
  if (homeDir) {
    candidates.push(joinRel(homeDir, 'work/ssl/ca.pem'));
    candidates.push(joinRel(homeDir, 'ssl/ca.pem'));
  }
  if (plat === 'win32') {
    candidates.push('c:/local/appmesh/work/ssl/ca.pem', 'c:/local/appmesh/ssl/ca.pem');
  } else {
    candidates.push('/opt/appmesh/work/ssl/ca.pem', '/opt/appmesh/ssl/ca.pem');
  }

  for (const p of candidates) {
    if (fsMod && fsMod.existsSync(p)) return p;
  }
  return null;
}

function _resolveSslOptions(sslConfig, fsMod = _fs) {
  if (sslConfig === false) return { rejectUnauthorized: false };
  if (!sslConfig) {
    const caFile = _resolveDefaultCAFile(fsMod);
    return caFile
      ? { ca: fsMod.readFileSync(caFile), rejectUnauthorized: true }
      : { rejectUnauthorized: true };
  }
  const opts = { ...sslConfig };
  for (const k of ['ca', 'cert', 'key']) if (opts[k]) opts[k] = _loadPem(opts[k], fsMod);
  if (typeof opts.rejectUnauthorized !== 'boolean') opts.rejectUnauthorized = true;
  return opts;
}

/** Terminal marker of a stream: the async generator's return value. */
class StreamEnd {
  /**
   * @param {string} reason - exit | removed | timeout | eof | final | disconnected | error | closed
   * @param {Object} [fields] - Fields carried by the terminal `end` frame
   * @param {number|null} [fields.exitCode] - Process exit code when reason is 'exit'
   * @param {number|null} [fields.position] - Output streams: final stdout byte cursor
   * @param {number|null} [fields.httpStatus] - Task streams: HTTP status carried by an error end frame
   * @param {string|null} [fields.message] - Task streams: error message
   * @param {string|null} [fields.result] - Task streams: the final result payload
   */
  constructor(reason, fields = {}) {
    /** @type {string} One of the constructor's reason values; 'closed' = peer cut the stream */
    this.reason = reason;
    /** @type {number|null} Process exit code when reason is 'exit' */
    this.exitCode = fields.exitCode ?? null;
    /** @type {number|null} Output streams: final stdout byte cursor */
    this.position = fields.position ?? null;
    /** @type {number|null} Task streams: HTTP status carried by an error end frame (wire field ``status``) */
    this.httpStatus = fields.httpStatus ?? null;
    /** @type {string|null} Task streams: error message */
    this.message = fields.message ?? null;
    /** @type {string|null} Task streams: the final result payload (the same string runTask would return) */
    this.result = fields.result ?? null;
  }
}

async function* _iterSseEvents(body) {
  const decoder = new TextDecoder('utf-8');
  let pending = '';
  let eventName = 'message';
  let dataLines = [];
  for await (const chunk of body) {
    pending += typeof chunk === 'string' ? chunk : decoder.decode(chunk, { stream: true });
    let newline;
    while ((newline = pending.indexOf('\n')) >= 0) {
      const line = pending.slice(0, newline).replace(/\r$/, '');
      pending = pending.slice(newline + 1);
      if (line === '') {
        if (eventName !== 'message' || dataLines.length > 0) {
          const data = dataLines.join('\n');
          let payload = {};
          if (data) {
            try {
              payload = JSON.parse(data);
            } catch (error) {
              throw new AppMeshError(`malformed SSE frame (${eventName}): ${error.message}`);
            }
          }
          yield [eventName, payload];
        }
        eventName = 'message';
        dataLines = [];
      } else if (line.startsWith(':')) {
      } else if (line.startsWith('event:')) {
        eventName = line.slice('event:'.length).trim();
      } else if (line.startsWith('data:')) {
        dataLines.push(line.slice('data:'.length).trimStart());
      }
    }
  }
}

function _endFromPayload(payload, extra = {}) {
  return new StreamEnd(String(payload.reason ?? 'closed'), {
    exitCode: payload.exit_code,
    position: payload.position,
    httpStatus: payload.status,
    message: payload.message,
    ...extra
  });
}

function _raiseOnErrorEnd(end) {
  if (end.reason === 'error') {
    throw new AppMeshRequestError(end.message || 'stream failed with an error', end.httpStatus ?? null);
  }
  if (end.reason === 'timeout') {
    throw new AppMeshTimeoutError(end.message || 'stream timed out');
  }
  if (!['exit', 'removed', 'eof', 'final', 'disconnected', 'closed'].includes(end.reason)) {
    throw new AppMeshError(`stream ended with unknown reason: ${end.reason}`);
  }
}

/**
 * AppMesh REST Service client
 */
class AppMeshClient {
  /**
   * Initialize AppMesh client
   * @param {string} baseURL - Service URL
   * @param {Object|false|null} [sslConfig] - SSL tri-state: `null`/`undefined` (default) verifies
   *   against the App Mesh default CA (/opt/appmesh/ssl/ca.pem) if installed, else the system CAs;
   *   `false` disables verification; an object supplies custom `ca`/`cert`/`key` (Buffer, inline
   *   PEM, or file path — a missing path is a hard error).
   * @param {Object} [tokenProvider] - Optional duck-typed token provider
   *   (`{ async getAccessToken(), canRefresh(), async refreshAccessToken(rejectedToken), clear() }`,
   *   see token_provider.js). When it can refresh, a request rejected with HTTP 401 is retried
   *   once with the refreshed token.
   * @example
   * const sslConfig = {
   *   cert: fs.readFileSync("client.pem"),
   *   key: fs.readFileSync("client-key.pem"),
   *   ca: fs.readFileSync("ca.pem"),
   *   rejectUnauthorized: true
   * };
   */
  constructor(baseURL = ENV.isNode ? 'https://127.0.0.1:6060' : window.location.origin,
    sslConfig = null, tokenProvider = null, options = {}) {
    this.baseURL = baseURL;

    this.namespace = null;
    if (typeof options === 'string') {
      this.setNamespace(options);
    } else if (options && typeof options === 'object') {
      this.setNamespace(options.namespace);
    }
    this._plainTransport = Boolean(options && typeof options === 'object' && options.plainTransport === true);

    this.forwardingHost = null;

    this._requestSigner = null;

    this._tokenProvider = null;
    if (tokenProvider) {
      this.setTokenProvider(tokenProvider);
    }

    const axiosConfig = {
      baseURL,
      timeout: 300000,
      validateStatus: status => true,
      // Strict JSON handling: malformed JSON bodies raise a typed error
      // instead of axios's default silent fallback to the raw string
      transformResponse: [_transformResponseJson]
    };

    this._sslConfig = sslConfig;
    this._client = axios.create(axiosConfig);

    if (ENV.isNode && !_httpsReady) {
      _httpsReady = Promise.all([import('https'), import('fs')]).then(([h, f]) => {
        _https = h.default || h;
        _fs = f.default || f;
      }).catch(() => {  });
    }

    this._client.interceptors.request.use(
      async config => {
        const common = await this._commonHeaders();
        if (_getHeader(config.headers, CONSTANTS.HTTP_HEADER_KEY_X_NAMESPACE) !== undefined) {
          delete common[CONSTANTS.HTTP_HEADER_KEY_X_NAMESPACE];
        }
        // Fresh per-request nonce for server-side replay protection (on by
        // default), retries included. A signed request already carries the nonce it signed.
        if (_getHeader(config.headers, 'X-Signature') === undefined) {
          common['X-Nonce'] = await randomNonceHex();
        }
        config.headers = { ...config.headers, ...common };
        return config;
      },
      error => {
        const err = new AppMeshError('Request configuration error: ' + (error.message || 'Unknown error'))
        return Promise.reject(err);
      }
    );

    this._client.interceptors.response.use(response => this._handleUnauthorizedRetry(response), error => {
        if (error instanceof AppMeshError) {
          return Promise.reject(error);
        }
        const err = new AppMeshError('Request failed: ' + (error.message || 'Unknown error'),
          error.response?.status ?? null, error.response?.data ?? null);
        err.cause = error;
        return Promise.reject(err);
      }
    );
  }

  /**
   * Attach a refresh-capable token provider. The provider is duck-typed: it must
   * implement `async getAccessToken()`; `canRefresh()`, `async refreshAccessToken(rejectedToken)`
   * and `clear()` follow the contract in token_provider.js.
   * @param {Object} provider - Token provider
   */
  setTokenProvider(provider) {
    if (!provider || typeof provider.getAccessToken !== 'function') {
      throw new TypeError('tokenProvider must implement async getAccessToken()');
    }
    this._tokenProvider = provider;
  }

  /**
   * Set the default namespace sent as X-AppMesh-Namespace on requests.
   * Null or an empty string removes the header.
   * @param {string|null} namespace - Default namespace
   */
  setNamespace(namespace) {
    this.namespace = namespace === null || namespace === undefined || namespace === ''
      ? null
      : String(namespace);
    return this;
  }

  /** Attach a caller-owned, non-refreshing access token in memory. */
  setBearerToken(token) {
    if (token === null || token === undefined) {
      this.clearBearerToken();
      return;
    }
    this.setTokenProvider(new StaticAccessTokenProvider(token));
  }

  /** Remove the locally attached bearer without contacting Engine or the authentication service. */
  clearBearerToken() {
    const provider = this._tokenProvider;
    if (provider && typeof provider.clear === 'function') {
      provider.clear();
    }
    this._tokenProvider = null;
  }

  /**
   * Enable HMAC request signing on every subsequent request (opt-in) with a
   * per-principal API key (`POST /appmesh/security/apikeys`). Each request then
   * carries the `X-Request-Key`, `X-Timestamp`, `X-Nonce` and `X-Signature`
   * headers (Node.js only). The signature is an integrity layer on top of the
   * bearer, not a replacement for it. The secret is kept in memory only and
   * never logged.
   * @param {string} keyId - API key id
   * @param {string} secret - API key secret
   */
  enableRequestSignature(keyId, secret) {
    this._requestSigner = new RequestSigner(keyId, secret);
  }

  /** Disable request signing; subsequent requests carry no signature headers. */
  disableRequestSignature() {
    this._requestSigner = null;
  }

  /** Whether `enableRequestSignature` is currently active on this client. */
  isRequestSignatureEnabled() {
    return this._requestSigner !== null;
  }

  /**
   * Attach the four signature headers to a prepared axios request config.
   * The path is signed exactly as axios puts it on the wire (`_wireRequestPath`:
   * percent-encoded, baseURL path prefix included) and the canonical query is
   * derived from the exact wire query: signing forces a pure percent-encoded
   * params serialization so the server's %-only decode yields exactly the
   * signed values. The body is serialized the way axios will put it on the
   * wire. The streamed file endpoints sign the empty-string hash (the WSS
   * data-channel "/ws" routes sign the stripped route, canonicalSigningPath).
   * @private
   */
  async _applyRequestSignature(config) {
    const signer = this._requestSigner;
    if (!signer || !config) return;

    // Sign the wire path, not the caller's raw url: axios re-quotes the path
    // (space → %20) and keeps the baseURL path prefix, so the raw url would
    // verify against a different string than the one sent.
    const path = _wireRequestPath(config.baseURL || this._client.defaults.baseURL || this.baseURL, config.url);
    let canonicalQuery = '';
    if (config.params && typeof config.params === 'object' && Object.keys(config.params).length > 0) {
      config.paramsSerializer = serializeQueryPurePercent;
      canonicalQuery = canonicalQueryFromEncoded(serializeQueryPurePercent(config.params));
    }

    const contentType = this._headerValue(config.headers, 'content-type');
    const bodyBytes = isEmptyBodyExemptPath(path)
      ? Buffer.alloc(0)
      : this._wireBodyBytes(config.data, contentType);

    const method = String(config.method || 'get').toUpperCase();
    const headers = {};
    await signer.attach(headers, method, path, canonicalQuery, bodyBytes);
    for (const [name, value] of Object.entries(headers)) {
      if (config.headers && typeof config.headers.set === 'function') {
        config.headers.set(name, value);
      } else {
        config.headers = { ...config.headers, [name]: value };
      }
    }
  }

  _headerValue(headers, name) {
    if (!headers) return undefined;
    if (typeof headers.get === 'function') return headers.get(name);
    const key = Object.keys(headers).find(k => k.toLowerCase() === name.toLowerCase());
    return key === undefined ? undefined : headers[key];
  }

  _wireBodyBytes(data, contentType) {
    if (data === null || data === undefined) {
      return Buffer.alloc(0);
    }
    if (typeof data === 'string') {
      if (String(contentType || '').toLowerCase().includes('application/json')) {
        // axios trims a JSON-parseable string body and re-encodes a non-JSON one.
        try {
          JSON.parse(data);
          return Buffer.from(data.trim(), 'utf8');
        } catch (error) {
          if (error.name !== 'SyntaxError') throw error;
          return Buffer.from(JSON.stringify(data), 'utf8');
        }
      }
      return Buffer.from(data, 'utf8');
    }
    if (Buffer.isBuffer(data) || data instanceof Uint8Array || data instanceof ArrayBuffer) {
      return Buffer.from(data);
    }
    if (typeof data === 'object') {
      return Buffer.from(JSON.stringify(data), 'utf8');
    }
    throw new AppMeshError(
      'cannot sign a streaming request body; only the /appmesh/files endpoints accept unbound bodies');
  }

  /** Return the current in-memory access token from the attached provider. */
  async _getAccessToken() {
    return this._tokenProvider ? await this._tokenProvider.getAccessToken() : null;
  }

  async _handleUnauthorizedRetry(response) {
    const config = response.config || {};
    const provider = this._tokenProvider;
    if (response.status !== 401 || config.__appmeshRetried || !provider) {
      return response;
    }
    const canRefresh = typeof provider.canRefresh === 'function' ? await provider.canRefresh() : !!provider.canRefresh;
    if (!canRefresh || typeof provider.refreshAccessToken !== 'function' || !_isReplayableBody(config.data)) {
      return response;
    }
    // A signed request's 401 is terminal unless the challenge blames the bearer
    // (WWW-Authenticate: invalid_token) — refresh tokens are single-use.
    if (this._requestSigner) {
      const headers = response.headers || {};
      const challenge = typeof headers.get === 'function'
        ? headers.get('WWW-Authenticate')
        : (headers['WWW-Authenticate'] || headers['www-authenticate']);
      if (!challenge || !challenge.includes('invalid_token')) {
        return response;
      }
    }

    const rejectedToken = _extractBearerToken(config.headers) ?? (await this._getAccessToken());
    const newToken = await provider.refreshAccessToken(rejectedToken);
    if (typeof newToken !== 'string' || !newToken.trim()) {
      return response;
    }

    config.__appmeshRetried = true;
    const authorization = `Bearer ${newToken.trim()}`;
    if (config.headers && typeof config.headers.set === 'function') {
      config.headers.set(CONSTANTS.HTTP_HEADER_KEY_AUTH, authorization);
    } else {
      config.headers = { ...config.headers, [CONSTANTS.HTTP_HEADER_KEY_AUTH]: authorization };
    }
    // The retry is a new request: fresh signature, since a replayed nonce is
    // rejected by the server's replay protection.
    if (this._requestSigner) {
      await this._applyRequestSignature(config);
    }
    return this._client(config);
  }

  /**
   * Return Engine's public OAuth/OIDC configuration.
   * @param {Object} [options] - Request options forwarded to the transport (e.g. { config: { timeout } })
   */
  async getAuthConfig(options = {}) {
    return (await this._request("get", "/appmesh/auth/config", null, options)).data;
  }

  /**
   * Return the verified principal represented by the current bearer.
   * @param {Object} [options] - Request options forwarded to the transport (e.g. { config: { timeout } })
   */
  async getCurrentPrincipal(options = {}) {
    return (await this._request("get", "/appmesh/principals/self", null, options)).data;
  }

  /**
   * Get all applications info
   * @returns {Object} All apps info
   */
  async listApps() {
    const response = await this._request("get", "/appmesh/apps");
    return response.data;
  }

  /**
   * Get app information
   * @param {string} name - App name
   * @returns {Object} App config
   */
  async getApp(name) {
    const response = await this._request("get", `/appmesh/apps/${name}`);
    return response.data;
  }

  /**
   * Check app health status
   * @param {string} name - App name
   * @returns {boolean} True if healthy; false only when the server's health verdict says unhealthy
   * @throws {AppMeshError} On auth/missing-app/server errors (non-200) or network/transport failure
   */
  async checkAppHealth(name) {
    const response = await this._request("get", `/appmesh/apps/${name}/health`);
    return parseInt(response.data, 10) === 0;
  }

  /**
   * Add or update an application.
   * @param {string} name - App name
   * @param {Object} appJson - App configuration; see the App schema in openapi.yaml for all fields
   * @returns {Promise<Object>} Registered app
   * @example
   * const appConfig = {
   *   name: "ping",
   *   command: "ping github.com -w 3",
   *   shell: false,
   *   session_login: false,
   *   description: "",
   *   metadata: "",
   *   stdin: "none",         // "pipe" keeps the server-side write end open so sendInput() can drive the process
   *   working_dir: "",
   *   enabled: 1,
   *   docker_image: "",
   *   docker_ports: [],       // docker run -p spelling: "[hostIp:]hostPort:containerPort[/protocol]"
   *   docker_volumes: [],     // docker run -v spelling
   *   docker_network: null,   // host, bridge, none or a network name
   *   stdout_backup_count: 3,
   *   start_time: "",
   *   end_time: "",
   *   interval: null,
   *   cron_schedule: null,
   *   daily_limitation: { daily_start: "", daily_end: "" },
   *   stop_grace_period: null,
   *   health_check_cmd: null,
   *   depends_on: [],
   *   permission: null,
   *   env: {},
   *   secret_env: {},
   *   pid: null,
   *   resource_limit: { cpu_shares: 1024, cpu: 1.5, memory_mb: 512, memory_virt_mb: 512 }, // cpu = fractional cores; omit unset limits — the server treats explicit null/0 as "specified"
   *   behavior: { exit: "standby", exit_code_actions: { "0": "keepalive" } }
   * };
   * await client.registerApp("ping", appConfig);
   */
  async registerApp(name, appJson) {
    // The server requires the name in the body as well as the path; inject it
    // so a config without a name field (as in the example above) still registers.
    const response = await this._request("put", `/appmesh/apps/${name}`, { ...appJson, name });
    return response.data;
  }

  /**
   * Delete application
   * @param {string} name - App name
   * @returns {Promise<boolean>} Success status
   */
  async deleteApp(name) {
    try {
      const response = await this._request("delete", `/appmesh/apps/${name}`);
      return response.status === 200;
    } catch (error) {
      if (error.statusCode === 404) return false;
      throw error;
    }
  }

  /**
   * Enable application
   * @param {string} name - App name
   * @returns {Promise<boolean>} true on success; failures throw AppMeshError
   */
  async enableApp(name) {
    await this._request("post", `/appmesh/apps/${name}/enable`);
    return true;
  }

  /**
   * Disable application
   * @param {string} name - App name
   * @returns {Promise<boolean>} true on success; failures throw AppMeshError
   */
  async disableApp(name) {
    await this._request("post", `/appmesh/apps/${name}/disable`);
    return true;
  }

  /**
   * Get incremental stdout/stderr for a running or completed process.
   * @param {string} app_name - App name
   * @param {number} [stdout_position=0] - Output cursor; use the previous `AppOutput.outPosition`
   * value to continue reading
   * @param {number} [stdout_index=0] - History slot; `0` targets the current process
   * @param {number} [maxSize=10240] - Max output size in bytes (wire query ``stdout_maxsize``)
   * @param {string} [process_uuid=""] - Process UUID
   * @param {number} [timeout=0] - Server long-poll timeout in seconds
   * @returns {Promise<AppOutput>} Output body, next cursor, and exit code when available
   */
  async getAppOutput(app_name, stdout_position = 0, stdout_index = 0, maxSize = 10240,
    process_uuid = "", timeout = 0) {
    const params = {
      stdout_position: stdout_position.toString(),
      stdout_index: stdout_index.toString(),
      stdout_maxsize: maxSize.toString(),
      process_uuid: process_uuid,
      timeout: parseDuration(timeout).toString()
    };

    const response = await this._request("get", `/appmesh/apps/${app_name}/output`, null, { params });
    // axios lowercases header names; the TCP transport keeps the server's exact case
    const outPositionHeader = _getHeader(response.headers, CONSTANTS.HTTP_HEADER_KEY_X_OUTPUT_POSITION);
    const exitCodeHeader = _getHeader(response.headers, CONSTANTS.HTTP_HEADER_KEY_X_EXIT_CODE);
    const outPosition = outPositionHeader ? parseInt(outPositionHeader, 10) : null;
    const exitCode = exitCodeHeader ? parseInt(exitCodeHeader, 10) : null;
    return new AppOutput(response.status, response.data, outPosition, exitCode);
  }

  /**
   * Run an app synchronously and stream the returned stdout body to `stdoutHandler`.
   *
   * A reply is at most one page (SYNC_RUN_OUTPUT_PAGE_BYTES). A full page is followed by
   * the rest, read from the output endpoint: `stdoutHandler` gets the complete output once.
   * @param {Object} app - App configuration
   * @param {Function} [stdoutHandler=defaultOutputHandler] - Stdout handler callback(data, position)
   * @param {number|string} [maxTime] - Max runtime
   * @param {number|string|null} [lifecycle=null] - Retention window for the temporary run app;
   * ≤0 omits the query parameter (server default exit-grace retention); the daemon clamps a
   * lifecycle smaller than `maxTime` upward
   * @param {number|null} [maxOutputBytes=null] - Ceiling on the total output in bytes
   * (`null`: unlimited). Exceeding it rejects; the run instance is then left in place.
   * @returns {Promise<number|null>} Exit code parsed from `X-Exit-Code`, or `null` when absent
   * @throws {AppMeshRequestError} The output exceeds `maxOutputBytes`.
   */
  async runApp(app, stdoutHandler = defaultOutputHandler, maxTime = CONSTANTS.DEFAULT_RUN_APP_TIMEOUT_SECONDS,
    lifecycle = null, maxOutputBytes = null) {
    const params = {
      timeout: parseDuration(maxTime),
      // Blocking variant of the shared run endpoint: without it the server answers
      // immediately with the process uuid (runAppNowait).
      sync: 1
    };
    const lifecycleSeconds = lifecycle !== null && lifecycle !== undefined ? parseDuration(lifecycle) : 0;
    if (lifecycleSeconds > 0) {
      params.lifecycle = lifecycleSeconds;
    }

    const response = await this._request("post", "/appmesh/apps/run", app, {
      params, config: { responseType: "arraybuffer" }
    });
    let exitCode = null;

    if (response.status === 200) {
      // axios lowercases header names; the TCP transport keeps the server's exact case
      const exitCodeHeader = _getHeader(response.headers, CONSTANTS.HTTP_HEADER_KEY_X_EXIT_CODE);
      if (exitCodeHeader) {
        exitCode = parseInt(exitCodeHeader, 10);
      }
      // A full page keeps the run instance alive for the client to page the rest;
      // a server that sends neither header means the reply is the whole output.
      const runName = _getHeader(response.headers, CONSTANTS.HTTP_HEADER_KEY_X_APP_NAME);
      const truncated = _getHeader(response.headers, CONSTANTS.HTTP_HEADER_KEY_X_OUTPUT_TRUNCATED);
      if (runName && String(truncated) === "1") {
        const positionHeader = _getHeader(response.headers, CONSTANTS.HTTP_HEADER_KEY_X_OUTPUT_POSITION);
        const output = await this._readTruncatedRunOutput(response, runName, maxOutputBytes,
          positionHeader ? parseInt(positionHeader, 10) : NaN);
        if (stdoutHandler) {
          stdoutHandler(output, 0);
        }
        return exitCode;
      }
    }

    const bytes = _toBytes(response.data);
    if (maxOutputBytes !== null && maxOutputBytes !== undefined && bytes.byteLength > maxOutputBytes) {
      throw new AppMeshRequestError(
        `run output exceeds maxOutputBytes=${maxOutputBytes} (${bytes.byteLength} bytes)`,
        response.status
      );
    }

    if (stdoutHandler) {
      stdoutHandler(_decodeBytes(bytes, _charsetOf(_responseContentType(response))), 0);
    }

    return exitCode;
  }

  async _readTruncatedRunOutput(first, runName, maxOutputBytes, position) {
    const chunks = [_toBytes(first.data)];
    if (!Number.isFinite(position)) {
      position = chunks[0].byteLength;
    }
    const exceeds = () => {
      const total = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
      if (maxOutputBytes !== null && maxOutputBytes !== undefined && total > maxOutputBytes) {
        throw new AppMeshRequestError(
          `run output exceeds maxOutputBytes=${maxOutputBytes}; the rest stays readable on application ` +
          `'${runName}' for ${CONSTANTS.SYNC_RUN_TRUNCATED_RETENTION_SECONDS} seconds`,
          first.status);
      }
    };
    exceeds();
    let complete = false;
    try {
      while (true) {
        const page = await this._request("get", `/appmesh/apps/${runName}/output`, null, {
          params: { stdout_position: String(position) }, config: { responseType: "arraybuffer" }
        });
        const bytes = _toBytes(page.data);
        chunks.push(bytes);
        position = _nextOutputPosition(page, position, bytes.byteLength);
        exceeds();
        if (bytes.byteLength === 0) {
          // Empty body is the end-of-output marker; a short page can be a legal
          // UTF-8 boundary fallback and is not the end.
          complete = true;
          break;
        }
      }
    } finally {
      // Best effort: the server removes the run when the retention ends.
      if (complete) {
        try {
          await this.deleteApp(runName);
        } catch (error) {
          console.warn(`Warning: Failed to remove sync run application '${runName}':`, error.message);
        }
      }
    }
    return _decodeBytes(_concatBytes(chunks), _charsetOf(_responseContentType(first)));
  }

  /**
   * Run an app asynchronously and return a handle for later polling.
   * @param {Object} app - App config
   * @param {string|number} [maxTime] - Max runtime
   * @param {string|number|null} [lifecycle=null] - Retention window for the temporary run app;
   * ≤0 omits the query parameter (server default exit-grace retention); the daemon clamps a
   * lifecycle smaller than `maxTime` upward
   * @returns {AppRun} Running app handle that also snapshots the current forwarding host
   */
  async runAppNowait(app, maxTime = CONSTANTS.DEFAULT_RUN_APP_TIMEOUT_SECONDS, lifecycle = null) {
    const params = {
      timeout: parseDuration(maxTime)
    };
    const lifecycleSeconds = lifecycle !== null && lifecycle !== undefined ? parseDuration(lifecycle) : 0;
    if (lifecycleSeconds > 0) {
      params.lifecycle = lifecycleSeconds;
    }

    const response = await this._request("post", "/appmesh/apps/run", app, { params });
    return new AppRun(this, response.data.name, response.data.process_uuid);
  }

  /**
   * Wait for an async app to complete, optionally streaming incremental output.
   * @param {AppRun} run - AppRun object
   * @param {Function} [stdoutHandler=defaultOutputHandler] - Stdout handler callback(data, position)
   * @param {number} [timeout=0] - Max wait time
   * @returns {Promise<number|null>} Exit code, or `null` only on timeout. Polling continues
   * past the exit code until the daemon's empty end-of-output page, then the temporary run
   * app is deleted and the exit code returned.
   * @throws {AppMeshError} If polling the app output fails; the error carries the HTTP
   * status and error body and never reaches `stdoutHandler`.
   */
  async waitForRun(run, stdoutHandler = defaultOutputHandler, timeout = 0) {
    if (run) {
      let lastOutputPosition = 0;
      const start = new Date();
      const interval = 1;

      while (run.procUid.length > 0) {
        const appOut = await this.getAppOutput(run.appName, lastOutputPosition, 0, 20480, run.procUid, interval);
        if (appOut.output && stdoutHandler) {
          stdoutHandler(appOut.output, lastOutputPosition);
        }

        if (appOut.outPosition !== null) {
          lastOutputPosition = appOut.outPosition;
        }

        if (appOut.exitCode !== null && !appOut.output) {
          // Exit code seen and the page drained: the daemon has no more output.
          await this.deleteApp(run.appName);
          return appOut.exitCode;
        }

        if (timeout > 0 && (new Date() - start) / 1000 > timeout) {
          break;
        }
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
    }
    return null;
  }

  /**
   * Send task to running application
   * @param {string} appName - App name
   * @param {string} payload - Payload to deliver to the application
   * @param {number} [timeout=300] - Timeout in seconds
   * @returns {Promise<string>} Response from app
   */
  async runTask(appName, payload, timeout = 300) {
    if (timeout <= 0) {
      timeout = 300;
    }
    const response = await this._request("post", `/appmesh/apps/${appName}/task`, payload, {
      params: { timeout: timeout.toString() }
    });
    return response.data;
  }

  /**
   * Cancel running task
   * @param {string} appName - App name
   * @returns {Promise<boolean>} true on success; failures throw AppMeshError
   */
  async cancelTask(appName) {
    await this._request("delete", `/appmesh/apps/${appName}/task`);
    return true;
  }

  /**
   * Stream an application's stdout incrementally over server-sent events.
   *
   * Replays from `stdoutPosition`, then (with `follow`) yields new output until exit,
   * removal or `timeout`. The server de-duplicates the replay/live boundary.
   *
   * @param {string} appName - Name of the target application
   * @param {Object} [opts={}] - Stream options
   * @param {number} [opts.stdoutPosition=0] - Byte cursor to start from (0 replays from the beginning)
   * @param {string} [opts.processUuid=''] - Pin the stream to one run; empty follows the current run
   * @param {boolean} [opts.follow=true] - `false` replays to the current end of output and stops
   * @param {number} [opts.timeout=3600] - Overall stream lifetime cap in seconds (server-side)
   * @returns {AsyncGenerator<string>} Yields each stdout chunk; the return value (final
   *   `next()` result, `{ done: true, value }`) is the terminal {@link StreamEnd} with
   *   `exitCode`/`position` filled on a natural exit
   * @throws {AppMeshRequestError} The stream ended with an error
   */
  async *followOutput(appName, opts = {}) {
    const { stdoutPosition = 0, processUuid = '', follow = true, timeout = 3600 } = opts;
    const params = {
      stdout_position: String(stdoutPosition),
      follow: follow ? "true" : "false",
      timeout: String(timeout)
    };
    if (processUuid) {
      params.process_uuid = processUuid;
    }
    const response = await this._sseRequest("get", `/appmesh/apps/${appName}/output/stream`, { params });
    let end = null;
    try {
      for await (const [event, payload] of _iterSseEvents(response.data)) {
        if (event === "stdout") {
          yield String(payload.output ?? "");
        } else if (event === "end") {
          end = _endFromPayload(payload);
          break;
        }
      }
    } catch (error) {
      throw this.onError(error);
    } finally {
      response.data?.destroy?.();
    }
    if (end === null) {
      end = new StreamEnd("closed");
    }
    _raiseOnErrorEnd(end);
    return end;
  }

  /**
   * Streaming task RPC: send an invocation and yield incremental results as they arrive.
   *
   * The runTask() counterpart for continuous-output services (LLM agents): the worker
   * pushes partial results (`worker.sendTaskPartial`) before its final reply, in order.
   *
   * @param {string} appName - Name of the target application
   * @param {string} payload - Payload to deliver to the application (same contract as runTask)
   * @param {Object} [opts={}] - Stream options
   * @param {number} [opts.timeout=300] - Maximum seconds for the whole call; the stream ends
   *   with `StreamEnd(reason='timeout')` (raised as AppMeshTimeoutError) when exceeded
   * @returns {AsyncGenerator<string>} Yields each partial; the return value is an {@link StreamEnd}
   *   whose `result` carries the final payload (what runTask would return)
   * @throws {AppMeshTimeoutError} The task did not finish within `timeout`
   * @throws {AppMeshRequestError} The stream ended with an error
   */
  async *runTaskStream(appName, payload, opts = {}) {
    const { timeout = 300 } = opts;
    const params = timeout && timeout > 0 ? { timeout: String(timeout) } : {};
    const response = await this._sseRequest("post", `/appmesh/apps/${appName}/task/stream`, { params, body: payload });
    let end = null;
    let finalResult = null;
    try {
      for await (const [event, payload] of _iterSseEvents(response.data)) {
        if (event === "partial") {
          yield String(payload.data ?? "");
        } else if (event === "final") {
          finalResult = payload.result ?? null;
        } else if (event === "end") {
          end = _endFromPayload(payload, { result: finalResult });
          break;
        }
      }
    } catch (error) {
      throw this.onError(error);
    } finally {
      response.data?.destroy?.();
    }
    if (end === null) {
      end = new StreamEnd("closed", { result: finalResult });
    }
    _raiseOnErrorEnd(end);
    return end;
  }

  /**
   * Run a one-shot application remotely and stream its stdout incrementally.
   *
   * runAppNowait() + followOutput() + deleteApp(): stdout chunks are yielded as produced,
   * unlike the fully-buffered runApp() that answers only after completion.
   *
   * @param {Object|string} app - App config, or a shell command string (runs with `shell: true`, server-generated name)
   * @param {string|number} [maxTime] - Maximum runtime for the remote process (seconds or ISO 8601 duration)
   * @param {string|number|null} [lifecycle=null] - Retention window for the temporary run app
   * (seconds or ISO 8601 duration); omitted leaves the server's post-exit grace in charge of cleanup
   * @returns {AsyncGenerator<string>} Yields each stdout chunk; the return value is the run's
   *   {@link StreamEnd} (`exitCode` on a natural exit). The temporary app is always deleted on exit.
   * @throws {AppMeshRequestError} The stream ended with an error
   */
  async *runAppStream(app, maxTime = CONSTANTS.DEFAULT_RUN_APP_TIMEOUT_SECONDS, lifecycle = null) {
    const appConfig = typeof app === "string" ? { command: app, shell: true } : app;
    const run = await this.runAppNowait(appConfig, maxTime, lifecycle);
    let end;
    try {
      const stream = this.followOutput(run.appName, {
        processUuid: run.procUid,
        follow: true,
        timeout: Math.max(parseDuration(maxTime),
          lifecycle === null || lifecycle === undefined ? 0 : parseDuration(lifecycle))
      });
      let next = await stream.next();
      while (!next.done) {
        yield next.value;
        next = await stream.next();
      }
      end = next.value;
    } finally {
      try {
        await this.deleteApp(run.appName);
      } catch (_) {  }
    }
    return end;
  }

  /**
   * Inject bytes into the stdin of a running application.
   *
   * The app must be registered with `stdin: "pipe"`: the server holds the write end
   * open, making the process conversational (REPL) while followOutput() reads its output.
   *
   * @param {string} appName - Name of the target application
   * @param {string|Buffer} data - Bytes (or text, encoded as UTF-8) to write to the process stdin
   * @param {Object} [opts={}] - Write options
   * @param {boolean} [opts.close=false] - Also close the pipe write end so the process reads EOF
   * @param {string} [opts.processUuid=''] - Restrict the write to this run; empty targets the current run
   * @returns {Promise<number>} Number of bytes written
   * @throws {AppMeshError} The stdin pipe buffer is full (retry with the remainder) or the write failed
   */
  async sendInput(appName, data, opts = {}) {
    const { close = false, processUuid = '' } = opts;
    const headers = close ? { [CONSTANTS.HTTP_HEADER_KEY_X_INPUT_CLOSE]: "true" } : {};
    const params = processUuid ? { process_uuid: processUuid } : {};
    const response = await this._request("post", `/appmesh/apps/${appName}/input`, data, { headers, params });
    return parseInt(response.data?.bytes_written ?? 0, 10);
  }

  /**
   * Download a remote file.
   *
   * Plain-HTTP transport: GET answers the file bytes; the agent proxy serves
   * the same route from local disk.
   *
   * - **Node.js**: `localFile` is a filesystem path — the response body is written to it,
   *   and when `applyAttrs` is true the returned mode and best-effort owner/group metadata
   *   are applied on non-Windows platforms.
   * - **Browser**: `localFile` is only the *suggested download filename* (its basename is
   *   used); no path is honored — the browser's download UI decides where the file goes,
   *   and `applyAttrs` has no effect.
   *
   * @param {string} filePath - Remote file path
   * @param {string} [localFile=null] - Local file path (Node.js) or suggested filename (browser);
   * defaults to the basename of filePath
   * @param {boolean} [applyAttrs=false] - Node.js only: apply returned mode and best-effort
   * owner/group metadata on non-Windows platforms
   */
  async downloadFile(filePath, localFile = null, applyAttrs = false) {
    if (!localFile) localFile = filePath.split(/[\\/]/).pop();
    const headers = { [CONSTANTS.HTTP_HEADER_KEY_X_FILE_PATH]: encodeURIComponent(filePath) };
    // Node streams the body to disk; the browser needs the whole buffer for Blob.
    const response = await this._request("get", "/appmesh/files", null, {
      headers,
      config: {
        responseType: ENV.isNode ? "stream" : "arraybuffer"
      }
    });
    // A streamed body cannot be read twice, so error details stay header-level in Node.
    const errDetail = ENV.isNode ? "" : response.data;

    // A JSON reply without Content-Disposition is a placeholder, not file content.
    if (response.status === 200 && !response.headers?.["content-disposition"] &&
        String(response.headers?.["content-type"] ?? "").toLowerCase().includes("json")) {
      if (ENV.isNode) response.data.destroy();
      throw new AppMeshError(
        `File download is not supported by this server surface: ${filePath}`, response.status, errDetail);
    }

    if (response.status !== 200) {
      throw new AppMeshError(`Failed to download file: ${filePath}`, response.status, errDetail);
    }

    if (ENV.isNode) {
      const fsMod = await import('fs');
      // stream/promises needs Node 15; engines declares 14, so promisify the callback form.
      const { promisify } = await import('util');
      const pipeline = promisify((await import('stream')).pipeline);
      const fs = fsMod.promises;

      try {
        await pipeline(response.data, fsMod.createWriteStream(localFile));

        if (applyAttrs && process.platform !== 'win32') {
          const respHeaders = response.headers;
          try {
            const mode = respHeaders["x-file-mode"];
            if (mode) {
              const modeVal = parseInt(mode, 10);
              if (Number.isInteger(modeVal) && modeVal >= 0 && modeVal <= 0o777) {
                await fs.chmod(localFile, modeVal);
              } else {
                console.warn("Warning: Invalid x-file-mode value:", mode);
              }
            }
            const username = respHeaders["x-file-user"];
            const groupName = respHeaders["x-file-group"];
            if (username && groupName) {
              const uid = await _resolveUid(username);
              const gid = await _resolveGid(groupName);
              if (uid !== null && gid !== null) {
                await fs.chown(localFile, uid, gid);
              }
            }
          } catch (ex) {
            console.warn("Warning: Unable to apply file attributes to", localFile, ex.message);
          }
        }
      } catch (error) {
        throw new AppMeshError(`Failed to write file to ${localFile}: ${error.message}`, response.status);
      }
    } else {
      const blob = new Blob([response.data]);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.style.display = "none";
      a.href = url;
      a.download = localFile.split("/").pop();
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    }
  }

  /**
   * Upload a file to the remote server.
   *
   * Plain-HTTP transport: POST streams the raw file bytes as the body; the
   * agent proxy accepts the same route.
   *
   * @param {string|File} localFile - Local file path/object
   * @param {string} [filePath=null] - Remote target path; defaults to the basename of localFile
   * @param {boolean} [applyAttrs=false] - In Node.js, send local permission bits plus
   * user/group (names when resolvable locally, numeric ids otherwise)
   * @param {boolean} [overwrite=false] - Replace an existing remote file; the
   * default keeps the server's 409 refusal
   */
  async uploadFile(localFile, filePath = null, applyAttrs = false, overwrite = false) {
    if (!filePath) {
      const sourceName = typeof localFile === 'string' ? localFile : localFile && localFile.name;
      if (!sourceName) {
        throw new AppMeshError('filePath is required when localFile is a Blob without a name');
      }
      filePath = sourceName.split(/[\\/]/).pop();
    }
    const headers = { [CONSTANTS.HTTP_HEADER_KEY_X_FILE_PATH]: encodeURIComponent(filePath) };
    if (overwrite) {
      headers[CONSTANTS.HTTP_HEADER_KEY_X_FILE_OVERWRITE] = 'true';
    }
    let body;

    if (ENV.isNode) {
      const fs = await import('fs');
      const stat = fs.statSync(localFile);

      if (applyAttrs) {
        headers["X-File-Mode"] = (stat.mode & 0o777).toString();
        const username = await _resolveUserName(stat.uid);
        const groupName = await _resolveGroupName(stat.gid);
        headers["X-File-User"] = username || String(stat.uid);
        headers["X-File-Group"] = groupName || String(stat.gid);
      }

      body = stat.size < 10 * 1024 * 1024 ? fs.readFileSync(localFile) : fs.createReadStream(localFile);
    } else {
      if (localFile instanceof File || localFile instanceof Blob) {
        body = localFile;
      } else {
        throw new AppMeshError('In browser, localFile must be File or Blob');
      }
    }

    const response = await this._request("post", "/appmesh/files", body, {
      headers,
      config: {
        maxBodyLength: Infinity,
        maxContentLength: Infinity
      }
    });
    if (response.status !== 200 && response.status !== 201) {
      throw new AppMeshError(`Failed to upload file: ${filePath}`, response.status, response.data);
    }
    // A 200 JSON status reply means the server stored nothing (unsupported surface).
    const contentType = String(response.headers?.["content-type"] ?? "").toLowerCase();
    if (response.status === 200 && contentType.includes("json") &&
        response.data && typeof response.data === "object" && "message" in response.data) {
      throw new AppMeshError(
        `File upload is not supported by this server surface: ${filePath}`, response.status, response.data);
    }
  }

  /**
   * Get host resource usage
   * @returns {Object} Resource stats
   */
  async getHostResources() {
    const response = await this._request("get", "/appmesh/resources");
    return response.data;
  }

  /**
   * Get current configuration
   * @returns {Promise<Object>} Config JSON
   */
  async getConfig() {
    const response = await this._request("get", "/appmesh/config");
    return response.data;
  }

  /**
   * Apply a partial config update and return the merged server config.
   * @param {Object} config - Partial config document to PUT to `/appmesh/config`
   * @returns {Object} Updated config
   */
  async setConfig(config) {
    const response = await this._request("put", "/appmesh/config", config);
    return response.data;
  }

  /**
   * Set log level
   * @param {string} [level="DEBUG"] - Log level
   * @returns {string} Updated level
   */
  async setLogLevel(level = "DEBUG") {
    const response = await this.setConfig({ BaseConfig: { LogLevel: level } });
    return response.BaseConfig.LogLevel;
  }

  /**
   * Create or update a label
   * @param {string} labelName - Label name
   * @param {string} labelValue - Label value
   * @returns {Promise<boolean>} true on success; failures throw AppMeshError
   */
  async updateLabel(labelName, labelValue) {
    await this._request("put", `/appmesh/labels/${labelName}`, null, { params: { value: labelValue } });
    return true;
  }


  /**
   * Delete label from server
   * @param {string} labelName - Label name
   * @returns {Promise<boolean>} true on success; failures throw AppMeshError
   */
  async deleteLabel(labelName) {
    await this._request("delete", `/appmesh/labels/${labelName}`);
    return true;
  }


  /**
   * Get all server labels
   * @returns {Promise<Object>} All labels
   */
  async listLabels() {
    const response = await this._request("get", "/appmesh/labels");
    return response.data;
  }


  /** List Engine authorization overlays keyed by immutable principal ID. */
  async listPrincipals() {
    return (await this._request("get", "/appmesh/principals")).data;
  }

  /** Update an Engine authorization overlay; never mutate IdP account data. */
  async updatePrincipal(principalId, policy) {
    await this._request("patch", `/appmesh/principals/${encodeURIComponent(principalId)}`, policy);
    return true;
  }

  /** Delete only an Engine authorization overlay. */
  async deletePrincipal(principalId) {
    await this._request("delete", `/appmesh/principals/${encodeURIComponent(principalId)}`);
    return true;
  }

  /**
   * Get available permissions
   * @returns {Object[]} Permission list
   */
  async listPermissions() {
    const response = await this._request("get", "/appmesh/permissions");
    return response.data;
  }

  /**
   * Get effective permissions for the current verified principal.
   * @param {Object} [options] - Request options forwarded to the transport (e.g. { config: { timeout } })
   */
  async getEffectivePermissions(options = {}) {
    const response = await this._request("get", "/appmesh/principals/self/permissions", null, options);
    return response.data;
  }

  /**
   * Get all roles and permissions
   * @returns {Object[]} Role array
   */
  async listRoles() {
    const response = await this._request("get", "/appmesh/roles");
    return response.data;
  }

  /**
   * Update or add role
   * @param {string} roleName - Role name
   * @param {Object} rolePermissionJson - Permission IDs
   * @returns {Promise<boolean>} true on success; failures throw AppMeshError
   */
  async updateRole(roleName, rolePermissionJson) {
    await this._request("put", `/appmesh/roles/${roleName}`, rolePermissionJson);
    return true;
  }

  /**
   * Delete role
   * @param {string} roleName - Role name
   * @returns {Promise<boolean>} true on success; failures throw AppMeshError
   */
  async deleteRole(roleName) {
    await this._request("delete", `/appmesh/roles/${roleName}`);
    return true;
  }

  /**
   * DELETE a namespace-scoped resource path; resolves false when it does not exist (404).
   * @private
   */
  async _tenantDelete(path, options = {}) {
    try {
      await this._request("delete", path, null, options);
      return true;
    } catch (error) {
      if (error?.statusCode === 404) return false;
      throw error;
    }
  }

  _tenantPath(namespace, ...segments) {
    if (namespace === null || namespace === undefined || String(namespace).trim() === '') {
      throw new AppMeshError('namespace is required');
    }
    let path = `/appmesh/namespaces/${encodeURIComponent(String(namespace))}`;
    for (const segment of segments) {
      if (segment === null || segment === undefined || String(segment).trim() === '') {
        throw new AppMeshError('resource name is required');
      }
      path += `/${encodeURIComponent(String(segment))}`;
    }
    return path;
  }

  /** List namespaces. */
  async listNamespaces() {
    return (await this._request("get", "/appmesh/namespaces")).data;
  }

  /** Create a namespace; metadata supplies optional description/labels. */
  async createNamespace(namespace, metadata = {}) {
    if (namespace === null || namespace === undefined || String(namespace).trim() === '') {
      throw new AppMeshError('namespace is required');
    }
    const name = String(namespace);
    const body = { ...(metadata || {}) };
    if (body.name !== undefined && body.name !== null && body.name !== name) {
      throw new AppMeshError('metadata.name must match namespace');
    }
    body.name = name;
    return (await this._request("post", "/appmesh/namespaces", body)).data;
  }

  /** Get one namespace. */
  async getNamespace(namespace) {
    return (await this._request("get", this._tenantPath(namespace))).data;
  }

  /** Delete a namespace; force also deletes its applications and bindings.
   * @returns {Promise<boolean>} false when the namespace does not exist (404) */
  async deleteNamespace(namespace, force = false) {
    const options = force ? { params: { force: 'true' } } : {};
    return this._tenantDelete(this._tenantPath(namespace), options);
  }

  /** List roles in a namespace. */
  async listNamespaceRoles(namespace) {
    return (await this._request("get", this._tenantPath(namespace, 'roles'))).data;
  }

  /** Get one namespace role. */
  async getNamespaceRole(namespace, roleName) {
    return (await this._request("get", this._tenantPath(namespace, 'roles', roleName))).data;
  }

  /** Create or update a namespace role. */
  async putNamespaceRole(namespace, roleName, role) {
    return (await this._request("put", this._tenantPath(namespace, 'roles', roleName), role)).data;
  }

  /** Delete a namespace role. Returns false when it does not exist (404). */
  async deleteNamespaceRole(namespace, roleName) {
    return this._tenantDelete(this._tenantPath(namespace, 'roles', roleName));
  }

  /** List bindings in a namespace. */
  async listNamespaceBindings(namespace) {
    return (await this._request("get", this._tenantPath(namespace, 'bindings'))).data;
  }

  /** Get one namespace binding. */
  async getNamespaceBinding(namespace, bindingId) {
    return (await this._request("get", this._tenantPath(namespace, 'bindings', bindingId))).data;
  }

  /** Create or update a namespace binding. */
  async putNamespaceBinding(namespace, bindingId, binding) {
    return (await this._request("put", this._tenantPath(namespace, 'bindings', bindingId), binding)).data;
  }

  /** Delete a namespace binding. Returns false when it does not exist (404). */
  async deleteNamespaceBinding(namespace, bindingId) {
    return this._tenantDelete(this._tenantPath(namespace, 'bindings', bindingId));
  }

  /** Explain effective permissions for a subject, optionally narrowed to a resource. */
  async effectiveNamespaceBindings(namespace, subject, resource = null) {
    const params = { subject };
    if (resource !== null && resource !== undefined && String(resource).trim() !== '') {
      params.resource = resource;
    }
    return (await this._request("get", this._tenantPath(namespace, 'bindings', 'effective'), null,
      { params })).data;
  }

  /** List security groups. */
  async listGroups() {
    return (await this._request("get", "/appmesh/security/groups")).data;
  }

  /** Get one security group. */
  async getGroup(groupName) {
    if (!groupName) throw new AppMeshError('group name is required');
    return (await this._request("get", `/appmesh/security/groups/${encodeURIComponent(String(groupName))}`)).data;
  }

  /** Create or update a security group (body carries members). */
  async putGroup(groupName, group) {
    if (!groupName) throw new AppMeshError('group name is required');
    return (await this._request("put", `/appmesh/security/groups/${encodeURIComponent(String(groupName))}`, group)).data;
  }

  /** Delete a security group. Returns false when it does not exist (404). */
  async deleteGroup(groupName) {
    if (!groupName) throw new AppMeshError('group name is required');
    return this._tenantDelete(`/appmesh/security/groups/${encodeURIComponent(String(groupName))}`);
  }

  /** Export the current policy document set. */
  async exportPolicy() {
    return (await this._request("get", "/appmesh/security/policy")).data;
  }

  /** Apply declarative policy documents, optionally as a dry run. */
  async applyPolicy(documents, dryRun = false) {
    return (await this._request("post", "/appmesh/security/policy/apply", {
      documents: documents || [],
      dry_run: Boolean(dryRun)
    })).data;
  }

  /**
   * Get raw Prometheus metrics text from the server.
   * @returns {Promise<string>} Metrics text
   */
  async getMetrics() {
    const response = await this._request("get", "/appmesh/metrics", null, {
      config: { responseType: "text" }
    });
    return response.data;
  }

  /**
   * Event subscription is only available over the TCP transport.
   * @throws {AppMeshError} Always — use AppMeshClientTCP for event subscriptions.
   */
  async subscribe() {
    throw new AppMeshError("subscribe requires the TCP client (AppMeshClientTCP, imported from 'appmesh/tcp'); " +
      "the HTTP client does not support event subscriptions");
  }

  /**
   * Event subscription is only available over the TCP transport.
   * @throws {AppMeshError} Always — use AppMeshClientTCP for event subscriptions.
   */
  async unsubscribe() {
    throw new AppMeshError("unsubscribe requires the TCP client (AppMeshClientTCP, imported from 'appmesh/tcp'); " +
      "the HTTP client does not support event subscriptions");
  }

  /**
   * Perform a raw App Mesh REST request using this client's transport, auth and error handling.
   * Stable seam for worker-role wrappers (AppMeshWorker) and advanced callers.
   * @param {string} method - HTTP method (get, post, put, delete, ...)
   * @param {string} path - Endpoint path (e.g. "/appmesh/apps")
   * @param {Object|string|Buffer} [body=null] - Request payload
   * @param {Object} [options={}] - Request options: { headers, params, config }
   * @returns {Promise<any>} Response object ({ status, headers, data, ... })
   * @throws {AppMeshError} If the request fails (non-2xx)
   */
  async request(method, path, body = null, options = {}) {
    return this._request(method, path, body, options);
  }

  async _commonHeaders() {
    const headers = {};
    if (ENV.isNode) {
      headers[CONSTANTS.HTTP_USER_AGENT_HEADER_NAME] = CONSTANTS.HTTP_USER_AGENT;
    }

    const token = await this._getAccessToken();
    if (token) {
      headers[CONSTANTS.HTTP_HEADER_KEY_AUTH] = `Bearer ${token}`;
    }

    // Forwarding host, sent as given: a bare host is resolved to the server's own
    // service port; the client-side port may be a host-side mapping absent on the target.
    if (this.forwardingHost) {
      headers[CONSTANTS.HTTP_HEADER_KEY_X_TARGET_HOST] = this.forwardingHost;
    }
    if (this.namespace) {
      headers[CONSTANTS.HTTP_HEADER_KEY_X_NAMESPACE] = this.namespace;
    }
    return headers;
  }

  async _request(method, path, body = null, options = {}) {
    await this._ensureHttpsAgent();

    const { headers = {}, params = {}, config = {} } = options;

    try {
      const requestConfig = {
        method,
        url: path,
        withCredentials: false,
        ...config,
        headers: { ...headers },
        params: { ...params }
      };

      if (body !== null) {
        requestConfig.data = body;
      }

      if (this._requestSigner) {
        await this._applyRequestSignature(requestConfig);
      }

      const response = await this._client(requestConfig);
      if (response.status < 200 || response.status >= 300) {
        const errMsg = this._extractErrorMessage(response.data);
        throw new AppMeshError(errMsg, response.status, response.data);
      }

      return response;
    } catch (error) {
      throw this.onError(error);
    }
  }

  async _ensureHttpsAgent() {
    if (this._plainTransport) return;
    if (ENV.isNode && _httpsReady && !this._client.defaults.httpsAgent) {
      await _httpsReady;
      if (_https) {
        this._client.defaults.httpsAgent = new _https.Agent({
          ..._resolveSslOptions(this._sslConfig),
          keepAlive: true,
          keepAliveMsecs: 3000
        });
      }
    }
  }

  /**
   * Open a server-sent-events stream as a streamed response. Plain HTTP by design: SSE
   * frames cannot ride a framed (TCP/WSS) transport, so framed subclasses redirect this
   * hook to direct HTTPS (the WSS file data side-channel shape). `forwardingHost` is carried
   * like on any request: the agent REST listener (default port 6060) relays the stream; the
   * engine's own listener answers a forwarded stream with 400.
   *
   * @private
   * @param {string} method - HTTP method ('get' or 'post')
   * @param {string} path - Endpoint path
   * @param {Object} [options={}] - `{ params, headers, body }`
   * @returns {Promise<Object>} Axios response with a streamed `data` body
   * @throws {AppMeshError} Non-200 statuses, like `_request`
   */
  async _sseRequest(method, path, options = {}) {
    await this._ensureHttpsAgent();
    const { params = {}, headers = {}, body } = options;
    const requestConfig = {
      method,
      url: path,
      withCredentials: false,
      responseType: "stream",
      // Own server-side lifetime and 15s heartbeats: axios's 5-minute default would cut long follows short.
      timeout: 0,
      headers: { ...headers },
      params: { ...params }
    };
    if (body !== undefined && body !== null) {
      requestConfig.data = body;
    }
    if (this._requestSigner) {
      await this._applyRequestSignature(requestConfig);
    }

    let response;
    try {
      response = await this._client(requestConfig);
    } catch (error) {
      throw this.onError(error);
    }
    if (response.status !== 200) {
      let detail = "";
      try {
        const chunks = [];
        for await (const chunk of response.data) chunks.push(chunk);
        detail = Buffer.concat(chunks).toString("utf8");
      } catch (_) {  }
      let message = detail
        ? this._extractErrorMessage(detail)
        : `SSE request failed with status ${response.status}`;
      if (this.forwardingHost) {
        if (response.status === 400) {
          // Only the engine's own listener refuses X-Target-Host on a stream route.
          message += `; streaming through node forwarding (forwardingHost=${this.forwardingHost}) is relayed by` +
            ` the agent REST listener (default port 6060): point the client at it, not at the engine listener`;
        } else if (response.status === 404 || response.status === 405) {
          // A forwarded stream that lands on the target's TCP listener finds no stream route.
          message += `; a forwarded stream needs X-Target-Host to name the target without its TCP port` +
            ` (forwardingHost=${this.forwardingHost}): use a bare host or the target's agent REST port (6060)`;
        }
      }
      throw new AppMeshError(message, response.status, detail || null);
    }
    return response;
  }

  _extractErrorMessage(responseData) {
    if (!responseData) {
      return "Unknown error";
    }

    if (typeof Buffer !== "undefined" && Buffer.isBuffer(responseData)) {
      // Binary-typed body over the TCP transport: same handling as an ArrayBuffer.
      return this._extractErrorMessage(responseData.toString("utf8"));
    }

    if (responseData instanceof ArrayBuffer) {
      try {
        const textDecoder = new TextDecoder("utf-8");
        const text = textDecoder.decode(responseData);
        return text ? this._extractJsonErrorText(text) : "Unknown error";
      } catch (e) {
        return 'Binary response error (could not decode)';
      }
    }

    if (typeof responseData === 'string') {
      return this._extractJsonErrorText(responseData);
    }

    if (typeof responseData === 'object') {
      return responseData.message || responseData.error || JSON.stringify(responseData);
    }

    return String(responseData);
  }

  _extractJsonErrorText(text) {
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === 'object') {
        return parsed.message || parsed.error || text;
      }
      if (typeof parsed === 'string') {
        return parsed;
      }
      return text;
    } catch (e) {
      return text;
    }
  }

  /**
   * Comprehensive error handler for all client errors.
   * The default implementation only normalizes the error type; override this
   * method to add logging or user-facing reporting.
   * @protected
   * @param {Error} error - The caught error
   * @returns {AppMeshError} Standardized AppMeshError
   */
  onError(error) {
    return error instanceof AppMeshError ? error : new AppMeshError(error.message || 'Unknown error');
  }
}

/**
 * Output of an app output query: HTTP status, output text, next read
 * position (`outPosition`) and exit code when available.
 */
class AppOutput {
  /**
   * @param {number} status - HTTP status
   * @param {string} output - Content
   * @param {number} position - Read position
   * @param {number} exitCode - Exit code
   */
  constructor(status, output, position, exitCode) {
    this.statusCode = Number(status);
    this.output = String(output);
    this.outPosition = position !== null ? Number(position) : null;
    this.exitCode = exitCode !== null ? Number(exitCode) : null;
  }
}

/**
 * Handle to an async run started by runAppNowait(); supports waiting for
 * completion and forwarding-host-scoped calls.
 */
class AppRun {
  /**
   * Application run object indicating a remote run from runAppNowait()
   * @param {AppMeshClient} client - AppMeshClient object
   * @param {string} appName - Application name
   * @param {string} processId - Process UUID from runAppNowait()
   */
  constructor(client, appName, processId) {
    /** @type {string} Application name */
    this.appName = appName;

    /** @type {string} Process UUID from runAppNowait() */
    this.procUid = processId;

    /** @type {AppMeshClient} AppMeshClient object */
    this._client = client;

    /** @type {string} Delegate host indicates the target server for this app run */
    this._forwardingHost = client.forwardingHost;
  }

  /**
   * Run `callback` with the shared client's forwardingHost temporarily set to
   * the host saved on this run. Do not run concurrent requests on the same
   * client that rely on a different forwarding host.
   * @param {function} callback - Function to execute within the forward host context
   * @returns {Promise<*>} Result of the callback function
   */
  async withForwardingHost(callback) {
    const originalValue = this._client.forwardingHost;
    this._client.forwardingHost = this._forwardingHost;
    try {
      return await callback();
    } finally {
      this._client.forwardingHost = originalValue;
    }
  }

  /**
   * Wait for an async run to finish while restoring the saved forwarding host.
   * @param {function} [stdoutHandler=defaultOutputHandler] - Stdout handler callback(data, position)
   * @param {number} [timeout=0] - Wait max timeout seconds and return if not finished, 0 means wait until finished
   * @returns {Promise<number|null>} Exit code when the process finished, `null` on timeout
   * @throws {AppMeshError} If polling the app output fails
   */
  async wait(stdoutHandler = defaultOutputHandler, timeout = 0) {
    return this.withForwardingHost(() =>
      this._client.waitForRun(this, stdoutHandler, timeout)
    );
  }
}

export {
  AppMeshClient, AppOutput, AppRun, AppMeshError, AppRemovedError, TransportDisconnectedError,
  AppMeshRequestError, AppMeshTimeoutError, StreamEnd,
  DEFAULT_CA_FILE, StaticAccessTokenProvider, RefreshTokenProvider, RequestSigner, CONSTANTS
};
export { _resolveUid, _resolveGid, _resolveUserName, _resolveGroupName, _resolveDefaultCAFile, _resolveSslOptions };
export default AppMeshClient;

