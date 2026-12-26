// appmesh_tcp.js - App Mesh TCP Client SDK for Node.js
// This module provides TCP-based communication for improved performance with large file transfers

import tls from 'tls'
import net from 'net'
import fs from 'fs'
import os from 'os'
import { once } from 'events'
import { v1 as uuidv1 } from 'uuid'
import msgpack from 'msgpack-lite'
import AppMeshClient, {
  AppMeshError, AppMeshRequestError, AppRemovedError, TransportDisconnectedError, CONSTANTS,
  _resolveUid, _resolveGid, _resolveUserName, _resolveGroupName, _resolveSslOptions,
} from './appmesh.js'
import { canonicalQuery } from './request_signature.js'

// Constants
const TCP_BLOCK_SIZE = 16 * 1024 - 128 // TLS-optimized chunk size
const TCP_MESSAGE_MAGIC = 0x07C707F8 // must match TCP_MESSAGE_MAGIC in src/common/Utility.h
const TCP_MESSAGE_HEADER_LENGTH = 8 // 4-byte magic + 4-byte body length, big-endian
const TCP_MAX_BLOCK_SIZE = 1024 * 1024 * 1024 // 1 GB, matches the daemon and the other SDKs

/** Case-insensitive header lookup (the daemon's header case is not contractual). */
const _headerValue = (headers, name) => {
  if (!headers) return undefined
  if (headers[name] !== undefined) return headers[name]
  const key = Object.keys(headers).find(k => k.toLowerCase() === name.toLowerCase())
  return key !== undefined ? headers[key] : undefined
}
const ENCODING_UTF8 = 'utf-8'
const HTTP_USER_AGENT_TCP = 'appmesh/nodejs/tcp'
const HTTP_HEADER_KEY_X_SEND_FILE_SOCKET = 'X-Send-File-Socket'
const HTTP_HEADER_KEY_X_RECV_FILE_SOCKET = 'X-Recv-File-Socket'
// Wire-header names come from the shared CONSTANTS block.
const HTTP_HEADER_KEY_USER_AGENT = CONSTANTS.HTTP_USER_AGENT_HEADER_NAME
const HTTP_HEADER_KEY_X_FILE_PATH = CONSTANTS.HTTP_HEADER_KEY_X_FILE_PATH
const HTTP_HEADER_KEY_X_FILE_OVERWRITE = CONSTANTS.HTTP_HEADER_KEY_X_FILE_OVERWRITE
const HTTP_HEADER_KEY_AUTH = CONSTANTS.HTTP_HEADER_KEY_AUTH
const HTTP_HEADER_KEY_X_TARGET_HOST = CONSTANTS.HTTP_HEADER_KEY_X_TARGET_HOST
const HTTP_HEADER_KEY_X_SUBSCRIPTION_ID = CONSTANTS.HTTP_HEADER_KEY_X_SUBSCRIPTION_ID
const HTTP_HEADER_KEY_X_NAMESPACE = CONSTANTS.HTTP_HEADER_KEY_X_NAMESPACE
const HTTP_HEADER_KEY_X_FILE_MODE = CONSTANTS.HTTP_HEADER_KEY_X_FILE_MODE
const HTTP_HEADER_KEY_X_FILE_USER = CONSTANTS.HTTP_HEADER_KEY_X_FILE_USER
const HTTP_HEADER_KEY_X_FILE_GROUP = CONSTANTS.HTTP_HEADER_KEY_X_FILE_GROUP

/**
 * TCP transport for TLS or plaintext framed App Mesh messages.
 *
 * @param {Object|false|null} [sslConfig=null] - TLS config; same tri-state as AppMeshClient
 * (null=default CA, object=custom ca/cert/key, false=insecure). Ignored when plainTransport is true.
 */
class TCPTransport {
  /**
   * @param {Array<string, number>} [address=['127.0.0.1', 6062]] - Server address [host, port]
   * @param {Object|false|null} [sslConfig=null] - TLS tri-state (see class doc)
   * @param {boolean} [plainTransport=false] - Dial plaintext TCP instead of TLS
   */
  constructor (address = ['127.0.0.1', 6062], sslConfig = null, plainTransport = false) {
    this.address = address
    this.sslConfig = sslConfig
    this.plainTransport = plainTransport === true
    this.socket = null
    this.receiveBuffer = Buffer.alloc(0)
  }

  /**
   * Establish a TLS or plaintext TCP connection to the server if one is not already open.
   * @returns {Promise<void>} Always a Promise, resolved immediately when already connected.
   */
  connect () {
    if (this.connected()) {
      return Promise.resolve()
    }

    if (this.plainTransport) {
      this.socket = net.connect({
        host: this.address[0],
        port: this.address[1]
      })
    } else {
      const options = {
        ..._resolveSslOptions(this.sslConfig, fs),
        host: this.address[0],
        port: this.address[1]
      }
      this.socket = tls.connect(options)
    }
    this.socket.setKeepAlive(true)

    // Handle connection errors
    const readyEvent = this.plainTransport ? 'connect' : 'secureConnect'
    return new Promise((resolve, reject) => {
      this.socket.once(readyEvent, () => {
        this.socket.removeListener('error', reject)
        resolve()
      })
      this.socket.once('error', reject)
    })
  }

  /**
   * Check if socket is connected
   */
  connected () {
    return this.socket && !this.socket.destroyed
  }

  /**
   * Close the connection
   */
  close () {
    if (this.socket) {
      this.socket.destroy()
      this.socket = null
    }
    this.receiveBuffer = Buffer.alloc(0)
    // Drop the read pump with its socket: destroying the socket resolves any
    // pending waiter via the 'close' listener, and a later connect() re-arms a
    // fresh pump bound to the new socket.
    this._readPump = null
  }

  /**
   * Send a message over the socket, framed as 4-byte magic + 4-byte length header
   * (big-endian), matching the daemon wire protocol.
   * @param {Buffer|Array} data - Data to send (empty array signals EOF: magic + zero length)
   */
  sendMessage (data) {
    if (!this.connected()) {
      throw new Error('Socket not connected')
    }

    const msgData = (Array.isArray(data) && data.length === 0)
      ? Buffer.alloc(0) // EOF signal
      : (Buffer.isBuffer(data) ? data : Buffer.from(data))

    const payload = Buffer.alloc(TCP_MESSAGE_HEADER_LENGTH + msgData.length)
    payload.writeUInt32BE(TCP_MESSAGE_MAGIC, 0)
    payload.writeUInt32BE(msgData.length, 4)
    msgData.copy(payload, TCP_MESSAGE_HEADER_LENGTH)

    this.socket.write(payload)
  }

  /**
   * Receive a message framed as 4-byte magic + 4-byte length header (big-endian).
   * @returns {Promise<Buffer|null>} Received data, empty Buffer for EOF signal, or null when
   * the connection closed
   * @throws {Error} If the header magic number does not match the daemon protocol
   */
  async receiveMessage () {
    if (!this.connected()) {
      return null
    }

    // Read message header (magic + length)
    while (this.receiveBuffer.length < TCP_MESSAGE_HEADER_LENGTH) {
      const chunk = await this._readChunk()
      if (!chunk) {
        this.close()
        return null
      }
      this.receiveBuffer = Buffer.concat([this.receiveBuffer, chunk])
    }

    const magic = this.receiveBuffer.readUInt32BE(0)
    if (magic !== TCP_MESSAGE_MAGIC) {
      this.close()
      throw new Error(`Invalid TCP message magic number: 0x${magic.toString(16).toUpperCase()}`)
    }
    const length = this.receiveBuffer.readUInt32BE(4)

    // EOF signal
    if (length === 0) {
      this.receiveBuffer = this.receiveBuffer.slice(TCP_MESSAGE_HEADER_LENGTH)
      return Buffer.alloc(0)
    }

    // Reject oversized frames before buffering them (a corrupt or hostile
    // 8-byte header must not drive the accumulation loop below).
    if (length > TCP_MAX_BLOCK_SIZE) {
      this.close()
      throw new Error(`TCP message size ${length} exceeds maximum ${TCP_MAX_BLOCK_SIZE}`)
    }

    // Read message body
    while (this.receiveBuffer.length < TCP_MESSAGE_HEADER_LENGTH + length) {
      const chunk = await this._readChunk()
      if (!chunk) {
        this.close()
        return null
      }
      this.receiveBuffer = Buffer.concat([this.receiveBuffer, chunk])
    }

    const message = this.receiveBuffer.slice(TCP_MESSAGE_HEADER_LENGTH, TCP_MESSAGE_HEADER_LENGTH + length)
    this.receiveBuffer = this.receiveBuffer.slice(TCP_MESSAGE_HEADER_LENGTH + length)
    return message
  }

  /**
   * Read a chunk from the socket.
   *
   * A single set of listeners stays attached for the socket's lifetime and this
   * method just takes from an internal queue. Attaching/detaching a 'data'
   * listener per read pauses the socket between reads; the pause churn
   * deadlocks with the daemon's backpressure-aware file streaming on fast
   * local transfers (both sides end up waiting: the kernel queues drain, the
   * daemon waits for window space, and the paused socket never resumes).
   * @private
   */
  _readChunk () {
    if (!this._readPump) {
      const pump = {
        waiters: [],
        buffered: [],
        ended: false,
        error: null
      }
      const deliver = (value) => {
        const next = pump.waiters.shift()
        if (next) {
          if (value instanceof Error) next.reject(value)
          else next.resolve(value)
        } else {
          pump.buffered.push(value)
        }
      }
      const finish = (err) => {
        if (err && !pump.error) pump.error = err
        pump.ended = true
        while (pump.waiters.length > 0) deliver(pump.error || null)
      }
      this.socket.on('data', (data) => deliver(data))
      this.socket.on('end', () => finish(null))
      this.socket.on('close', () => finish(null))
      this.socket.on('error', (err) => finish(err))
      this._readPump = pump
    }
    const pump = this._readPump
    return new Promise((resolve, reject) => {
      if (pump.buffered.length > 0) {
        resolve(pump.buffered.shift())
      } else if (pump.error) {
        reject(pump.error)
      } else if (pump.ended) {
        resolve(null)
      } else {
        pump.waiters.push({ resolve, reject })
      }
    })
  }
}

/**
 * Request message for TCP protocol
 */
class RequestMessage {
  constructor () {
    this.uuid = ''
    this.httpMethod = 'GET'
    this.requestUri = ''
    this.clientAddr = ''
    this.headers = {}
    this.query = {}
    this.body = Buffer.alloc(0)
  }

  /**
   * Serialize message to msgpack format
   */
  serialize () {
    // Coerce header/query values to strings; the daemon expects map<string,string>.
    const strMap = (o) => Object.fromEntries(Object.entries(o || {}).map(([k, v]) => [k, String(v)]))
    const data = {
      uuid: this.uuid,
      http_method: this.httpMethod,
      request_uri: this.requestUri,
      client_addr: this.clientAddr,
      headers: strMap(this.headers),
      query: strMap(this.query),
      body: this.body
    }
    return msgpack.encode(data)
  }
}

/**
 * Response message for TCP protocol
 */
class ResponseMessage {
  constructor () {
    this.uuid = ''
    this.requestUri = ''
    this.httpStatus = 0
    this.bodyMsgType = ''
    this.headers = {}
    this.body = Buffer.alloc(0)
  }

  /**
   * Deserialize message from msgpack format
   */
  deserialize (data) {
    const decoded = msgpack.decode(data)
    this.uuid = decoded.uuid || ''
    this.requestUri = decoded.request_uri || ''
    this.httpStatus = decoded.http_status || 0
    this.bodyMsgType = decoded.body_msg_type || ''
    this.headers = decoded.headers || {}
    this.body = decoded.body || Buffer.alloc(0)
    return this
  }
}

/**
 * True when `value` looks like a {host, port} address object rather than an SSL config.
 * @private
 */
function _isAddressObject (value) {
  return !!value && typeof value === 'object' && !Array.isArray(value) && !Buffer.isBuffer(value) &&
    ('host' in value || 'port' in value) &&
    !('ca' in value) && !('cert' in value) && !('key' in value) && !('rejectUnauthorized' in value)
}

/**
 * Normalize a TCP address given as [host, port] (legacy) or {host, port} to [host, port].
 * @private
 */
function _normalizeTcpAddress (address) {
  if (_isAddressObject(address)) {
    return [address.host ?? '127.0.0.1', address.port ?? 6062]
  }
  return address
}

/**
 * TCP-based App Mesh client with optimized file transfer support.
 *
 * Extends AppMeshClient to use TCP transport for better performance
 * with large file transfers while maintaining API compatibility.
 *
 * @extends AppMeshClient
 */
const EVENT_URI = '/appmesh/event'

/**
 * Synthetic event_type pushed to every registered callback when the demuxer
 * stops or the underlying transport disconnects. Lets long-running waits
 * (e.g. waitForRun) unblock instead of hanging forever.
 */
const EVENT_TYPE_DISCONNECTED = '__disconnected__'

/**
 * Routes incoming messages to either pending request promises (by UUID) or
 * event subscription callbacks. Replaces the broken dual-reader pattern.
 * Events are dispatched to subscription callbacks synchronously from the single
 * read loop, in arrival order (matches the other SDK demuxers).
 */
class MessageDemuxer {
  // Bound the pre-registration event buffer (atomic-subscribe race window) so a
  // subscription whose callback never registers cannot grow memory without limit.
  static _MAX_BUFFERED_SUBS = 64
  static _MAX_BUFFERED_EVENTS_PER_SUB = 1000

  constructor (transport) {
    this._transport = transport
    this._pending = new Map()
    this._eventCallbacks = new Map()
    // Events that arrive between server-side subscription and the client
    // registering its callback (e.g. atomic registerApp(subscribe_events) on a fast
    // app, whose output is pushed before registerApp returns). Held per subId and
    // flushed on registerEventCallback so no events are lost.
    this._eventBuffers = new Map()
    this._running = false
  }

  start () {
    if (this._running) return
    this._running = true
    this._readLoop()
  }

  stop () {
    // Idempotent: _readLoop calls stop() again when it exits after an explicit
    // stop — don't broadcast a second synthetic DISCONNECTED event.
    if (!this._running) return
    this._running = false
    // Broadcast a synthetic disconnect event to all registered event callbacks
    // so long-running waits can unblock cleanly.
    this._broadcastDisconnect()
    for (const [, entry] of this._pending) {
      entry.reject(new TransportDisconnectedError('connection lost while waiting for response'))
    }
    this._pending.clear()
    this._eventBuffers.clear() // drop events buffered for never-registered subs
  }

  registerRequest (uuid) {
    return new Promise((resolve, reject) => {
      this._pending.set(uuid, { resolve, reject })
    })
  }

  unregisterRequest (uuid) {
    this._pending.delete(uuid)
  }

  registerEventCallback (subId, callback) {
    this._eventCallbacks.set(subId, callback)
    // Flush events that arrived before this callback registered (atomic-subscribe
    // race). Buffered events precede later live events: this runs synchronously at
    // register time, before any subsequent live event for subId can be dispatched.
    const buffered = this._eventBuffers.get(subId)
    if (buffered) {
      this._eventBuffers.delete(subId)
      for (const event of buffered) {
        try { callback(event) } catch (e) { console.error('Event callback error:', e) }
      }
    }
  }

  unregisterEventCallback (subId) {
    this._eventCallbacks.delete(subId)
    this._eventBuffers.delete(subId)
  }

  async _readLoop () {
    while (this._running && this._transport && this._transport.connected()) {
      try {
        const data = await this._transport.receiveMessage()
        if (!data) break // null: connection closed
        if (data.length === 0) continue // zero-length frame: not a message, keep reading

        const resp = new ResponseMessage().deserialize(data)

        if (resp.requestUri === EVENT_URI) {
          this._dispatchEvent(resp)
        } else {
          this._dispatchResponse(resp)
        }
      } catch (e) {
        console.error('MessageDemuxer read error:', e)
        break
      }
    }
    // Connection lost — stop() handles broadcast + pending cleanup
    this.stop()
  }

  _broadcastDisconnect () {
    for (const [subId, cb] of this._eventCallbacks) {
      try {
        cb({
          subscription_id: subId,
          event_type: EVENT_TYPE_DISCONNECTED,
          app_name: '',
          timestamp: 0,
          sequence: 0,
          data: {}
        })
      } catch (e) {
        console.error('Disconnect callback error:', e)
      }
    }
  }

  _dispatchEvent (resp) {
    try {
      const bodyStr = typeof resp.body === 'string' ? resp.body : resp.body.toString('utf-8')
      const event = JSON.parse(bodyStr)
      const subId = event.subscription_id || _headerValue(resp.headers, HTTP_HEADER_KEY_X_SUBSCRIPTION_ID)
      const cb = this._eventCallbacks.get(subId)
      if (cb) {
        try { cb(event) } catch (e) { console.error('Event callback error:', e) }
      } else if (subId) {
        this._bufferEvent(subId, event)
      }
    } catch (e) {
      console.error('Failed to dispatch event:', e)
    }
  }

  /**
   * Hold an event whose callback has not registered yet, bounded to avoid
   * unbounded growth when a callback never registers.
   * @private
   */
  _bufferEvent (subId, event) {
    let buf = this._eventBuffers.get(subId)
    if (!buf) {
      if (this._eventBuffers.size >= MessageDemuxer._MAX_BUFFERED_SUBS) {
        return // cap distinct unregistered subs to bound memory
      }
      buf = []
      this._eventBuffers.set(subId, buf)
    }
    if (buf.length >= MessageDemuxer._MAX_BUFFERED_EVENTS_PER_SUB) {
      buf.shift() // drop-oldest
    }
    buf.push(event)
  }

  _dispatchResponse (resp) {
    const entry = this._pending.get(resp.uuid)
    if (entry) {
      this._pending.delete(resp.uuid)
      entry.resolve(resp)
    }
  }
}

class AppMeshClientTCP extends AppMeshClient {
  /**
   * Create a TCP-based App Mesh client.
   *
   * Two constructor forms are accepted:
   * - `new AppMeshClientTCP(sslConfig, [host, port])` — legacy positional form; the address
   *   is a `[host, port]` array.
   * - `new AppMeshClientTCP({host, port}, sslConfig)` or
   *   `new AppMeshClientTCP(sslConfig, {host, port})` — the address may be an explicit
   *   `{host, port}` object in either position.
   *
   * @param {Object|false|null} [sslConfig=null] - TLS config; same tri-state as AppMeshClient
   * (null=default CA, object=custom ca/cert/key, false=insecure).
   * @param {Array<string, number>|{host: string, port: number}} [tcpAddress=['127.0.0.1', 6062]] - TCP server address
   * @param {number} [restPort=6063] - REST port of the same daemon for the streaming side channel
   * (followOutput / runTaskStream / runAppStream) for local streams; also honored as a `restPort` key on the
   * `{host, port}` address object
   * @param {number} [agentPort=6060] - Agent REST port on the same host for the streaming side channel when
   * `forwardingHost` is set (the engine listener does not stream through node forwarding, the agent relays it);
   * also honored as an `agentPort` key on the `{host, port}` address object
   * @param {Object|string} [options={}] - Optional `{ namespace, plainTransport }` (or a namespace
   * string). `plainTransport: true` dials plaintext TCP and uses `http://` side channels for a daemon
   * with `REST.SSL.SSLEnabled=false` (TLS terminated upstream).
   */
  constructor (sslConfig = null, tcpAddress = ['127.0.0.1', 6062], restPort = null, agentPort = null, options = {}) {
    // Accept the address-first object form: new AppMeshClientTCP({host, port}, sslConfig)
    if (_isAddressObject(sslConfig)) {
      const addr = sslConfig
      sslConfig = (Array.isArray(tcpAddress) || _isAddressObject(tcpAddress)) ? null : tcpAddress
      tcpAddress = addr
    }
    if (_isAddressObject(tcpAddress)) {
      if (restPort == null) restPort = tcpAddress.restPort
      if (agentPort == null) agentPort = tcpAddress.agentPort
    }
    tcpAddress = _normalizeTcpAddress(tcpAddress)
    const plainTransport = Boolean(options && typeof options === 'object' && options.plainTransport === true)

    // Pass dummy baseURL to parent - not used for TCP communication
    super(`${plainTransport ? 'http' : 'https'}://127.0.0.1:6060`, sslConfig, null, options)
    this.tcpTransport = new TCPTransport(tcpAddress, sslConfig, plainTransport)
    this._demuxer = null
    this._demuxerEnablePromise = null
    // Upgrading from a legacy direct read to the demuxer must not put two
    // readers on one socket; these track the transition and in-flight reads.
    this._demuxerStarting = false
    this._directReads = 0
    this._directReadWaiters = []
    // The SSE side channel (_sseRequest) dials the daemon's REST listener on the same host.
    this._restHost = tcpAddress[0]
    this._restPort = restPort ?? 6063
    // A forwarded stream dials the agent REST listener instead (see _ensureRestChannel).
    this._agentPort = agentPort ?? 6060
    this._restChannelClient = null
    this._agentChannelClient = null
  }

  /**
   * Close the TCP transport and release local resources.
   */
  close () {
    if (this._demuxer) {
      this._demuxer.stop()
      this._demuxer = null
    }
    if (this.tcpTransport) {
      this.tcpTransport.close()
      this.tcpTransport = null
    }
    for (const channel of [this._restChannelClient, this._agentChannelClient]) {
      if (channel) {
        // Release the streaming side channel's keep-alive sockets.
        channel._client.defaults.httpsAgent?.destroy?.()
      }
    }
    this._restChannelClient = null
    this._agentChannelClient = null
  }

  /**
   * Send an App Mesh request over TCP transport and normalize the response shape.
   * @private
   * @override
   */
  async _request (method, path, body = null, options = {}) {
    return this._requestOnTransport(null, method, path, body, options)
  }

  // Use the primary transport when ephemeralTransport is null, else bypass the demuxer.
  async _requestOnTransport (ephemeralTransport, method, path, body = null, options = {}) {
    const transport = ephemeralTransport || this.tcpTransport
    if (!ephemeralTransport && this._demuxerStarting) {
      await this._demuxerEnablePromise
    }
    if (!transport.connected()) {
      await transport.connect()
    }

    // Build request message
    const request = new RequestMessage()
    request.uuid = uuidv1()
    request.httpMethod = method.toUpperCase()
    request.requestUri = path
    request.clientAddr = os.hostname()

    // Set headers from options
    request.headers[HTTP_HEADER_KEY_USER_AGENT] = HTTP_USER_AGENT_TCP

    // Add authentication token if available
    const token = await this._getAccessToken()
    if (token) {
      request.headers[HTTP_HEADER_KEY_AUTH] = `Bearer ${token}`
    }

    if (this.forwardingHost) {
      request.headers[HTTP_HEADER_KEY_X_TARGET_HOST] = this._forwardTargetHeader()
    }
    if (this.namespace) {
      request.headers[HTTP_HEADER_KEY_X_NAMESPACE] = this.namespace
    }

    if (options.headers) {
      for (const [key, value] of Object.entries(options.headers)) {
        for (const existing of Object.keys(request.headers)) {
          if (existing.toLowerCase() === key.toLowerCase()) delete request.headers[existing]
        }
        request.headers[key] = value
      }
    }

    // Set query parameters
    if (options.params) {
      Object.assign(request.query, options.params)
    }

    // Set body
    if (body !== null) {
      if (typeof body === 'object' && !Buffer.isBuffer(body)) {
        // JSON body: declare the content type (options.headers already merged, caller wins)
        if (!request.headers['Content-Type'] && !request.headers['content-type']) {
          request.headers['Content-Type'] = 'application/json'
        }
        request.body = Buffer.from(JSON.stringify(body, null, 2), ENCODING_UTF8)
      } else if (typeof body === 'string') {
        request.body = Buffer.from(body, ENCODING_UTF8)
      } else if (Buffer.isBuffer(body)) {
        request.body = body
      }
    }

    // Opt-in request signature (REST.RequestSignature hardening): the frame
    // carries the four headers; the hash covers the exact frame body (the
    // streamed file endpoints sign the empty-string hash). Signed exactly as
    // framed: method and URI as sent, query map values as decoded on the daemon side.
    if (this._requestSigner) {
      await this._requestSigner.attach(
        request.headers, request.httpMethod, request.requestUri,
        canonicalQuery(request.query), request.body)
    }

    // Send request
    const serialized = request.serialize()

    let response
    if (ephemeralTransport) {
      transport.sendMessage(serialized)
      const respData = await transport.receiveMessage()
      if (!respData || respData.length === 0) {
        transport.close()
        throw new Error('Socket connection broken')
      }
      response = new ResponseMessage().deserialize(respData)
    } else if (this._demuxer && this._demuxer._running) {
      // Live demuxer: route response by UUID. A stopped demuxer can never resolve
      // waiters, so fall back to the direct read below. Contract S7: register the
      // waiter BEFORE writing request bytes so a fast response can't be dropped.
      const respPromise = this._demuxer.registerRequest(request.uuid)
      try {
        transport.sendMessage(serialized)
      } catch (e) {
        respPromise.catch(() => {}) // never dispatched; silence a later stop() rejection
        this._demuxer.unregisterRequest(request.uuid)
        throw e
      }
      response = await respPromise
    } else {
      // An upgrade claimed the read side while this request was being built;
      // nothing has been sent yet, so rebuild behind the upgrade (fresh token
      // and signature) and route by UUID instead of opening a second reader.
      if (this._demuxerStarting) {
        await this._demuxerEnablePromise
        return this._request(method, path, body, options)
      }
      // Legacy synchronous mode: read directly. Track the read so a concurrent
      // subscribe waits for this response before starting the demuxer.
      this._directReads++
      try {
        transport.sendMessage(serialized)
        const respData = await transport.receiveMessage()
        if (!respData || respData.length === 0) {
          transport.close()
          throw new Error('Socket connection broken')
        }
        response = new ResponseMessage().deserialize(respData)
      } finally {
        this._releaseDirectRead()
      }
    }

    // Convert to standard response format matching axios structure
    const ctKey = Object.keys(response.headers || {}).find(k => k.toLowerCase() === 'content-type')
    const result = {
      status: response.httpStatus,
      statusText: this._getStatusText(response.httpStatus),
      headers: response.headers,
      // The daemon puts the MIME type in body_msg_type, not a header; expose it like axios's.
      contentType: response.bodyMsgType || (ctKey ? response.headers[ctKey] : undefined),
      data: this._decodeBody(response, options),
      config: options
    }

    // Mirror the HTTP transport: one refresh-and-retry after a 401 when the
    // attached provider can refresh. TCP bodies are serialized Buffers built
    // from the caller's body, so every request is replayable here.
    const callerManagesAuth = !!(options.headers && Object.keys(options.headers).some(
      (key) => key.toLowerCase() === 'authorization'))
    if (result.status === 401 && !options.__appmeshRetried && !callerManagesAuth) {
      const provider = this._tokenProvider
      const canRefresh = provider &&
        (typeof provider.canRefresh === 'function' ? await provider.canRefresh() : !!provider.canRefresh)
      if (canRefresh && typeof provider.refreshAccessToken === 'function') {
        const newToken = await provider.refreshAccessToken(token || null)
        if (typeof newToken === 'string' && newToken.trim()) {
          return this._requestOnTransport(ephemeralTransport, method, path, body, { ...options, __appmeshRetried: true })
        }
      }
    }

    // Mirror the HTTP transport: never swallow a non-2xx into a success value.
    if (result.status < 200 || result.status >= 300) {
      const errMsg = this._extractErrorMessage(result.data)
      throw new AppMeshError(errMsg, result.status, result.data)
    }

    return result
  }

  /**
   * Decode a raw msgpack body Buffer to the same shape the HTTP transport produces:
   * parsed JSON for JSON payloads, string for text, Buffer only for binary responses
   * (responseType 'arraybuffer'/'stream'). A non-empty JSON-typed body that fails to
   * parse raises a typed error instead of silently degrading to a string.
   * @private
   */
  _decodeBody (response, options) {
    const data = response.body
    if (!Buffer.isBuffer(data)) {
      return data
    }

    const responseType = options.config?.responseType
    if (responseType === 'arraybuffer' || responseType === 'stream') {
      return data
    }

    const headers = response.headers || {}
    const ctKey = Object.keys(headers).find(k => k.toLowerCase() === 'content-type')
    // Daemon replies carry the MIME type in body_msg_type; forwarded responses expose
    // it as the Content-Type header. Either source decides the body kind.
    const mime = String(response.bodyMsgType || (ctKey ? headers[ctKey] : '')).toLowerCase()

    const text = data.toString(ENCODING_UTF8)
    // Task replies are typed application/octet-stream but carry text output; binary
    // callers pass responseType 'arraybuffer'/'stream' (handled above), so octet-stream
    // here decodes as UTF-8 text like text/*.
    if (responseType === 'text' || mime.startsWith('text/') || mime.includes('application/octet-stream')) {
      return text
    }

    if (text.length === 0) {
      return text // empty body stays '' (same as the HTTP transport)
    }
    try {
      return JSON.parse(text)
    } catch (error) {
      throw new AppMeshError(`Response body is not valid JSON: ${error.message}`, response.httpStatus, text, 'JSON_PARSE')
    }
  }

  /**
   * Get HTTP status text
   * @private
   */
  _getStatusText (code) {
    const statusTexts = {
      200: 'OK',
      201: 'Created',
      204: 'No Content',
      400: 'Bad Request',
      401: 'Unauthorized',
      403: 'Forbidden',
      404: 'Not Found',
      428: 'Precondition Required',
      500: 'Internal Server Error'
    }
    return statusTexts[code] || 'Unknown'
  }

  /**
   * The X-Target-Host value every request of this client carries, the framed ones and the
   * streaming side channel alike: as given when it has a port, else the target's port is the
   * one this client dials.
   * @private
   */
  _forwardTargetHeader () {
    if (!this.forwardingHost) return null
    return this.forwardingHost.includes(':')
      ? this.forwardingHost
      : `${this.forwardingHost}:${this.tcpTransport.address[1]}`
  }

  /**
   * Lazily build the direct REST side-channel client the streaming side channel uses, and keep
   * its token provider, signer and forward target in step with this client.
   * @private
   */
  _syncSideChannel (client) {
    // Re-sync on every use so a later setBearerToken()/enableRequestSignature() reaches the side channel too.
    if (this._tokenProvider && client._tokenProvider !== this._tokenProvider) {
      client.setTokenProvider(this._tokenProvider)
    }
    if (client._requestSigner !== this._requestSigner) {
      client._requestSigner = this._requestSigner
    }
    if (client.namespace !== this.namespace) {
      client.setNamespace(this.namespace)
    }
    // Sent as given on the agent hop, without the TCP port the framed requests append:
    // an explicit port names the target's TCP listener, which does not serve streams.
    const target = this.forwardingHost || null
    if (client.forwardingHost !== target) client.forwardingHost = target
    return client
  }

  /**
   * The side-channel client a local stream dials: the engine's REST listener on the same host.
   * @private
   */
  _ensureRestChannel () {
    if (!this._restChannelClient) {
      const scheme = this._plainTransport ? 'http' : 'https'
      const sslConfig = this._plainTransport ? null : this._sslConfig
      this._restChannelClient = new AppMeshClient(
        `${scheme}://${this._restHost}:${this._restPort}`, sslConfig, null,
        { plainTransport: this._plainTransport }
      )
    }
    return this._syncSideChannel(this._restChannelClient)
  }

  /**
   * The side-channel client a forwarded stream dials: the agent REST listener on the same
   * host. The engine listener answers X-Target-Host on a stream route with 400, the agent
   * relays the stream through node forwarding, so the target node runs the task.
   * @private
   */
  _ensureAgentChannel () {
    if (!this._agentChannelClient) {
      const scheme = this._plainTransport ? 'http' : 'https'
      const sslConfig = this._plainTransport ? null : this._sslConfig
      this._agentChannelClient = new AppMeshClient(
        `${scheme}://${this._restHost}:${this._agentPort}`, sslConfig, null,
        { plainTransport: this._plainTransport }
      )
    }
    return this._syncSideChannel(this._agentChannelClient)
  }

  /**
   * Open an SSE stream over the direct REST side channel: the framed transport answers one
   * buffered frame and cannot carry a chunked event stream (bypassed like the WSS file data
   * channel); plain request/response routes stay on the framed transport. A forwarded stream
   * (`forwardingHost` set) goes to the agent REST listener with X-Target-Host, a local one to
   * the engine listener.
   * @private
   * @override
   */
  async _sseRequest (method, path, options = {}) {
    const channel = this.forwardingHost ? this._ensureAgentChannel() : this._ensureRestChannel()
    return channel._sseRequest(method, path, options)
  }

  /**
   * Download a file through the TCP file-socket side channel.
   *
   * @param {string} filePath - Remote file path
   * @param {string} [localFile=null] - Local destination path; defaults to the basename of filePath
   * @param {boolean} [applyAttrs=false] - Apply returned mode and best-effort owner/group metadata
   * on non-Windows Node.js hosts
   * @override
   */
  async downloadFile(filePath, localFile = null, applyAttrs = false) {
    if (!localFile) localFile = filePath.split(/[\\/]/).pop()
    const headers = {
      [HTTP_HEADER_KEY_X_FILE_PATH]: encodeURIComponent(filePath),
      [HTTP_HEADER_KEY_X_RECV_FILE_SOCKET]: 'true'
    }

    const ephemeral = this._hasActiveDemuxer() ? this._newFileTransport() : null
    const transport = ephemeral || this.tcpTransport
    try {
      const response = ephemeral
        ? await this._requestOnTransport(ephemeral, 'get', '/appmesh/files', null, { headers })
        : await this._request('get', '/appmesh/files', null, { headers })

      if (!response.headers[HTTP_HEADER_KEY_X_RECV_FILE_SOCKET]) {
        throw new Error(
          `Server did not respond with socket transfer option: ${HTTP_HEADER_KEY_X_RECV_FILE_SOCKET}`
        )
      }

      // Receive file chunks
      const writeStream = fs.createWriteStream(localFile)
      try {
        while (true) {
          const chunk = await transport.receiveMessage()
          if (!chunk || chunk.length === 0) {
            break
          }
          // Honor stream backpressure so large downloads do not buffer in memory
          if (!writeStream.write(chunk)) {
            await once(writeStream, 'drain')
          }
        }
      } finally {
        // Await the flush so the file is complete on disk before this resolves.
        await new Promise((resolve, reject) => {
          writeStream.once('finish', resolve)
          writeStream.once('error', reject)
          writeStream.end()
        })
      }

      // Apply file attributes on Unix systems
      if (applyAttrs && process.platform !== 'win32') {
        // Mode is sent as a decimal string (matches the HTTP transport and Python SDK)
        if (response.headers[HTTP_HEADER_KEY_X_FILE_MODE]) {
          const mode = parseInt(response.headers[HTTP_HEADER_KEY_X_FILE_MODE], 10)
          // A malformed or out-of-range remote value must not fail the finished download
          if (Number.isInteger(mode) && mode >= 0 && mode <= 0o777) {
            fs.chmodSync(localFile, mode)
          } else {
            console.warn(`Warning: Invalid X-File-Mode value: ${response.headers[HTTP_HEADER_KEY_X_FILE_MODE]}`)
          }
        }
        if (response.headers[HTTP_HEADER_KEY_X_FILE_USER] && response.headers[HTTP_HEADER_KEY_X_FILE_GROUP]) {
          // The daemon sends user/group *names* (os::fileStat); resolve them to
          // numeric uid/gid locally before chown, same as the HTTP transport.
          const uid = await _resolveUid(response.headers[HTTP_HEADER_KEY_X_FILE_USER])
          const gid = await _resolveGid(response.headers[HTTP_HEADER_KEY_X_FILE_GROUP])
          if (uid !== null && gid !== null) {
            try {
              fs.chownSync(localFile, uid, gid)
            } catch (err) {
              console.warn(
                `Warning: Unable to change owner/group of ${localFile}. Operation requires elevated privileges.`
              )
            }
          }
        }
      }
    } finally {
      if (ephemeral) {
        ephemeral.close()
      }
    }
  }

  /**
   * Upload a file through the TCP file-socket side channel.
   *
   * @param {string} localFile - Local file path
   * @param {string} [filePath=null] - Remote destination path; defaults to the basename of localFile
   * @param {boolean} [applyAttrs=false] - Send local mode and best-effort user/group name
   * metadata so the server can recreate permissions and ownership when supported
   * @param {boolean} [overwrite=false] - Replace an existing remote file; the
   * default keeps the server's 409 refusal
   * @override
   */
  async uploadFile(localFile, filePath = null, applyAttrs = false, overwrite = false) {
    if (!filePath) filePath = localFile.split(/[\\/]/).pop()
    if (!fs.existsSync(localFile)) {
      throw new Error(`Local file not found: ${localFile}`)
    }

    const headers = {
      [HTTP_HEADER_KEY_X_FILE_PATH]: encodeURIComponent(filePath),
      'Content-Type': 'text/plain',
      [HTTP_HEADER_KEY_X_SEND_FILE_SOCKET]: 'true',
      'X-File-Upload-Ack': 'true'
    }
    if (overwrite) {
      headers[HTTP_HEADER_KEY_X_FILE_OVERWRITE] = 'true'
    }

    // Add file attributes
    if (applyAttrs) {
      const stats = fs.statSync(localFile)
      headers[HTTP_HEADER_KEY_X_FILE_MODE] = (stats.mode & 0o777).toString()
      // Send user/group names when resolvable; the daemon also accepts
      // all-digit values (Utility::applyFilePermission -> os::chown ->
      // getUidByName numeric fallback), so fall back to numeric ids.
      const username = await _resolveUserName(stats.uid)
      const groupName = await _resolveGroupName(stats.gid)
      headers[HTTP_HEADER_KEY_X_FILE_USER] = username || String(stats.uid)
      headers[HTTP_HEADER_KEY_X_FILE_GROUP] = groupName || String(stats.gid)
    }

    const ephemeral = this._hasActiveDemuxer() ? this._newFileTransport() : null
    const transport = ephemeral || this.tcpTransport
    try {
      const response = ephemeral
        ? await this._requestOnTransport(ephemeral, 'post', '/appmesh/files', null, { headers })
        : await this._request('post', '/appmesh/files', null, { headers })

      if (!response.headers[HTTP_HEADER_KEY_X_SEND_FILE_SOCKET]) {
        throw new Error(
          `Server did not respond with socket transfer option: ${HTTP_HEADER_KEY_X_SEND_FILE_SOCKET}`
        )
      }

      // Send file chunks
      const readStream = fs.createReadStream(localFile, {
        highWaterMark: TCP_BLOCK_SIZE
      })

      for await (const chunk of readStream) {
        transport.sendMessage(chunk)
      }

      // Send EOF signal
      transport.sendMessage([])

      const ackOpt = _headerValue(response.headers, 'X-File-Upload-Ack')
      if (ackOpt && String(ackOpt).toLowerCase() === 'true') {
        const ackData = await transport.receiveMessage()
        if (!ackData) {
          throw new AppMeshRequestError('Upload commit acknowledgment failed: connection closed', 502)
        }
        const ack = msgpack.decode(ackData)
        if (ack.http_status !== 200) {
          const msg = this._extractErrorMessage(ack.body)
          throw new AppMeshRequestError(`HTTP ${ack.http_status}: ${msg}`, ack.http_status)
        }
      } else {
        // Flush buffered writes on an ephemeral socket before destroy() in finally.
        const sock = ephemeral && ephemeral.socket
        if (sock && typeof sock.end === 'function' && !sock.destroyed) {
          await new Promise((resolve, reject) => {
            const cleanup = () => {
              sock.removeListener('error', onError)
              sock.removeListener('close', onDone)
            }
            const onDone = () => {
              cleanup()
              resolve()
            }
            const onError = (err) => {
              cleanup()
              reject(err)
            }
            sock.once('error', onError)
            sock.once('close', onDone)
            sock.end(onDone)
          })
        }
      }
    } finally {
      if (ephemeral) {
        ephemeral.close()
      }
    }
  }

  /**
   * Subscribe to app events over TCP.
   *
   * Resolves when the daemon acknowledges the subscription; it does not wait
   * for the first event. Later events are delivered to `callback`.
   *
   * @param {string} appName - Application name, or "*" for all apps.
   * @param {string[]} [events] - Event types: "START", "EXIT", "STDOUT", etc.
   * @param {function} callback - Called with event object for each received event.
   * @returns {Promise<Object>} Subscription result with subscription_id, app_name, events.
   */
  async subscribe (appName, events, callback) {
    await this._enableDemuxer()

    let path = '/appmesh/apps/subscribe'
    if (appName && appName !== '*') {
      path = `/appmesh/apps/${appName}/subscribe`
    }

    const params = {}
    if (events && events.length > 0) {
      params.events = events.join(',')
    }

    const response = await this._request('post', path, null, { params })
    const result = response.data

    if (callback && result.subscription_id) {
      this._demuxer.registerEventCallback(result.subscription_id, callback)
    }

    return result
  }

  /**
   * Unsubscribe from app events. Idempotent: the daemon drops a subscription
   * itself when its app is removed, so an unknown id (HTTP 404) is not an error.
   *
   * @param {string} subscriptionId - The subscription ID to remove.
   * @returns {Promise<void>}
   */
  async unsubscribe (subscriptionId) {
    try {
      await this._request('delete', '/appmesh/apps/subscribe', null, {
        params: { subscription_id: subscriptionId }
      })
    } catch (error) {
      if (error.statusCode !== 404) throw error
    }

    if (this._demuxer) {
      this._demuxer.unregisterEventCallback(subscriptionId)
    }
  }

  /**
   * Register an app with optional atomic event subscription.
   *
   * @param {string} name - Application name.
   * @param {Object} appJson - Application definition.
   * @param {string[]} [subscribeEvents] - Event types to subscribe atomically.
   * @param {function} [callback] - Event callback (required when subscribeEvents is set).
   * @returns {Promise<Object>} Registered app (includes subscription_id when subscribed).
   */
  async registerApp(name, appJson, subscribeEvents, callback) {
    const options = {}
    if (subscribeEvents && subscribeEvents.length > 0) {
      await this._enableDemuxer()
      options.params = { subscribe_events: subscribeEvents.join(',') }
    }

    const response = await this._request('put', `/appmesh/apps/${name}`, appJson, options)
    const result = response.data

    if (callback && result.subscription_id && this._demuxer) {
      this._demuxer.registerEventCallback(result.subscription_id, callback)
    }

    return result
  }

  _hasActiveDemuxer () {
    return Boolean((this._demuxer && this._demuxer._running) || this._demuxerStarting)
  }

  _newFileTransport () {
    return new TCPTransport(this.tcpTransport.address, this.tcpTransport.sslConfig, this._plainTransport)
  }

  /**
   * Resolve when no legacy direct read owns the socket.
   * @private
   */
  _waitForDirectReads () {
    if (this._directReads === 0) return Promise.resolve()
    return new Promise(resolve => this._directReadWaiters.push(resolve))
  }

  /**
   * Account for a finished legacy direct read and wake a waiting upgrade.
   * @private
   */
  _releaseDirectRead () {
    this._directReads--
    if (this._directReads === 0 && this._directReadWaiters.length > 0) {
      const waiters = this._directReadWaiters
      this._directReadWaiters = []
      for (const resolve of waiters) resolve()
    }
  }

  /**
   * Enable demuxer for concurrent request-response and event routing.
   * Serialized: two concurrent subscribe() calls on an unconnected transport
   * would otherwise both await connect() and both create a demuxer — two read
   * loops competing for the same socket.
   * @private
   */
  async _enableDemuxer () {
    if (this._demuxer && this._demuxer._running) return
    if (this._demuxerEnablePromise) {
      await this._demuxerEnablePromise
      return
    }
    // Set before any await so requests starting during the upgrade route through
    // the demuxer instead of opening a second, competing direct read.
    this._demuxerStarting = true
    this._demuxerEnablePromise = (async () => {
      try {
        if (!this.tcpTransport.connected()) {
          await this.tcpTransport.connect()
        }
        // A legacy direct read consumes frames itself; starting the demuxer now
        // would race it and can strand either response forever.
        await this._waitForDirectReads()
        if (!this._demuxer || !this._demuxer._running) {
          this._demuxer = new MessageDemuxer(this.tcpTransport)
          this._demuxer.start()
        }
      } finally {
        this._demuxerStarting = false
      }
    })()
    try {
      await this._demuxerEnablePromise
    } finally {
      this._demuxerEnablePromise = null
    }
  }

  /**
   * Strip the engine-generated `_<index>` suffix from a run instance name.
   *
   * `Configuration::generateRunAppName` appends `_<index>` to the base name; a
   * base name may itself end in `_<digits>`, so only the last group goes.
   * @param {string} instanceName - Run instance name (`<base>_<N>`)
   * @returns {string|null} The candidate base name, or null when there is no
   *   trailing `_<digits>` group.
   */
  _runBaseCandidate (instanceName) {
    const idx = instanceName.lastIndexOf('_')
    if (idx <= 0) return null
    const suffix = instanceName.slice(idx + 1)
    return /^\d+$/.test(suffix) ? instanceName.slice(0, idx) : null
  }

  /**
   * Resolve the topic PROCESS_START/PROCESS_EXIT are published under for this run.
   *
   * A run of an existing registration publishes its process events under the base
   * application's name; an ad-hoc run keeps the instance name. The daemon is asked
   * instead of trusting the name shape: null when the candidate has no live
   * registration behind it (or equals the instance name).
   * @param {string} candidate - Candidate base name
   * @param {string} instanceName - Run instance name
   * @returns {Promise<string|null>} The base topic name, or null
   */
  async _runEventBase (candidate, instanceName) {
    if (!candidate || candidate === instanceName) return null
    try {
      await this.getApp(candidate)
      return candidate
    } catch (_) {
      return null
    }
  }

  /**
   * Wait for an async run to finish over TCP, streaming incremental output.
   *
   * Topic contract (docs/source/engine/AppManagement.md, "Lifecycle events"):
   * PROCESS_START/PROCESS_EXIT of an on-demand run instance are published under
   * its base application's name, while STDOUT and REMOVED keep the `<base>_N`
   * instance name. The wait therefore subscribes the instance name plus — when
   * the run targets a registered application — the base name for START/EXIT.
   *
   * EXIT association: the EXIT payload carries `pid` but no process identity, and
   * the base topic is shared by concurrent sibling runs. START events carry `pid`
   * + `process_uuid` — the wait binds its own pid from the START matching the
   * run's procUid and accepts only an EXIT whose pid matches. An unattributable
   * EXIT never wakes the wait directly: it triggers a getAppOutput probe pinned
   * to the run's procUid, which reports exitCode only once THIS run finished.
   *
   * @param {AppRun} run - AppRun object
   * @param {Function} [stdoutHandler] - Stdout handler callback(data, position)
   * @param {number} [timeout=0] - Max wait time in seconds (0 = unlimited)
   * @returns {Promise<number|null>} Exit code, or null on timeout
   * @throws {AppRemovedError} If the app was removed before its exit was observed.
   * @throws {TransportDisconnectedError} If the transport disconnected while waiting, or the daemon delivered
   * an unparseable exit code.
   */
  async waitForRun (run, stdoutHandler, timeout = 0) {
    if (!run || !run.appName) return null

    let exitCode = null
    let failure = null
    let disconnected = false // transport died — skip unsubscribe cleanup (SDKContract cleanup policy)
    let deliveredUntil = 0 // next-byte offset already delivered
    let done = false
    let boundPid = null // our process pid, bound by a matching START event
    let resolveWait

    const waitPromise = new Promise(resolve => { resolveWait = resolve })

    const deliver = (chunk, pos) => {
      if (!chunk) return
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf-8') : Buffer.from(chunk)
      const end = pos + buf.length
      if (end <= deliveredUntil) return
      let output = buf
      let startPos = pos
      if (pos < deliveredUntil) {
        output = buf.slice(deliveredUntil - pos)
        startPos = deliveredUntil
      }
      deliveredUntil = end
      if (stdoutHandler) {
        try { stdoutHandler(output.toString('utf-8'), startPos) } catch (_) { /* ignore */ }
      }
    }

    // Settle an unattributable EXIT against our process-pinned output. Fire-and-
    // forget so the demuxer keeps dispatching; the pinned procUid makes the answer
    // ours-only (first-writer-wins via done).
    const probeOutput = () => {
      this.getAppOutput(run.appName, 0, 0, 0, run.procUid, 0).then(appOut => {
        if (appOut.output) deliver(appOut.output, 0)
        if (appOut.exitCode !== null && exitCode === null) {
          exitCode = appOut.exitCode
          done = true
          resolveWait()
        }
      }).catch(_ => { /* probe is best-effort */ })
    }

    const onEvent = (event) => {
      if (event.event_type === 'STDOUT') {
        const pos = parseInt(event.data?.position ?? 0, 10) || 0
        deliver(event.data?.output ?? '', pos)
      } else if (event.event_type === 'START') {
        // START payload: pid + process_uuid — bind our pid for EXIT attribution.
        if (run.procUid && event.data?.process_uuid === run.procUid) {
          const pid = parseInt(event.data?.pid, 10)
          if (!isNaN(pid) && pid > 0) boundPid = pid
        }
      } else if (event.event_type === 'EXIT') {
        const eventPid = parseInt(event.data?.pid, 10)
        if (!isNaN(eventPid) && boundPid !== null && eventPid === boundPid) {
          const parsed = parseInt(event.data?.exit_code, 10)
          if (isNaN(parsed)) {
            failure = new TransportDisconnectedError(
              `EXIT event for '${run.appName}' carried an unparseable exit_code: ${event.data?.exit_code}`)
          } else {
            exitCode = parsed
          }
          done = true
          resolveWait()
        } else {
          // Not attributable to this instance (no pid binding yet, or a sibling's
          // EXIT on the shared base topic): never wake on it directly — confirm
          // against our pinned output first.
          probeOutput()
        }
      } else if (event.event_type === 'REMOVED') {
        if (exitCode === null && failure === null) {
          failure = new AppRemovedError(`app '${run.appName}' was removed before its exit was observed`)
        }
        done = true
        resolveWait()
      } else if (event.event_type === EVENT_TYPE_DISCONNECTED) {
        disconnected = true
        if (exitCode === null && failure === null) {
          failure = new TransportDisconnectedError(`transport disconnected while waiting for '${run.appName}' to exit`)
        }
        done = true
        resolveWait()
      }
    }

    // Instance-name surface; the base-name surface is added below when the run
    // targets a registered application (best-effort: a failed base subscription is
    // logged, and a vanished base cascades a REMOVED under the instance name, so
    // the wait cannot hang silently).
    const sub = await this.subscribe(run.appName, ['STDOUT', 'START', 'EXIT', 'REMOVED'], onEvent)
    let baseSubscriptionId = null
    try {
      const baseTopic = await this._runEventBase(this._runBaseCandidate(run.appName), run.appName)
      if (baseTopic) {
        const baseSub = await this.subscribe(baseTopic, ['START', 'EXIT'], onEvent)
        baseSubscriptionId = baseSub.subscription_id
      }
    } catch (err) {
      console.warn(`base event subscription for run '${run.appName}' failed: ${err?.message || err}`)
    }

    try {
      // Backfill output emitted before subscribe took effect
      try {
        const backfill = await this.getAppOutput(run.appName, 0, 0, 0, run.procUid, 0)
        if (backfill.output) {
          deliver(backfill.output, 0)
        }
        if (backfill.exitCode !== null && exitCode === null) {
          exitCode = backfill.exitCode
          done = true
          resolveWait()
        }
      } catch (_) {
        // backfill is best-effort
      }

      if (!done) {
        if (timeout > 0) {
          // Clear the timer once the race settles so an early exit does not pin
          // the Node event loop for the remaining timeout window.
          let timer
          const timeoutPromise = new Promise(resolve => { timer = setTimeout(resolve, timeout * 1000) })
          try {
            await Promise.race([waitPromise, timeoutPromise])
          } finally {
            clearTimeout(timer)
          }
        } else {
          await waitPromise
        }
      }
    } finally {
      // Cleanup policy: after a disconnect the transport is dead — an unsubscribe
      // would silently reconnect and register a never-answered waiter.
      if (!disconnected) {
        try {
          if (sub && sub.subscription_id) {
            await this.unsubscribe(sub.subscription_id)
          }
        } catch (_) { /* ignore */ }
        if (baseSubscriptionId) {
          try {
            await this.unsubscribe(baseSubscriptionId)
          } catch (_) { /* ignore */ }
        }
      }

      // Best-effort delete on a real exit; on REMOVED/disconnect the app is already gone.
      if (exitCode !== null && failure === null) {
        try {
          await this.deleteApp(run.appName)
        } catch (_) { /* ignore */ }
      }
    }

    if (failure !== null) throw failure
    return exitCode
  }
}

export { AppMeshClientTCP, TCPTransport, RequestMessage, ResponseMessage, MessageDemuxer, EVENT_TYPE_DISCONNECTED }
export default AppMeshClientTCP

// ---------------------------------------------------------------------------
