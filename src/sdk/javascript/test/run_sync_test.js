
import http from 'http'
import msgpack from 'msgpack-lite'
import { AppMeshClient, AppMeshError, AppMeshRequestError, CONSTANTS } from '../src/appmesh.js'
import { AppMeshClientTCP } from '../src/appmesh_tcp.js'

let passed = 0
let failed = 0

async function assert (name, fn) {
  try {
    await fn()
    passed++
    console.log(`  PASS: ${name}`)
  } catch (error) {
    failed++
    console.error(`  FAIL: ${name} - ${error.message}`)
  }
}

const PAGE = CONSTANTS.SYNC_RUN_OUTPUT_PAGE_BYTES

const SPLIT_PAGE_1 = Buffer.concat([Buffer.alloc(PAGE - 1, 0x61), Buffer.from([0xe4])])
const SPLIT_PAGE_2 = Buffer.concat([Buffer.from([0xb8, 0xad]), Buffer.alloc(PAGE - 3, 0x62), Buffer.from([0xc3])])
const SPLIT_PAGE_3 = Buffer.concat([Buffer.from([0xa9]), Buffer.from('end')])

// Continuation pages carry X-Output-Position continuing from the sync reply; a raw
// page ({ body, headers }) serves headers exactly as configured instead.
function continuationReplies (script, make) {
  let position = parseInt(script.first.headers?.['X-Output-Position'], 10)
  return script.pages.map(page => {
    const body = Buffer.isBuffer(page) ? page : page.body
    const headers = {}
    if (Buffer.isBuffer(page)) {
      if (Number.isFinite(position)) {
        position += body.length
        headers['X-Output-Position'] = String(position)
      }
    } else {
      Object.assign(headers, page.headers)
    }
    return make(body, headers)
  })
}

function startMockServer (script) {
  const log = []
  let position = parseInt(script.first.headers?.['X-Output-Position'], 10)
  script.pageHeaders = script.pages.map(page => {
    const header = {}
    if (Number.isFinite(position)) {
      position += page.length
      header['X-Output-Position'] = String(position)
    }
    return header
  })
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1')
    req.resume()
    req.on('end', () => {
      if (req.method === 'POST' && url.pathname === '/appmesh/apps/run' &&
          url.searchParams.get('sync') === '1') {
        const first = script.first
        log.push({ method: 'POST', path: url.pathname })
        res.writeHead(200, {
          'Content-Type': `text/plain; charset=${first.charset || 'utf-8'}`,
          'X-Exit-Code': String(first.exitCode),
          ...first.headers
        })
        res.end(first.body)
      } else if (req.method === 'GET' && url.pathname === `/appmesh/apps/${script.runName}/output`) {
        const position = Number(url.searchParams.get('stdout_position'))
        log.push({ method: 'GET', path: url.pathname, position })
        const page = script.pages.shift()
        res.writeHead(200, { 'Content-Type': 'text/plain', ...script.pageHeaders.shift() })
        res.end(page)
      } else if (req.method === 'DELETE' && url.pathname === `/appmesh/apps/${script.runName}`) {
        log.push({ method: 'DELETE', path: url.pathname })
        res.writeHead(script.deleteStatus || 200, { 'Content-Type': 'application/json' })
        res.end('{}')
      } else {
        log.push({ method: req.method, path: url.pathname })
        res.writeHead(404, { 'Content-Type': 'application/json' })
        res.end('{"message": "Not Found"}')
      }
    })
  })
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve({ server, log })))
}

function makeHttpScriptedClient (script) {
  const first = script.first
  const responses = [
    {
      status: 200,
      headers: { 'content-type': `text/plain; charset=${first.charset || 'utf-8'}`, 'x-exit-code': String(first.exitCode), ...first.headers },
      data: first.body
    },
    ...continuationReplies(script, (body, headers) => ({
      status: 200, headers: { 'content-type': 'text/plain', ...headers }, data: body
    })),
    { status: script.deleteStatus || 200, headers: {}, data: {} }
  ]
  const client = new AppMeshClient('http://127.0.0.1:1')
  const log = []
  client._request = async (method, path, body, options) => {
    log.push({
      method: method.toUpperCase(), path, params: options?.params,
      position: options?.params?.stdout_position, responseType: options?.config?.responseType
    })
    const response = responses.shift()
    if (!response) throw new Error(`unexpected request ${method} ${path}`)
    if (response.status < 200 || response.status >= 300) throw new AppMeshError('failed', response.status, response.data)
    return response
  }
  return { client, log }
}

function makeScriptedTcpClient (script) {
  const first = script.first
  const frames = [
    {
      http_status: 200,
      body_msg_type: `text/plain; charset=${first.charset || 'utf-8'}`,
      headers: { 'X-Exit-Code': String(first.exitCode), ...first.headers },
      body: first.body
    },
    ...continuationReplies(script, (body, headers) => ({ http_status: 200, body_msg_type: 'text/plain', headers, body })),
    { http_status: script.deleteStatus || 200, body_msg_type: 'application/json', headers: {}, body: Buffer.from('{}') }
  ]
  const client = new AppMeshClientTCP(false)
  const log = []
  client.tcpTransport = {
    connected: () => true,
    connect: async () => {},
    sendMessage: data => {
      const frame = msgpack.decode(data)
      log.push({
        method: frame.http_method, path: frame.request_uri, params: frame.query,
        position: frame.query?.stdout_position
      })
    },
    receiveMessage: async () => msgpack.encode(frames.shift() || { http_status: 500, body: Buffer.from('{}') })
  }
  return { client, log }
}

console.log('=== runApp output paging (no daemon) ===\n')

const transports = [
  ['HTTP', makeHttpScriptedClient],
  ['TCP', makeScriptedTcpClient]
]

for (const [label, make] of transports) {
  const plain = {
    runName: 'run-plain',
    first: { body: Buffer.from('hello world'), exitCode: 3, headers: {} },
    pages: []
  }
  await assert(`${label}: untruncated output is returned unchanged and the run is not touched`, async () => {
    const { client, log } = make(plain)
    const calls = []
    const exitCode = await client.runApp({ command: 'echo hello world', shell: true }, (out, pos) => calls.push([out, pos]), 10, 20)
    if (exitCode !== 3) throw new Error(`expected exit code 3, got ${exitCode}`)
    if (calls.length !== 1 || calls[0][0] !== 'hello world' || calls[0][1] !== 0) {
      throw new Error(`expected one handler call with the body, got ${JSON.stringify(calls)}`)
    }
    if (log.length !== 1 || log[0].method !== 'POST') throw new Error(`expected only the sync run request, got ${JSON.stringify(log)}`)
    if (label === 'HTTP' && log[0].responseType !== 'arraybuffer') {
      throw new Error(`expected the reply as raw bytes, got ${log[0].responseType}`)
    }
  })

  await assert(`${label}: untruncated output with no stdout handler still resolves the exit code`, async () => {
    const { client } = make(plain)
    const exitCode = await client.runApp({ command: 'echo hello world', shell: true }, null, 10, 20)
    if (exitCode !== 3) throw new Error(`expected exit code 3, got ${exitCode}`)
  })

  await assert(`${label}: runApp without a positive lifecycle leaves it off the wire`, async () => {
    const { client } = make(plain)
    const seen = []
    client._request = async (method, path, body, options) => {
      seen.push(options?.params || {})
      return { status: 200, headers: {}, data: Buffer.alloc(0) }
    }
    await client.runApp({ command: 'who', shell: true }, null, 10)
    if ('lifecycle' in seen[0]) {
      throw new Error(`expected no lifecycle query, got ${JSON.stringify(seen[0])}`)
    }
    await client.runApp({ command: 'who', shell: true }, null, 10, 25)
    if (String(seen[1].lifecycle) !== '25') {
      throw new Error(`expected explicit lifecycle 25, got ${JSON.stringify(seen[1])}`)
    }
    await client.runApp({ command: 'who', shell: true }, null, 10, 0)
    if ('lifecycle' in seen[2]) {
      throw new Error(`expected lifecycle 0 to be omitted, got ${JSON.stringify(seen[2])}`)
    }
  })

  const utf8SinglePage = {
    runName: 'run-utf8-single',
    first: { body: Buffer.from('中中中中', 'utf8'), exitCode: 0, headers: {} },
    pages: []
  }
  await assert(`${label}: untruncated single-page output over maxOutputBytes rejects before handler`, async () => {
    const { client } = make(utf8SinglePage)
    const calls = []
    let thrown = null
    try {
      await client.runApp({ command: 'x', shell: true }, (out) => calls.push(out), 10, 20, 10)
    } catch (error) {
      thrown = error
    }
    if (!(thrown instanceof AppMeshRequestError)) {
      throw new Error(`expected AppMeshRequestError, got ${thrown}`)
    }
    if (thrown.statusCode !== 200) throw new Error(`expected status 200, got ${thrown.statusCode}`)
    if (!thrown.message.includes('maxOutputBytes=10 (12 bytes)')) {
      throw new Error(`unexpected message: ${thrown.message}`)
    }
    if (thrown.message.includes('600 seconds')) {
      throw new Error(`single-page error must not claim 600s retention: ${thrown.message}`)
    }
    if (calls.length !== 0) throw new Error('stdoutHandler must not be called when over ceiling')
  })

  await assert(`${label}: untruncated single-page output equal to maxOutputBytes succeeds`, async () => {
    const { client } = make(utf8SinglePage)
    const calls = []
    const exitCode = await client.runApp({ command: 'x', shell: true }, (out) => calls.push(out), 10, 20, 12)
    if (exitCode !== 0) throw new Error(`expected exit code 0, got ${exitCode}`)
    if (calls.length !== 1 || calls[0] !== '中中中中') {
      throw new Error(`expected decoded output, got ${JSON.stringify(calls)}`)
    }
  })

  const multi = {
    runName: 'run-multi',
    first: {
      body: SPLIT_PAGE_1, exitCode: 0,
      headers: {
        'X-Output-Truncated': '1', 'X-Output-Position': String(PAGE), 'X-App-Name': 'run-multi'
      }
    },
    pages: [SPLIT_PAGE_2, SPLIT_PAGE_3, Buffer.alloc(0)]
  }
  await assert(`${label}: multi-page output is joined as bytes, offsets follow the position headers, run deleted`, async () => {
    const { client, log } = make(multi)
    const calls = []
    const exitCode = await client.runApp({ command: 'x', shell: true }, (out, pos) => calls.push([out, pos]), 10, 20)
    if (exitCode !== 0) throw new Error(`expected exit code 0, got ${exitCode}`)
    if (calls.length !== 1 || calls[0][1] !== 0) throw new Error(`expected a single handler call at position 0, got ${JSON.stringify(calls)}`)
    const out = calls[0][0]
    const expectedLength = SPLIT_PAGE_1.length + SPLIT_PAGE_2.length + SPLIT_PAGE_3.length - 3
    if (out.length !== expectedLength) throw new Error(`expected ${expectedLength} characters, got ${out.length}`)
    if (!out.endsWith('éend')) throw new Error(`expected the split multi-byte characters to survive, got tail ${JSON.stringify(out.slice(-8))}`)
    if (out[PAGE - 1] !== '中') throw new Error(`expected U+4E2D right after page 1, got ${JSON.stringify(out[PAGE - 1])}`)
    if (out.includes('\uFFFD')) throw new Error('expected no replacement characters')
    const gets = log.filter(e => e.method === 'GET')
    // The 4-byte final text page is short, not the end: the client only stops at the empty page.
    const offsets = [
      SPLIT_PAGE_1.length, SPLIT_PAGE_1.length + SPLIT_PAGE_2.length,
      SPLIT_PAGE_1.length + SPLIT_PAGE_2.length + SPLIT_PAGE_3.length
    ]
    if (gets.map(e => e.position).join(',') !== offsets.join(',')) {
      throw new Error(`expected byte offsets ${offsets}, got ${JSON.stringify(gets)}`)
    }
    if (!log.some(e => e.method === 'DELETE' && e.path === `/appmesh/apps/run-multi`)) throw new Error('expected the run to be deleted')
    if (log[log.length - 1].method !== 'DELETE') throw new Error('expected the delete to be the last request')
  })

  const exact = {
    runName: 'run-exact',
    first: {
      body: Buffer.alloc(PAGE, 0x63), exitCode: 7,
      headers: { 'X-Output-Truncated': '1', 'X-Output-Position': String(PAGE), 'X-App-Name': 'run-exact' }
    },
    pages: [Buffer.alloc(0)]
  }
  await assert(`${label}: exactly one page reads an empty second page and still deletes the run`, async () => {
    const { client, log } = make(exact)
    const calls = []
    const exitCode = await client.runApp({ command: 'x', shell: true }, (out) => calls.push(out), 10, 20)
    if (exitCode !== 7) throw new Error(`expected exit code 7, got ${exitCode}`)
    if (calls.length !== 1 || calls[0].length !== PAGE) throw new Error(`expected one handler call with one page, got ${calls.length} calls`)
    if (log.filter(e => e.method === 'GET').length !== 1) throw new Error('expected exactly one output request')
    if (!log.some(e => e.method === 'DELETE')) throw new Error('expected the run to be deleted')
  })

  const over = {
    runName: 'run-over',
    first: {
      body: Buffer.alloc(PAGE, 0x64), exitCode: 0,
      headers: { 'X-Output-Truncated': '1', 'X-Output-Position': String(PAGE), 'X-App-Name': 'run-over' }
    },
    pages: [Buffer.alloc(PAGE, 0x64), Buffer.alloc(PAGE, 0x64)]
  }
  await assert(`${label}: output past maxOutputBytes rejects and the run is kept`, async () => {
    const { client, log } = make(over)
    const calls = []
    let thrown = null
    try {
      await client.runApp({ command: 'x', shell: true }, (out) => calls.push(out), 10, 20, PAGE + 1024)
    } catch (error) {
      thrown = error
    }
    if (!(thrown instanceof AppMeshRequestError)) {
      throw new Error(`expected AppMeshRequestError, got ${thrown === null ? 'no error' : `${thrown.name}: ${thrown.message}`}`)
    }
    if (thrown.statusCode !== 200) throw new Error(`expected status 200 on the error, got ${thrown.statusCode}`)
    if (!thrown.message.includes('maxOutputBytes=' + (PAGE + 1024)) || !thrown.message.includes("'run-over'") ||
        !thrown.message.includes('600 seconds')) {
      throw new Error(`expected the message to name the ceiling, the run and the retention, got: ${thrown.message}`)
    }
    if (calls.length !== 0) throw new Error('expected the handler not to be called with a partial result')
    if (log.some(e => e.method === 'DELETE')) throw new Error('expected the run to be kept')
    if (!log.some(e => e.method === 'GET')) throw new Error(`expected paging to have started, got ${JSON.stringify(log)}`)
  })

  const ceilingBelowFirstPage = {
    runName: 'run-first',
    first: {
      body: Buffer.alloc(PAGE, 0x65), exitCode: 0,
      headers: { 'X-Output-Truncated': '1', 'X-Output-Position': String(PAGE), 'X-App-Name': 'run-first' }
    },
    pages: []
  }
  await assert(`${label}: a ceiling below the first page rejects without paging or deleting`, async () => {
    const { client, log } = make(ceilingBelowFirstPage)
    let thrown = null
    try {
      await client.runApp({ command: 'x', shell: true }, null, 10, 20, 1024)
    } catch (error) {
      thrown = error
    }
    if (!(thrown instanceof AppMeshRequestError)) throw new Error(`expected AppMeshRequestError, got ${thrown}`)
    if (log.length !== 1) throw new Error(`expected only the sync run request, got ${JSON.stringify(log)}`)
  })

  const overOnLastPage = {
    runName: 'run-tail',
    first: {
      body: Buffer.alloc(PAGE, 0x66), exitCode: 0,
      headers: { 'X-Output-Truncated': '1', 'X-Output-Position': String(PAGE), 'X-App-Name': 'run-tail' }
    },
    pages: [Buffer.alloc(2048, 0x66)]
  }
  await assert(`${label}: the ceiling is checked on the short final page`, async () => {
    const { client, log } = make(overOnLastPage)
    let thrown = null
    try {
      await client.runApp({ command: 'x', shell: true }, null, 10, 20, PAGE + 1024)
    } catch (error) {
      thrown = error
    }
    if (!(thrown instanceof AppMeshRequestError)) throw new Error(`expected AppMeshRequestError, got ${thrown}`)
    if (log.some(e => e.method === 'DELETE')) throw new Error('expected the run to be kept')
  })

  const deleteFails = {
    runName: 'run-keep',
    deleteStatus: 500,
    first: {
      body: SPLIT_PAGE_1, exitCode: 1,
      headers: { 'X-Output-Truncated': '1', 'X-Output-Position': String(PAGE), 'X-App-Name': 'run-keep' }
    },
    pages: [SPLIT_PAGE_3, Buffer.alloc(0)]
  }
  await assert(`${label}: a failed run deletion does not affect the result`, async () => {
    const { client, log } = make(deleteFails)
    const warnings = []
    const originalWarn = console.warn
    console.warn = (...args) => warnings.push(args.join(' '))
    let exitCode
    try {
      exitCode = await client.runApp({ command: 'x', shell: true }, null, 10, 20)
    } finally {
      console.warn = originalWarn
    }
    if (exitCode !== 1) throw new Error(`expected exit code 1, got ${exitCode}`)
    if (!log.some(e => e.method === 'DELETE')) throw new Error('expected the delete to have been attempted')
    if (warnings.length !== 1 || !warnings[0].includes("'run-keep'")) throw new Error(`expected one warning about the run, got ${JSON.stringify(warnings)}`)
  })

  const latin = {
    runName: 'run-latin',
    first: {
      body: Buffer.from('café', 'latin1'), charset: 'iso-8859-1', exitCode: 0,
      headers: { 'X-Output-Truncated': '1', 'X-Output-Position': '4', 'X-App-Name': 'run-latin' }
    },
    pages: [Buffer.from(' finé', 'latin1'), Buffer.alloc(0)]
  }
  await assert(`${label}: paged output is decoded in the charset of the first reply`, async () => {
    const { client } = make(latin)
    const calls = []
    await client.runApp({ command: 'x', shell: true }, (out) => calls.push(out), 10, 20)
    if (calls.length !== 1 || calls[0] !== 'café finé') throw new Error(`expected 'café finé', got ${JSON.stringify(calls)}`)
  })

  const rawMissingHeader = {
    runName: 'run-raw-tail',
    first: {
      body: Buffer.alloc(PAGE, 0x67), exitCode: 0,
      headers: { 'X-Output-Truncated': '1', 'X-Output-Position': String(PAGE), 'X-App-Name': 'run-raw-tail' }
    },
    pages: [
      { body: Buffer.from('tail'), headers: {} },
      { body: Buffer.alloc(0), headers: { 'X-Output-Position': String(PAGE + 4) } }
    ]
  }
  await assert(`${label}: a continuation page without a position header advances by page length with a warning`, async () => {
    const { client, log } = make(rawMissingHeader)
    const warnings = []
    const originalWarn = console.warn
    console.warn = (...args) => warnings.push(args.join(' '))
    let exitCode
    try {
      exitCode = await client.runApp({ command: 'x', shell: true }, null, 10, 20)
    } finally {
      console.warn = originalWarn
    }
    if (exitCode !== 0) throw new Error(`expected exit code 0, got ${exitCode}`)
    const positions = log.filter(e => e.method === 'GET').map(e => e.position)
    if (positions.join(',') !== [PAGE, PAGE + 4].join(',')) {
      throw new Error(`expected positions ${[PAGE, PAGE + 4]}, got ${JSON.stringify(positions)}`)
    }
    if (warnings.filter(w => w.includes('X-Output-Position')).length !== 1) {
      throw new Error(`expected one missing-header warning, got ${JSON.stringify(warnings)}`)
    }
  })

  const dockerCursor = {
    runName: 'run-docker',
    first: {
      body: Buffer.alloc(PAGE, 0x68), exitCode: 4,
      headers: { 'X-Output-Truncated': '1', 'X-Output-Position': String(PAGE), 'X-App-Name': 'run-docker' }
    },
    pages: [
      { body: Buffer.from('ns'), headers: { 'X-Output-Position': String(PAGE + 4096) } },
      { body: Buffer.alloc(0), headers: { 'X-Output-Position': String(PAGE + 4096) } }
    ]
  }
  await assert(`${label}: the cursor follows the position header even when it advances past the body bytes`, async () => {
    const { client, log } = make(dockerCursor)
    const exitCode = await client.runApp({ command: 'x', shell: true }, null, 10, 20)
    if (exitCode !== 4) throw new Error(`expected exit code 4, got ${exitCode}`)
    const positions = log.filter(e => e.method === 'GET').map(e => e.position)
    if (positions.join(',') !== [PAGE, PAGE + 4096].join(',')) {
      throw new Error(`expected positions ${[PAGE, PAGE + 4096]}, got ${JSON.stringify(positions)}`)
    }
  })
}

await assert('runAppNowait and runAppStream omit lifecycle unless the caller passes a positive one', async () => {
  const seen = []
  let streamOptions = null
  const client = new AppMeshClient('http://127.0.0.1:1')
  client._request = async (method, path, body, options) => {
    seen.push(options?.params || {})
    return { status: 200, headers: {}, data: { name: 'run-async', process_uuid: 'proc-1' } }
  }
  client.deleteApp = async () => true
  client.followOutput = async function * (name, opts) {
    streamOptions = opts
  }

  await client.runAppNowait({ command: 'who', shell: true }, 10)
  if ('lifecycle' in seen[0]) throw new Error(`expected no lifecycle in nowait, got ${JSON.stringify(seen[0])}`)
  await client.runAppNowait({ command: 'who', shell: true }, 10, 25)
  if (seen[1].lifecycle !== 25) throw new Error(`expected explicit lifecycle 25, got ${JSON.stringify(seen[1])}`)
  await client.runAppNowait({ command: 'who', shell: true }, 10, 0)
  if ('lifecycle' in seen[2]) throw new Error(`expected lifecycle 0 to be omitted, got ${JSON.stringify(seen[2])}`)
  await client.runAppNowait({ command: 'who', shell: true }, 10, -5)
  if ('lifecycle' in seen[3]) throw new Error(`expected lifecycle -5 to be omitted, got ${JSON.stringify(seen[3])}`)

  for await (const _ of client.runAppStream('who', 10)) {  }
  if ('lifecycle' in seen[4]) throw new Error(`expected no lifecycle in stream, got ${JSON.stringify(seen[4])}`)
  if (streamOptions.timeout !== 10) throw new Error(`expected stream timeout 10, got ${streamOptions.timeout}`)

  for await (const _ of client.runAppStream('who', 10, 25)) {  }
  if (seen[5].lifecycle !== 25) throw new Error(`expected explicit stream lifecycle 25, got ${JSON.stringify(seen[5])}`)
  if (streamOptions.timeout !== 25) throw new Error(`expected stream timeout 25, got ${streamOptions.timeout}`)
})

await assert('waitForRun deletes the run only after the drained empty end-of-output page', async () => {
  const client = new AppMeshClient('http://127.0.0.1:1')
  const seen = []
  const replies = [
    { status: 200, headers: { 'x-output-position': '14' }, data: 'partial output' },
    { status: 200, headers: { 'x-output-position': '14', 'x-exit-code': '0' }, data: '' }
  ]
  let deletes = 0
  client._request = async (method, path, body, options) => {
    if (method === 'post' && path === '/appmesh/apps/run') {
      seen.push({ run: options?.params })
      return { status: 200, headers: {}, data: { name: 'run-async', process_uuid: 'proc-1' } }
    }
    if (method === 'get' && path === '/appmesh/apps/run-async/output') {
      seen.push({ position: options?.params?.stdout_position })
      return replies.shift()
    }
    if (method === 'delete' && path === '/appmesh/apps/run-async') {
      deletes += 1
      return { status: 200, headers: {}, data: {} }
    }
    throw new Error(`unexpected request ${method} ${path}`)
  }

  const run = await client.runAppNowait({ command: 'x', shell: true }, 60, 0)
  if ('lifecycle' in seen[0].run) throw new Error(`expected lifecycle 0 to be omitted, got ${JSON.stringify(seen[0].run)}`)
  const calls = []
  const code = await client.waitForRun(run, (out, pos) => calls.push([out, pos]), 20)

  if (code !== 0) throw new Error(`expected exit code 0, got ${code}`)
  if (calls.length !== 1 || calls[0][0] !== 'partial output' || calls[0][1] !== 0) {
    throw new Error(`expected one handler call with the first page only, got ${JSON.stringify(calls)}`)
  }
  const positions = seen.slice(1).map(e => e.position)
  if (positions.join(',') !== '0,14') throw new Error(`expected poll positions 0,14, got ${JSON.stringify(positions)}`)
  if (deletes !== 1) throw new Error(`expected exactly one delete after the drain, got ${deletes}`)
})

await assert('waitForRun surfaces a failed output query with its HTTP status and error body', async () => {
  const client = new AppMeshClient('http://127.0.0.1:1')
  let outputRequests = 0
  client._request = async (method, path) => {
    if (method === 'post' && path === '/appmesh/apps/run') {
      return { status: 200, headers: {}, data: { name: 'run-async', process_uuid: 'proc-1' } }
    }
    if (method === 'get' && path === '/appmesh/apps/run-async/output') {
      outputRequests += 1
      // Same shape _request raises for non-2xx: message from the body, status and raw body kept.
      throw new AppMeshError('daemon exploded', 503, 'daemon exploded')
    }
    throw new Error(`unexpected request ${method} ${path}`)
  }

  const run = await client.runAppNowait({ command: 'x', shell: true }, 60)
  const calls = []
  const error = await client.waitForRun(run, (out) => calls.push(out), 20).then(() => null, e => e)

  if (!(error instanceof AppMeshError)) throw new Error(`expected AppMeshError, got ${error}`)
  if (error.statusCode !== 503) throw new Error(`expected status 503, got ${error.statusCode}`)
  if (error.responseData !== 'daemon exploded') throw new Error(`expected the error body, got ${JSON.stringify(error.responseData)}`)
  if (calls.length !== 0) throw new Error('the error body must not reach the stdout handler')
  if (outputRequests !== 1) throw new Error(`expected a single failed output query, got ${outputRequests}`)
})

const wire = await startMockServer({
  runName: 'run-wire',
  first: {
    body: Buffer.concat([Buffer.alloc(PAGE - 3, 0x61), Buffer.from('中')]), exitCode: 0,
    headers: { 'X-Output-Truncated': '1', 'X-Output-Position': String(PAGE), 'X-App-Name': 'run-wire' }
  },
  pages: [Buffer.from(' done'), Buffer.alloc(0)]
})
const wireClient = new AppMeshClient(`http://127.0.0.1:${wire.server.address().port}`)
const wireCalls = []
const wireExit = await wireClient.runApp({ command: 'x', shell: true }, (out) => wireCalls.push(out), 10, 20)
await assert('HTTP wire: paged run is joined, offsets follow the position headers and the run deleted', async () => {
  if (wireExit !== 0) throw new Error(`expected exit code 0, got ${wireExit}`)
  if (wireCalls.length !== 1 || !wireCalls[0].endsWith('a中 done')) throw new Error(`unexpected output tail ${JSON.stringify(wireCalls[0]?.slice(-8))}`)
  const gets = wire.log.filter(e => e.method === 'GET')
  const positions = gets.map(e => e.position)
  if (gets.length !== 2 || positions.join(',') !== [PAGE, PAGE + 5].join(',') ||
      gets[0].path !== '/appmesh/apps/run-wire/output') {
    throw new Error(`expected GETs at offsets ${[PAGE, PAGE + 5]}, got ${JSON.stringify(wire.log)}`)
  }
  if (wire.log[wire.log.length - 1].method !== 'DELETE') throw new Error(`expected a delete, got ${JSON.stringify(wire.log)}`)
})
wire.server.close()

console.log(`\n=== Results: ${passed} passed, ${failed} failed ===`)
process.exit(failed > 0 ? 1 : 0)
