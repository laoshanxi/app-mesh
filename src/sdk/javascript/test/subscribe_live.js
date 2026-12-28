
import { AppMeshClientTCP } from '../src/appmesh_tcp.js'

let passed = 0
let failed = 0
let skipped = 0

async function assertLive (name, fn) {
  if (!process.env.APPMESH_BEARER_TOKEN) {
    skipped++
    console.log(`  SKIP: ${name} (APPMESH_BEARER_TOKEN not set)`)
    return
  }
  try {
    console.log(`  START: ${name} @${new Date().toISOString().slice(17, 23)}`)
    await fn()
    passed++
    console.log(`  PASS: ${name} @${new Date().toISOString().slice(17, 23)}`)
  } catch (error) {
    failed++
    console.error(`  FAIL: ${name} - ${error.message}`)
  }
}

const bearer = () => process.env.APPMESH_BEARER_TOKEN

function liveTCP () {
  const client = new AppMeshClientTCP(false, ['127.0.0.1', 6062])
  client.setBearerToken(bearer())
  return client
}

const unique = (prefix) => `${prefix}-${Date.now() % 1000000}`

console.log('Subscribe Live Tests')
console.log('='.repeat(50))

await assertLive('live TCP wait_for_run streams stdout', async () => {
  const client = liveTCP()
  try {
    const run = await client.runAppNowait(
      { name: unique('live-js-wait'), command: 'echo live-js-line-1; echo live-js-line-2', shell: true }, 10, 0)
    let out = ''
    const code = await client.waitForRun(run, (data) => { out += data }, 20)
    if (code !== 0) throw new Error(`expected exit 0, got ${code}`)
    if (!out.includes('live-js-line-1') || !out.includes('live-js-line-2')) {
      throw new Error(`stdout not streamed: ${out}`)
    }
  } finally {
    client.close()
  }
})

await assertLive('live TCP file transfer while subscribed', async () => {
  const client = liveTCP()
  try {
    await client.subscribe('*', ['START'], () => {})
    await client.uploadFile('/etc/hosts', '/opt/appmesh/work/share/e2e-js-seed', true)
    await client.downloadFile('/opt/appmesh/work/share/e2e-js-seed', '/tmp/e2e-js-subscribed')
  } finally {
    client.close()
  }
})

await assertLive('live TCP 401 refresh retry', async () => {
  const client = new AppMeshClientTCP(false, ['127.0.0.1', 6062])
  let refreshed = 0
  client.setTokenProvider({
    getAccessToken: async () => (refreshed === 0 ? 'definitely-stale-token' : bearer()),
    canRefresh: () => true,
    refreshAccessToken: async () => { refreshed++; return bearer() }
  })
  try {
    const apps = await client.listApps()
    if (!Array.isArray(apps) || apps.length === 0) throw new Error('no apps visible after refresh replay')
    if (refreshed !== 1) throw new Error(`expected exactly 1 refresh, got ${refreshed}`)
  } finally {
    client.close()
  }
})

console.log(`\nResults: ${passed} passed, ${failed} failed, ${skipped} skipped`)
process.exit(failed > 0 ? 1 : 0)
