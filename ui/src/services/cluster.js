import { ensureFreshToken } from '@/utils/oidc'
import { requestNonce } from '@/utils/requestNonce'

export async function listClusterNodes() {
  const headers = { Accept: 'application/json', 'X-Nonce': requestNonce() }
  const token = await ensureFreshToken()
  if (token) headers.Authorization = `Bearer ${token}`
  const resp = await fetch('/appmesh/cluster/nodes', { headers })
  if (!resp.ok) throw new Error(`cluster nodes request failed (${resp.status})`)
  return resp.json()
}
