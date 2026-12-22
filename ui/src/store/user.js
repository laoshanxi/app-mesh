import { defineStore } from 'pinia'
import { ref } from 'vue'
import { setUser, getUser, removeUser } from '@/utils/auth'
import { getClient, clearClient } from '@/utils/appmeshClient'
import { passwordLogin, hasSession, clearSession, ensureFreshToken } from '@/utils/oidc'
import { resetRouter } from '@/router'

const persistedUser = getUser()

export const useUserStore = defineStore('user', () => {
  const name = ref(persistedUser?.name || '')
  const account = ref(persistedUser?.account || '')
  const avatar = ref(persistedUser?.avatar || '')
  const permissions = ref(persistedUser?.permissions || '')
  // The bearer was verified against the server this page-load (router guard's
  // once-per-load revalidation). Set by both getInfo and handleLoginSuccess so
  // a fresh login doesn't re-fetch principal + permissions the guard would ask
  // for again milliseconds later.
  const validated = ref(false)

  // Fetch principal + effective permissions and persist the UI session.
  async function handleLoginSuccess() {
    const client = getClient()
    const principal = await client.getCurrentPrincipal()
    const nextName = principal.display_name || principal.principal_id
    const nextAccount = principal.principal_id

    name.value = nextName
    account.value = nextAccount
    avatar.value = ''

    const nextPermissions = await client.getEffectivePermissions()
    permissions.value = nextPermissions
    setUser({ name: nextName, account: nextAccount, avatar: '', permissions: nextPermissions })
    validated.value = true
    return { name: nextName, account: nextAccount, permissions: nextPermissions }
  }

  // password grant against Dex (builtin mode); PKCE logins complete in the router guard (oidc.js).
  function login(userInfo) {
    const { UserName, Password } = userInfo
    return passwordLogin(UserName, Password).then(() => handleLoginSuccess())
  }

  // Validate the stored Dex token and (re)load identity + permissions.
  // Refresh an expired/near-expiry token first so a restored session
  // survives startup instead of bouncing to the login page on a 401.
  async function getInfo() {
    if (!hasSession()) {
      return Promise.reject(new Error('No active session'))
    }
    await ensureFreshToken()
    const principal = await getClient().getCurrentPrincipal()
    if (!principal) {
      return Promise.reject(new Error('Verification failed, please Login again.'))
    }

    name.value = principal.display_name || principal.principal_id
    account.value = principal.principal_id
    avatar.value = ''

    const nextPermissions = await getClient().getEffectivePermissions()
    permissions.value = nextPermissions
    setUser({ name: name.value, account: account.value, avatar: '', permissions: nextPermissions })
    validated.value = true
    return principal
  }

  // Drop the local session; no server-side logout — RP-initiated logout is the IdP portal's job.
  function logout() {
    clearSession()
    getClient().clearBearerToken()
    name.value = ''
    account.value = ''
    avatar.value = ''
    permissions.value = ''
    validated.value = false
    removeUser()
    clearClient() // drop the cached client instance
    resetRouter()
    return Promise.resolve()
  }

  return {
    name,
    account,
    avatar,
    permissions,
    validated,
    login,
    handleLoginSuccess,
    getInfo,
    logout
  }
})
