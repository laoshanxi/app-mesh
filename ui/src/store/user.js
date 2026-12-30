import { defineStore } from 'pinia'
import { ref } from 'vue'
import { setUser, getUser, removeUser } from '@/utils/auth'
import { getClient, clearClient } from '@/utils/appmeshClient'
import { hasSession, clearSession, ensureFreshToken, anonymousAccessEnabled } from '@/utils/oidc'
import { resetRouter } from '@/router'

const persistedUser = getUser()

export const useUserStore = defineStore('user', () => {
  const name = ref(persistedUser?.name || '')
  const account = ref(persistedUser?.account || '')
  const avatar = ref(persistedUser?.avatar || '')
  const permissions = ref(persistedUser?.permissions || '')
  const validated = ref(false)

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

  async function getInfo() {
    if (!hasSession()) {
      // Anonymous deployments accept token-less requests; anything else needs a session.
      if (!(await anonymousAccessEnabled())) {
        return Promise.reject(new Error('No active session'))
      }
    } else {
      await ensureFreshToken()
    }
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

  function logout() {
    clearSession()
    getClient().clearBearerToken()
    name.value = ''
    account.value = ''
    avatar.value = ''
    permissions.value = ''
    validated.value = false
    removeUser()
    clearClient()
    resetRouter()
    return Promise.resolve()
  }

  return {
    name,
    account,
    avatar,
    permissions,
    validated,
    handleLoginSuccess,
    getInfo,
    logout
  }
})
