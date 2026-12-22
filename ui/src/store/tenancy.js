import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { effectiveBindings, listNamespaces } from '@/services/tenancy'
import { normalizeEffectiveActions } from '@/utils/namespacePermissions'
import { useUserStore } from '@/store/user'

const STORAGE_KEY = 'appmesh-active-namespace'
const NAMESPACE_NAME_RE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/

function normalizeNamespace(value) {
  const namespace = typeof value === 'string' ? value.trim() : ''
  return namespace && NAMESPACE_NAME_RE.test(namespace) ? namespace : 'default'
}

function loadActiveNamespace() {
  try {
    return normalizeNamespace(localStorage.getItem(STORAGE_KEY))
  } catch {
    return 'default'
  }
}

function saveActiveNamespace(namespace) {
  try {
    localStorage.setItem(STORAGE_KEY, namespace)
  } catch {
    // storage unavailable (private mode): keep the in-memory selection
  }
}

export const useTenancyStore = defineStore('tenancy', () => {
  const activeNamespace = ref(loadActiveNamespace())
  const namespaces = ref([])
  const effectiveActionsResult = ref([])
  const effectiveActionsNamespace = ref('')
  const effectiveActionsLoading = ref(false)
  const effectiveActionsError = ref('')

  const effectiveActions = computed(() =>
    effectiveActionsNamespace.value === activeNamespace.value ? effectiveActionsResult.value : []
  )

  function setActiveNamespace(namespace) {
    const normalized = normalizeNamespace(namespace)
    activeNamespace.value = normalized
    effectiveActionsResult.value = []
    effectiveActionsNamespace.value = ''
    effectiveActionsError.value = ''
    saveActiveNamespace(normalized)
  }

  function setNamespaces(value) {
    namespaces.value = Array.isArray(value) ? value : []
  }

  function fetchNamespaces() {
    return listNamespaces().then((result) => {
      setNamespaces(result)
      return result
    })
  }

  async function fetchEffectiveActions(namespace) {
    const target = normalizeNamespace(namespace)
    const subject = useUserStore().account
    if (!subject) return []
    if (activeNamespace.value === target) {
      effectiveActionsLoading.value = true
      effectiveActionsError.value = ''
    }
    try {
      const result = await effectiveBindings(target, subject)
      if (activeNamespace.value === target) {
        effectiveActionsResult.value = normalizeEffectiveActions(result)
        effectiveActionsNamespace.value = target
        effectiveActionsError.value = ''
      }
      return normalizeEffectiveActions(result)
    } catch (error) {
      if (activeNamespace.value === target) {
        effectiveActionsResult.value = []
        effectiveActionsNamespace.value = target
        effectiveActionsError.value = error?.message || String(error)
      }
      throw error
    } finally {
      if (activeNamespace.value === target) {
        effectiveActionsLoading.value = false
      }
    }
  }

  return {
    activeNamespace,
    namespaces,
    effectiveActions,
    effectiveActionsLoading,
    effectiveActionsError,
    setActiveNamespace,
    setNamespaces,
    fetchNamespaces,
    fetchEffectiveActions
  }
})
