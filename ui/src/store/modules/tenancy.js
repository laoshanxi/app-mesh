import { effectiveBindings, listNamespaces } from '@/services/tenancy'
import { normalizeEffectiveActions } from '@/utils/namespacePermissions'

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

const state = {
  activeNamespace: loadActiveNamespace(),
  namespaces: [],
  effectiveActions: [],
  effectiveActionsNamespace: '',
  effectiveActionsLoading: false,
  effectiveActionsError: '',
}

const mutations = {
  SET_ACTIVE_NAMESPACE: (state, namespace) => {
    const normalized = normalizeNamespace(namespace)
    state.activeNamespace = normalized
    state.effectiveActions = []
    state.effectiveActionsNamespace = ''
    state.effectiveActionsError = ''
    saveActiveNamespace(normalized)
  },
  SET_NAMESPACES: (state, namespaces) => {
    state.namespaces = Array.isArray(namespaces) ? namespaces : []
  },
  SET_EFFECTIVE_ACTIONS_LOADING: (state, { namespace, loading }) => {
    if (state.activeNamespace !== namespace) return
    state.effectiveActionsLoading = loading
    if (loading) state.effectiveActionsError = ''
  },
  SET_EFFECTIVE_ACTIONS: (state, { namespace, result }) => {
    if (state.activeNamespace !== namespace) return
    state.effectiveActions = normalizeEffectiveActions(result)
    state.effectiveActionsNamespace = namespace
    state.effectiveActionsError = ''
  },
  SET_EFFECTIVE_ACTIONS_ERROR: (state, { namespace, error }) => {
    if (state.activeNamespace !== namespace) return
    state.effectiveActions = []
    state.effectiveActionsNamespace = namespace
    state.effectiveActionsError = error
  },
}

const actions = {
  setActiveNamespace({ commit }, namespace) {
    commit('SET_ACTIVE_NAMESPACE', namespace)
  },
  fetchNamespaces({ commit }) {
    return listNamespaces().then((namespaces) => {
      commit('SET_NAMESPACES', namespaces)
      return namespaces
    })
  },
  async fetchEffectiveActions({ commit, rootGetters }, namespace) {
    const activeNamespace = normalizeNamespace(namespace)
    const subject = rootGetters.user?.account
    if (!subject) return []
    commit('SET_EFFECTIVE_ACTIONS_LOADING', { namespace: activeNamespace, loading: true })
    try {
      const result = await effectiveBindings(activeNamespace, subject)
      commit('SET_EFFECTIVE_ACTIONS', { namespace: activeNamespace, result })
      return normalizeEffectiveActions(result)
    } catch (error) {
      commit('SET_EFFECTIVE_ACTIONS_ERROR', {
        namespace: activeNamespace,
        error: error?.message || String(error),
      })
      throw error
    } finally {
      commit('SET_EFFECTIVE_ACTIONS_LOADING', { namespace: activeNamespace, loading: false })
    }
  },
}

export default {
  namespaced: true,
  state,
  mutations,
  actions,
}
