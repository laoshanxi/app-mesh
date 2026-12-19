const getters = {
  sidebar: state => state.app.sidebar,
  device: state => state.app.device,
  avatar: state => state.user.avatar,
  name: state => state.user.name,
  forwarding: state => state.settings.forwarding,
  apiUrls: state => state.settings.apiUrls,
  loading: state => state.app.loading,
  user: state => state.user,
  validated: state => state.user.validated,
  activeNamespace: state => state.tenancy.activeNamespace,
  namespaces: state => state.tenancy.namespaces,
  effectiveActions: state => state.tenancy.effectiveActionsNamespace === state.tenancy.activeNamespace
    ? state.tenancy.effectiveActions
    : [],
  effectiveActionsLoading: state => state.tenancy.effectiveActionsLoading,
  effectiveActionsError: state => state.tenancy.effectiveActionsError,
}
export default getters
