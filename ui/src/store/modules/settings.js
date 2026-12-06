import defaultSettings from '@/settings'
import { setDataLocalStorage, getDataLocalStorage } from '@/utils/localStorage'
import constants from '@/utils/constants'

const { showSettings, fixedHeader, sidebarLogo, forwarding, title } = defaultSettings

const state = {
  forwarding: getDataLocalStorage(constants.FORWARDING) || forwarding,
  apiUrls: getDataLocalStorage(constants.API_URLS),
  showSettings: showSettings,
  fixedHeader: fixedHeader,
  sidebarLogo: sidebarLogo,
  title: title,
}

const mutations = {
  CHANGE_SETTING: (state, { key, value }) => {
    if (Object.prototype.hasOwnProperty.call(state, key)) {
      state[key] = value
    }
    if (key == "forwarding") {
      if (state.apiUrls == null) {
        state.apiUrls = getDataLocalStorage(constants.API_URLS);
      }
      if (!Array.isArray(state.apiUrls)) {
        state.apiUrls = [];
      }
      // The datalist suggestions come straight from this history: non-empty targets
      // only, deduped case-insensitively, most recent first, capped at 16.
      const target = typeof value === 'string' ? value.trim() : '';
      state.apiUrls = state.apiUrls
        .map((item) => (typeof item?.value === 'string' ? item.value.trim() : ''))
        .filter((v) => v !== '');
      if (target !== '') {
        state.apiUrls = [
          target,
          ...state.apiUrls.filter((v) => v.toLowerCase() !== target.toLowerCase())
        ];
      }
      state.apiUrls = state.apiUrls.slice(0, 16).map((v) => ({ value: v }));
      setDataLocalStorage(constants.API_URLS, state.apiUrls);
      setDataLocalStorage(constants.FORWARDING, value);
    }
  }
}

const actions = {
  changeSetting({ commit }, data) {
    commit('CHANGE_SETTING', data);
  }
}

export default {
  namespaced: true,
  state,
  mutations,
  actions
}
