import { defineStore } from 'pinia'
import { ref } from 'vue'
import defaultSettings from '@/settings'
import { setDataLocalStorage, getDataLocalStorage } from '@/utils/localStorage'
import constants from '@/utils/constants'

export const useSettingsStore = defineStore('settings', () => {
  const forwarding = ref(getDataLocalStorage(constants.FORWARDING) || defaultSettings.forwarding)
  const apiUrls = ref(getDataLocalStorage(constants.API_URLS))
  const showSettings = ref(defaultSettings.showSettings)
  const fixedHeader = ref(defaultSettings.fixedHeader)
  const sidebarLogo = ref(defaultSettings.sidebarLogo)
  const title = ref(defaultSettings.title)

  function changeSetting({ key, value }) {
    if (key === 'forwarding') {
      forwarding.value = value
      if (apiUrls.value == null) {
        apiUrls.value = getDataLocalStorage(constants.API_URLS)
      }
      if (!Array.isArray(apiUrls.value)) {
        apiUrls.value = []
      }
      // The datalist suggestions come straight from this history: non-empty targets
      // only, deduped case-insensitively, most recent first, capped at 16.
      const target = typeof value === 'string' ? value.trim() : ''
      apiUrls.value = apiUrls.value
        .map((item) => (typeof item?.value === 'string' ? item.value.trim() : ''))
        .filter((v) => v !== '')
      if (target !== '') {
        apiUrls.value = [
          target,
          ...apiUrls.value.filter((v) => v.toLowerCase() !== target.toLowerCase())
        ]
      }
      apiUrls.value = apiUrls.value.slice(0, 16).map((v) => ({ value: v }))
      setDataLocalStorage(constants.API_URLS, apiUrls.value)
      setDataLocalStorage(constants.FORWARDING, value)
    }
  }

  return { forwarding, apiUrls, showSettings, fixedHeader, sidebarLogo, title, changeSetting }
})
