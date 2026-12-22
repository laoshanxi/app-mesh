import { defineStore } from 'pinia'
import { ref } from 'vue'
import Cookies from 'js-cookie'

export const useAppStore = defineStore('app', () => {
  const sidebar = ref({
    opened: Cookies.get('sidebarStatus') ? !!+Cookies.get('sidebarStatus') : true,
    withoutAnimation: false
  })
  const device = ref('desktop')
  const loading = ref(false)

  function toggleSideBar() {
    sidebar.value.opened = !sidebar.value.opened
    sidebar.value.withoutAnimation = false
    Cookies.set('sidebarStatus', sidebar.value.opened ? 1 : 0)
  }

  function closeSideBar({ withoutAnimation } = {}) {
    Cookies.set('sidebarStatus', 0)
    sidebar.value.opened = false
    sidebar.value.withoutAnimation = withoutAnimation
  }

  function toggleDevice(value) {
    device.value = value
  }

  function setLoading(value) {
    loading.value = value
  }

  return { sidebar, device, loading, toggleSideBar, closeSideBar, toggleDevice, setLoading }
})
