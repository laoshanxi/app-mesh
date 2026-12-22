import { useAppStore } from '@/store/app'

export default {
  computed: {
    device() {
      return useAppStore().device
    }
  },
  mounted() {
    // iOS menu click triggers mouseleave (vue-element-admin#1135)
    this.fixBugIniOS()
  },
  methods: {
    fixBugIniOS() {
      const $subMenu = this.$refs.subMenu
      if ($subMenu) {
        const handleMouseleave = $subMenu.handleMouseleave
        $subMenu.handleMouseleave = (e) => {
          if (this.device === 'mobile') {
            return
          }
          handleMouseleave(e)
        }
      }
    }
  }
}
