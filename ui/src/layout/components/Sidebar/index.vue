<template>
  <nav :class="{ 'has-logo': showLogo }" aria-label="Main navigation">
    <logo v-if="showLogo" :collapse="isCollapse" />
    <el-scrollbar wrap-class="scrollbar-wrapper">
      <el-menu
        :default-active="activeMenu" :collapse="isCollapse" :background-color="variables.menuBg"
        :text-color="variables.menuText" :unique-opened="false" :active-text-color="variables.menuActiveText"
        :collapse-transition="false" mode="vertical"
      >
        <sidebar-item
          v-for="(route, index) in routes" :key="index + route.path" :item="route"
          :base-path="route.path"
        />
      </el-menu>
    </el-scrollbar>
  </nav>
</template>

<script>
import { mapState } from 'pinia'
import Logo from './Logo.vue'
import SidebarItem from './SidebarItem.vue'
import { constantRoutes } from '@/router/index.js'
import { filterRoutes } from '@/utils/permission'
import variables from '@/styles/variables.module.scss'
import { useAppStore } from '@/store/app'
import { useSettingsStore } from '@/store/settings'
import { useUserStore } from '@/store/user'

export default {
  components: { SidebarItem, Logo },
  computed: {
    ...mapState(useAppStore, ['sidebar']),
    ...mapState(useSettingsStore, ['sidebarLogo']),
    routes() {
      return filterRoutes(constantRoutes, useUserStore().permissions)
    },
    activeMenu() {
      const route = this.$route
      const { meta, path } = route
      // if set path, the sidebar will highlight the path you set
      if (meta.activeMenu) {
        return meta.activeMenu
      }
      return path
    },
    showLogo() {
      return this.sidebarLogo
    },
    variables() {
      return variables
    },
    isCollapse() {
      return !this.sidebar.opened
    }
  }
}
</script>
