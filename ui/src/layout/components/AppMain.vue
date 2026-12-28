<template>
  <main id="main-content" tabindex="-1" class="app-main">
    <router-view :key="key" />
  </main>
</template>

<script>
import { mapState } from 'pinia'
import { useAppStore } from '@/store/app'
export default {
  name: 'AppMain',
  computed: {
    key() {
      return this.$route.path
    },
    ...mapState(useAppStore, ['loading'])
  }
}
</script>

<style scoped>
.app-main {
  height: calc(100vh - 50px);
  width: 100%;
  position: relative;
  overflow-y: auto;
  overflow-x: hidden;
  display: flex;
  flex-direction: column;
  background-color: #ffffff;
}
.fixed-header+.app-main {
  padding-top: 50px;
  height: 100vh;
}
</style>

<style lang="scss">
.el-popup-parent--hidden {
  .fixed-header {
    padding-right: 15px;
  }
}
</style>
