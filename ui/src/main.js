import { createApp } from 'vue'

import 'normalize.css/normalize.css'

// On-demand element-plus: <el-*> components are resolved by unplugin-vue-components
// (see vite.config.js). Only imperative APIs and directives need explicit wiring:
// ElMessage/ElMessageBox are imported where used; v-loading needs its directive.
import { ElLoading } from 'element-plus'
import 'element-plus/es/components/loading/style/css'
import 'element-plus/es/components/message/style/css'
import 'element-plus/es/components/message-box/style/css'

import '@/styles/index.scss'
import App from './App.vue'
import pinia from './store'
import router from './router'
import { hasPermission } from '@/utils/permission'

import '@/permission'

import JsonViewer from 'vue-json-viewer'

import 'virtual:svg-icons-register'
import SvgIcon from '@/components/SvgIcon/index.vue'


const app = createApp(App)

app.directive('loading', ElLoading.directive)
app.use(JsonViewer)
app.use(pinia)
app.use(router)

app.component('SvgIcon', SvgIcon)

app.config.globalProperties.$hasPermission = hasPermission

app.mount('#app')
