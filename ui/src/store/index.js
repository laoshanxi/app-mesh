import { createStore } from 'vuex'
import getters from './getters'
import app from './modules/app'
import settings from './modules/settings'
import user from './modules/user'
import tenancy from './modules/tenancy'

const store = createStore({
  modules: {
    app,
    settings,
    user,
    tenancy
  },
  getters
})

export default store
