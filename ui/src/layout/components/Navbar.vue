<template>
  <header class="navbar">
    <hamburger :is-active="sidebar.opened" class="hamburger-container" @toggle-click="toggleSideBar" />

    <breadcrumb class="breadcrumb-container" />

    <div class="right-menu">
      <el-button
        :icon="Refresh" text :loading="loading" title="Refresh" aria-label="Refresh"
        @click="refresh()"
      />

      <span class="namespace-label">Namespace</span>
      <el-select
        :model-value="activeNamespace" size="small" class="namespace-select" filterable allow-create
        default-first-option :loading="namespacesLoading" :title="namespaceTitle"
        aria-label="Active namespace" @change="onNamespaceChange"
      >
        <el-option v-for="ns in namespaceOptions" :key="ns" :label="ns" :value="ns" />
      </el-select>
      <el-button
        v-if="$hasPermission('policy-view')" text size="small" :icon="Setting"
        title="Manage namespaces" aria-label="Manage namespaces"
        @click="$router.push('/namespaces')"
      />
      <el-button
        v-if="namespaceError" class="namespace-retry" type="danger" text size="small"
        :loading="namespacesLoading" :aria-label="`Namespace list failed: ${namespaceError}. Retry`"
        @click="loadNamespaces"
      >
        Namespace list failed — Retry
      </el-button>

      <template v-if="$hasPermission('host-forward')">
        <el-tooltip :content="forwardHint" placement="bottom">
          <el-input
            v-model="forward"
            size="small"
            class="forward-input"
            :class="{ 'forward-idle': forwardIdle, 'forward-failed': forwardIdle && !!forwardFailed }"
            placeholder="Forward to host"
            clearable
            list="forward-suggestions"
            @input="forwardFailed = null"
            @clear="forwardFailed = null"
          >
            <template #append>
              <!-- model-value only: the toggle must not show the new state before
                   the confirm dialog and probe succeed (the handlers commit it). -->
              <el-switch :model-value="forwardEnabled" size="small" @change="handleSwitchChange" />
            </template>
          </el-input>
        </el-tooltip>
        <datalist id="forward-suggestions">
          <option v-for="item in restaurants" :key="item.value" :value="item.value" />
        </datalist>
      </template>

      <el-dropdown class="avatar-container" trigger="click">
        <div class="avatar-wrapper">
          <el-avatar shape="circle" :size="30" :src="avatar">
            <el-icon><User /></el-icon>
          </el-avatar>
          <span class="UserName-avatar">{{ name }}</span>
          <el-icon class="arrow-down"><ArrowDown /></el-icon>
        </div>
        <template #dropdown>
          <el-dropdown-menu class="user-dropdown">
            <router-link v-if="$hasPermission(['principal-list', 'role-view', 'principal-set'])" :to="securityPath">
              <el-dropdown-item>
                <el-icon><Lock /></el-icon>Security
              </el-dropdown-item>
            </router-link>
            <el-dropdown-item divided @click="logout">
              <el-icon><SwitchButton /></el-icon>Log Out
            </el-dropdown-item>
          </el-dropdown-menu>
        </template>
      </el-dropdown>
    </div>
  </header>
</template>

<script>
import { mapState } from 'pinia'
import { ElMessage, ElMessageBox } from 'element-plus'
import { markRaw } from 'vue'
import { Refresh, ArrowDown, User, Lock, SwitchButton, Setting } from '@element-plus/icons-vue'
import Breadcrumb from '@/components/Breadcrumb/index.vue'
import Hamburger from '@/components/Hamburger/index.vue'
import { getClient } from '@/utils/appmeshClient'
import { useAppStore } from '@/store/app'
import { useSettingsStore } from '@/store/settings'
import { useUserStore } from '@/store/user'
import { useTenancyStore } from '@/store/tenancy'

const NAMESPACE_NAME_RE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;

export default {
  components: {
    Breadcrumb,
    Hamburger,
    ArrowDown,
    User,
    Lock,
    SwitchButton
  },
  data() {
    return {
      Refresh: markRaw(Refresh),
      Setting: markRaw(Setting),
      restaurants: [],
      forward: "",
      forwardEnabled: false,
      // Last failed probe message (null = none): keeps the dead-target state
      // visible after the transient toast fades.
      forwardFailed: null,
      fullscreenLoading: false,
      namespacesLoading: false,
      namespaceError: ""
    };
  },
  computed: {
    ...mapState(useAppStore, ['sidebar', 'loading']),
    ...mapState(useUserStore, ['avatar', 'name']),
    ...mapState(useSettingsStore, ['forwarding']),
    ...mapState(useTenancyStore, ['activeNamespace', 'namespaces']),
    namespaceOptions() {
      const names = new Set(["default"]);
      for (const item of this.namespaces || []) {
        const name = typeof item === "string" ? item : item?.name;
        if (name) names.add(name);
      }
      if (this.activeNamespace) names.add(this.activeNamespace);
      return Array.from(names).sort((a, b) =>
        a === "default" ? -1 : b === "default" ? 1 : a.localeCompare(b)
      );
    },
    namespaceTitle() {
      return this.namespaceError
        ? `Active namespace (namespace list unavailable: ${this.namespaceError})`
        : "Active namespace";
    },
    securityPath() {
      if (this.$hasPermission('principal-list')) return '/security/principals';
      if (this.$hasPermission('role-view')) return '/security/roles';
      return '/security/users';
    },
    // A typed target with the switch off looks armed but requests stay local;
    // the amber border and hint say forwarding is inactive.
    forwardIdle() {
      return !!this.forward.trim() && !this.forwardEnabled;
    },
    forwardHint() {
      if (this.forwardIdle) {
        return this.forwardFailed
          ? `Not forwarding — probing [${this.forward.trim()}] failed: ${this.forwardFailed}. ` +
            'Fix the target (bare host, or host:6060 for the HTTPS API) and toggle again.'
          : 'Not forwarding — requests go to this node. Toggle the switch to forward.';
      }
      return 'Request Forwarding (port defaults to 6060)';
    }
  },
  created() {
    this.forward = this.forwarding;
    this.forwardEnabled = !!this.forward;
    let history = [];
    try {
      history = JSON.parse(localStorage.getItem("appmesh-forward-history") || "[]");
    } catch {
      // corrupted history is dropped
    }
    this.restaurants = this.mergeSuggestions(history);
    this.loadNamespaces();
  },
  methods: {
    async loadNamespaces() {
      const permissions = useUserStore().permissions || [];
      // GET /appmesh/namespaces requires policy-view; other users can still type
      // a namespace granted to them through a binding.
      if (!permissions.includes("policy-view")) return;
      this.namespacesLoading = true;
      this.namespaceError = "";
      try {
        await useTenancyStore().fetchNamespaces();
        this.namespaceError = "";
      } catch (error) {
        this.namespaceError = error?.message || String(error);
      } finally {
        this.namespacesLoading = false;
      }
    },
    async onNamespaceChange(value) {
      const next = String(value || "").trim() || "default";
      if (!NAMESPACE_NAME_RE.test(next)) {
        ElMessage.error("Namespace must be a DNS label: lower-case letters, digits, and hyphens.");
        return;
      }
      if (next === this.activeNamespace) return;
      await useTenancyStore().setActiveNamespace(next);
      this.refresh();
    },
    refresh() {
      this.$router.replace({
        path: '/refresh',
        query: { t: Date.now() }
      });
    },

    async enableForward() {
      this.forward = this.forward.trim();
      if (!this.forward) {
        throw new Error('Forward target cannot be empty');
      }
      // No port -> default to 6060, the agent HTTPS entry the browser SDK talks
      // HTTP to; the JS SDK has no browser-capable TCP transport (6062).
      if (!this.forward.includes(":")) {
        this.forward = `${this.forward}:6060`;
      }

      const client = getClient();
      const previousForwardingHost = client.forwardingHost;

      try {
        await ElMessageBox.confirm(
          `Forward requests to [${this.forward}]?`,
          'Confirm',
          {
            confirmButtonText: 'Yes',
            cancelButtonText: 'No',
            type: 'warning'
          }
        );

        this.fullscreenLoading = true;

        client.forwardingHost = this.forward;
        // Probe: the bearer is forwarded unchanged; the target re-validates it against the same issuer.
        await client.getCurrentPrincipal();
        await useSettingsStore().changeSetting({
          key: "forwarding",
          value: this.forward
        });

        this.forwardEnabled = true;
        this.rememberForwardTarget(this.forward);
        ElMessage.success('Forward request successful');
        this.refresh();

      } catch (error) {
        // Undo the unverified forwarding target on the shared client
        client.forwardingHost = previousForwardingHost;
        // Propagate so the switch handler resets the toggle; it owns the toast.
        throw error;
      } finally {
        this.fullscreenLoading = false;
      }
    },

    async disableForward() {
      try {
        await ElMessageBox.confirm(
          'Disable request forwarding?',
          'Confirm',
          {
            confirmButtonText: 'Yes',
            cancelButtonText: 'No',
            type: 'warning'
          }
        );

        this.fullscreenLoading = true;
        getClient().forwardingHost = null;

        await useSettingsStore().changeSetting({
          key: "forwarding",
          value: ''
        });

        // The remount from refresh() re-reads the cleared store, and the
        // datalist (apiUrls) keeps the target one click away.
        this.forward = '';
        this.forwardEnabled = false;
        ElMessage.success('Disable forward successful');
        this.refresh();
      } catch (error) {
        if (error === 'cancel') { // element-plus rejects user cancel/close with exactly 'cancel'
          throw 'cancel';
        }
        throw error;
      } finally {
        this.fullscreenLoading = false;
      }
    },

    // The cluster has no node-registry API yet; remembered targets keep repeat
    // forwards one click away until one exists.
    rememberForwardTarget(target) {
      let history = [];
      try {
        history = JSON.parse(localStorage.getItem("appmesh-forward-history") || "[]");
      } catch {
        // corrupted history is dropped
      }
      history = [target, ...history.filter((item) => item !== target)].slice(0, 8);
      try {
        localStorage.setItem("appmesh-forward-history", JSON.stringify(history));
      } catch {
        // storage unavailable (private mode): suggestions just stay static
      }
      this.restaurants = this.mergeSuggestions(history);
    },
    mergeSuggestions(history) {
      const urls = useSettingsStore().apiUrls || [];
      const seen = new Set();
      const merged = [];
      for (const item of [...history.map((value) => ({ value })), ...urls]) {
        if (item.value && !seen.has(item.value)) {
          seen.add(item.value);
          merged.push(item);
        }
      }
      return merged;
    },

    querySearch(queryString, callback) {
      const results = queryString
        ? this.restaurants.filter(item => this.createFilter(queryString)(item))        : this.restaurants;
      callback(results);
    },

    createFilter(queryString) {
      return (restaurant) => {
        return restaurant?.value?.toLowerCase().indexOf(queryString.toLowerCase()) === 0;
      };
    },
    toggleSideBar() {
      useAppStore().toggleSideBar()
    },
    async logout() {
      // Cleanup must never strand the user in an authenticated view.
      try {
        await useUserStore().logout()
      } catch (error) {
        console.error('Logout cleanup failed:', error)
        ElMessage.warning('Logout cleanup failed — reloading to the login page.')
      }
      this.$router.push(`/login?redirect=${this.$route.fullPath}`).catch(() => {
        // a concurrent navigation already moved the router; the session is cleared
      })
    },
    async handleSwitchChange(value) {
      const oldForward = this.forward;

      try {
        if (!value) {
          await this.disableForward();
        } else {
          if (oldForward) {
            this.forward = oldForward;
          }
          await this.enableForward();
        }
        this.forwardFailed = null;
      } catch (error) {
        this.forward = oldForward;

        if (error === 'cancel') { // element-plus rejects user cancel/close with exactly 'cancel'
          // user cancelled — ignore; forwardEnabled was never flipped (model-value
          // binding), so the switch already shows the still-active state.
        } else {
          // Keep the failure visible beyond the toast: a rejected target with the
          // switch off otherwise reads as "forwarding on" while requests stay local.
          this.forwardFailed = error?.message || String(error);
          if (!error?._toasted) {
            ElMessage.error(`Failed to forward request: ${this.forwardFailed}`);
          }
        }
      }
    }
  }
}
</script>
<style>
.el-button--text {
  color: #606266;
}
</style>
<style lang="scss" scoped>
.navbar {
  height: 50px;
  overflow: visible;
  position: relative;
  display: flex;
  align-items: center;
  background: #fff;
  box-shadow: 0 1px 4px rgba(0, 21, 41, .08);

  .hamburger-container {
    line-height: 46px;
    height: 100%;
    float: left;
    cursor: pointer;
    transition: background .3s;
    -webkit-tap-highlight-color: transparent;

    &:hover {
      background: rgba(0, 0, 0, .025)
    }
  }

  .breadcrumb-container {
    float: left;
  }

  .namespace-label {
    color: #606266;
    font-size: 12px;
    margin-right: 6px;
    white-space: nowrap;
  }

  .namespace-select {
    width: 170px;
    margin-right: 12px;
  }

  .forward-input {
    width: 260px;
    margin-right: 12px;

    &.forward-idle :deep(.el-input__wrapper) {
      box-shadow: 0 0 0 1px var(--el-color-warning) inset;
    }

    &.forward-failed :deep(.el-input__wrapper) {
      box-shadow: 0 0 0 1px var(--el-color-danger) inset;
    }
  }

  .right-menu {
    float: none;
    margin-left: auto;
    min-width: 0;
    height: 50px;
    display: flex;
    align-items: center;

    @media (max-width: 1200px) {
      .namespace-label {
        display: none;
      }

      .namespace-select {
        width: 130px;
      }

      .forward-input {
        width: 180px;
      }
    }

    .right-menu-item {
      display: inline-block;
      padding: 0 8px;
      height: 100%;
      font-size: 18px;
      color: #5a5e66;
      vertical-align: text-bottom;

      &.hover-effect {
        cursor: pointer;
        transition: background .3s;

        &:hover {
          background: rgba(0, 0, 0, .025)
        }
      }
    }

    .avatar-container {
      margin-right: 30px;
      vertical-align: middle;

      .avatar-wrapper {
        display: flex;
        align-items: center;
        gap: 6px;
        cursor: pointer;
        height: 50px;

        .UserName-avatar {
          white-space: nowrap;
        }

        .arrow-down {
          font-size: 12px;
        }
      }
    }
  }

  @media (max-width: 768px) {
    height: auto;
    min-height: 50px;

    .breadcrumb-container {
      display: none;
    }

    .right-menu {
      height: auto;
      min-height: 50px;
      flex-wrap: wrap;
      justify-content: flex-end;
      gap: 4px;
      padding: 4px 4px 4px 0;
      box-sizing: border-box;

      .namespace-select {
        width: 110px;
        margin-right: 0;
      }

      .forward-input {
        width: 140px;
        min-width: 110px;
        flex: 1 1 140px;
        margin-right: 0;
      }

      .avatar-container {
        margin-right: 4px;
      }

      .UserName-avatar {
        display: none;
      }
    }
  }

  @media (max-width: 480px) {
    .right-menu {
      .namespace-select {
        width: 100px;
      }

      .namespace-retry {
        width: 100%;
        justify-content: flex-end;
        font-size: 11px;
      }

      .forward-input {
        flex-basis: 110px;
      }
    }
  }
}
</style>
