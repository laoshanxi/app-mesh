<template>
  <header class="navbar">
    <hamburger :is-active="sidebar.opened" class="hamburger-container" @toggle-click="toggleSideBar" />

    <breadcrumb class="breadcrumb-container" />

    <div class="right-menu">
      <div class="scope-group" role="group" aria-label="Scope">
        <span class="select-wrap namespace-wrap" :class="{ 'is-invalid': !!namespaceError }">
          <el-tooltip :content="namespaceHint" placement="bottom">
            <span class="select-box">
              <span class="select-sizer" aria-hidden="true">{{ activeNamespace || "default" }}</span>
              <el-select
                :model-value="activeNamespace" class="namespace-select" filterable allow-create
                default-first-option :loading="namespacesLoading"
                aria-label="Active namespace" @change="onNamespaceChange"
              >
                <template #prefix>
                  <el-icon><FolderOpened /></el-icon>
                </template>
                <el-option v-for="ns in namespaceOptions" :key="ns" :label="ns" :value="ns" />
              </el-select>
            </span>
          </el-tooltip>
          <el-tooltip
            v-if="namespaceError" content="Namespace list failed — Retry" placement="bottom"
          >
            <el-button
              class="namespace-retry" type="danger" text circle :icon="RefreshRight"
              :loading="namespacesLoading" :aria-label="`Namespace list failed: ${namespaceError}. Retry`"
              @click="loadNamespaces"
            />
          </el-tooltip>
        </span>

        <el-tooltip v-if="$hasPermission('host-forward')" placement="bottom">
          <template #content>
            <span class="forward-hint">
              <el-icon><component :is="forwardEnabled ? Connection : Monitor" /></el-icon>
              {{ forwardHint }}
            </span>
          </template>
          <span class="select-wrap forward-wrap" :class="{ 'is-forwarding': forwardEnabled }">
            <span class="select-box">
              <span class="select-sizer" aria-hidden="true">{{ displayNode(forward) || "Local" }}</span>
              <el-select
                v-model="forward"
                class="forward-select"
                filterable
                allow-create
                default-first-option
                clearable
                placeholder="Local"
                :loading="clusterNodesLoading"
                aria-label="Select node"
                @change="onForwardTargetChange"
              >
                <template #prefix>
                  <el-icon><Monitor /></el-icon>
                </template>
                <el-option v-for="item in restaurants" :key="item.value" :label="displayNode(item.value)" :value="item.value" />
              </el-select>
            </span>
          </span>
        </el-tooltip>
      </div>

      <span class="nav-divider" aria-hidden="true" />

      <el-tooltip content="Refresh current view" placement="bottom">
        <el-button
          class="navbar-refresh" :icon="Refresh" text circle :loading="loading"
          aria-label="Refresh current view" @click="refresh()"
        />
      </el-tooltip>

      <span class="nav-divider" aria-hidden="true" />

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
import { ElMessage } from 'element-plus'
import { markRaw } from 'vue'
import {
  Refresh,
  RefreshRight,
  ArrowDown,
  User,
  Lock,
  SwitchButton,
  FolderOpened,
  Monitor,
  Connection
} from '@element-plus/icons-vue'
import Breadcrumb from '@/components/Breadcrumb/index.vue'
import Hamburger from '@/components/Hamburger/index.vue'
import { getClient } from '@/utils/appmeshClient'
import { listClusterNodes } from '@/services/cluster'
import { mergeForwardSuggestions, normalizeClusterNodes } from '@/utils/clusterNodes'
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
    SwitchButton,
    FolderOpened,
    Monitor,
    Connection
  },
  data() {
    return {
      Refresh: markRaw(Refresh),
      RefreshRight: markRaw(RefreshRight),
      restaurants: [],
      forwardHistory: [],
      clusterNodes: [],
      clusterNodesLoading: false,
      forward: "",
      forwardEnabled: false,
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
    namespaceHint() {
      const ns = this.activeNamespace || "default";
      if (this.namespaceError) {
        return `Active namespace [${ns}] (namespace list unavailable: ${this.namespaceError})`;
      }
      return `Active namespace [${ns}]`;
    },
    securityPath() {
      if (this.$hasPermission('principal-list')) return '/security/principals';
      if (this.$hasPermission('role-view')) return '/security/roles';
      return '/security/users';
    },
    forwardHint() {
      if (this.forwardEnabled) return `Connected to node ${this.displayNode(this.forwarding)}`;
      return 'Local node';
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
    this.loadClusterNodes();
  },
  methods: {
    displayNode(target) {
      return String(target || '').replace(/:\d+$/, '');
    },
    async loadClusterNodes() {
      const permissions = useUserStore().permissions || [];
      if (!permissions.includes("host-forward")) return;
      this.clusterNodesLoading = true;
      try {
        this.clusterNodes = normalizeClusterNodes(await listClusterNodes());
      } catch {
        // Older daemon or unavailable discovery: keep the local history suggestions.
        this.clusterNodes = [];
      } finally {
        this.clusterNodesLoading = false;
      }
      this.restaurants = this.mergeSuggestions(this.forwardHistory);
    },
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
      this.forward = String(this.forward || '').trim();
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
        ElMessage.success(`Switched to node ${this.displayNode(this.forward)}`);
        this.refresh();

      } catch (error) {
        // Undo the unverified forwarding target on the shared client
        client.forwardingHost = previousForwardingHost;
        // Propagate so the caller resets the selection and shows the toast.
        throw error;
      } finally {
        this.fullscreenLoading = false;
      }
    },

    async disableForward() {
      const client = getClient();
      const previousForwardingHost = client.forwardingHost;
      try {
        this.fullscreenLoading = true;
        client.forwardingHost = null;

        await useSettingsStore().changeSetting({
          key: "forwarding",
          value: ''
        });

        // The remount from refresh() re-reads the cleared store; saved targets
        // stay in the suggestions.
        this.forward = '';
        this.forwardEnabled = false;
        ElMessage.success('Switched back to local node');
        this.refresh();
      } catch (error) {
        client.forwardingHost = previousForwardingHost;
        throw error;
      } finally {
        this.fullscreenLoading = false;
      }
    },

    // Remembered targets keep repeat forwards one click away when discovery is
    // unavailable (standalone daemon without replication, or a 404 from an older one).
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
      this.forwardHistory = history;
      return mergeForwardSuggestions({
        clusterNodes: this.clusterNodes,
        history,
        apiUrls: useSettingsStore().apiUrls || []
      });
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
    async onForwardTargetChange(value) {
      const previousForward = this.forwardEnabled ? this.forwarding : "";
      const target = typeof value === "string" ? value.trim() : "";
      if (!target) {
        if (!this.forwardEnabled) return;
        try {
          await this.disableForward();
        } catch (error) {
          this.forward = previousForward;
          ElMessage.error(`Failed to disable request forwarding: ${error?.message || String(error)}`);
        }
        return;
      }
      if (this.forwardEnabled && target === this.forwarding) return;
      // Picking a host applies it directly: probe, save and reload in one step.
      try {
        await this.enableForward();
      } catch (error) {
        this.forward = previousForward;
        const message = error?.message || String(error);
        if (!error?._toasted) {
          ElMessage.error(`Failed to forward request: ${message}`);
        }
      }
    }
  }
}
</script>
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

  .right-menu {
    float: none;
    margin-left: auto;
    min-width: 0;
    height: 50px;
    display: flex;
    align-items: center;
    padding-right: 16px;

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
      vertical-align: middle;

      .avatar-wrapper {
        display: flex;
        align-items: center;
        gap: 6px;
        cursor: pointer;
        height: 50px;

        .UserName-avatar {
          white-space: nowrap;
          font-size: 14px;
        }

        .arrow-down {
          font-size: 12px;
        }
      }
    }
  }

  .scope-group {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .select-wrap {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex: none;
  }

  .select-box {
    position: relative;
    display: inline-flex;
    align-items: center;
  }

  /* Hidden copy of the current value sets the select width; padding mirrors
     the wrapper's horizontal padding, prefix icon and suffix arrow. */
  .select-sizer {
    visibility: hidden;
    padding: 4px 32px 4px 32px;
    font-size: 14px;
    line-height: 24px;
    white-space: nowrap;
    pointer-events: none;
  }

  .select-box .el-select {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
  }

  .namespace-select :deep(.el-select__prefix),
  .forward-select :deep(.el-select__prefix) {
    color: #909399;
  }

  .namespace-wrap.is-invalid .namespace-select :deep(.el-select__wrapper) {
    box-shadow: 0 0 0 1px var(--el-color-danger) inset;
  }

  .namespace-retry {
    width: 24px;
    height: 24px;
    padding: 0;
  }

  .forward-hint {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .forward-wrap.is-forwarding .forward-select :deep(.el-select__wrapper) {
    background: var(--el-color-primary-light-9);
    box-shadow: 0 0 0 1px var(--el-color-primary) inset;
  }

  .forward-select :deep(.el-select__placeholder) {
    color: #606266;
  }

  .nav-divider {
    flex: none;
    width: 1px;
    height: 20px;
    margin: 0 12px;
    background: var(--el-border-color);
  }

  .navbar-refresh {
    color: #606266;
  }

  @media (max-width: 1200px) {
    .nav-divider {
      margin: 0 8px;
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
      gap: 4px;
      padding: 4px 8px 4px 0;
      box-sizing: border-box;

      .UserName-avatar {
        display: none;
      }
    }

    .nav-divider {
      display: none;
    }
  }
}
</style>
