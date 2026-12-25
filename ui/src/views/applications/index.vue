<template>
  <div class="app-container">
    <h1 class="page-title">
      Applications
      <el-tag size="small" type="warning" effect="plain" class="namespace-tag">
        namespace: {{ activeNamespace }}
      </el-tag>
    </h1>
    <el-row>
      <el-button-group>
        <el-button v-if="canApp('app-reg', 'edit')" type="primary" :icon="Plus" @click="btnClick('register')">
          Add
        </el-button>
        <el-button v-if="canApp('app-reg', 'edit')" type="success" :icon="Edit" :disabled="!isSelected" @click="btnClick('update')">
          Edit
        </el-button>
        <el-button v-if="canApp('app-delete', 'delete')" type="danger" :icon="Delete" :disabled="!isSelected" @click="btnClick('delete')">
          Delete
        </el-button>
      </el-button-group>

      <el-button-group>
        <!-- daemon enable = start/restart now: block only an enabled app with a live process -->
        <el-button v-if="canApp('app-control', 'control')" type="success" :icon="Open" :disabled="!isSelected || !!(isEnabled && currentRow && currentRow.pid)" @click="btnClick('enable')">
          Enable
        </el-button>
        <el-button
          v-if="canApp('app-control', 'control')"
          type="warning" :icon="TurnOff" :disabled="!isSelected || !isEnabled"
          @click="btnClick('disable')"
        >
          Disable
        </el-button>
        <el-button
          v-if="canApp('app-control', 'control')"
          :icon="Refresh" :disabled="!isSelected || !isEnabled"
          @click="btnClick('restart')"
        >
          Restart
        </el-button>
      </el-button-group>
    </el-row>
    <el-row class="fill-row">
      <el-table
        ref="appTable" :key="tableKey" v-loading="listLoading" :data="list" element-loading-text="Loading" border
        style="width: 100%" height="100%" class="fix-table" :fit="true" highlight-current-row show-overflow-tooltip
        @current-change="currentRowChange"
      >
        <el-table-column label="Name" min-width="230" :show-overflow-tooltip="false">
          <template #default="scope">
            <el-icon
              v-if="scope.row.health === 0" role="img" aria-label="Healthy"
              style="color: #85ce61; font-size: 18px; vertical-align: middle"
            >
              <SuccessFilled />
            </el-icon>
            <el-icon
              v-else-if="isIdleStandby(scope.row)"
              title="standby (last run exited 0)" role="img" aria-label="Standby"
              style="color: #909399; font-size: 18px; vertical-align: middle"
            >
              <Clock />
            </el-icon>
            <el-icon
              v-else role="img" aria-label="Unhealthy"
              style="color: #f56c6c; font-size: 18px; vertical-align: middle"
            >
              <WarningFilled />
            </el-icon>

            <el-link
              underline="always"
              :title="scope.row.desc" role="button" tabindex="0"
              style="display: inline; white-space: normal; word-break: break-all; vertical-align: middle"
              @click="showDetail()" @keydown.enter.prevent="showDetail()" @keyup.space.prevent="showDetail()"
            >
              {{ scope.row.name }}
            </el-link>
            <span v-if="scope.row.docker_image" :title="'Docker application: ' + scope.row.docker_image">
              <svg-icon icon-class="Docker" class-name="docker-app-icon" />
            </span>
          </template>
        </el-table-column>
        <el-table-column label="Owner" min-width="90">
          <template #default="scope">
            {{ formatEmpty(scope.row.owner_display_name || scope.row.owner_principal_id) }}
          </template>
        </el-table-column>
        <el-table-column class-name="status-col" label="Enabled" min-width="90">
          <template #default="scope">
            <el-icon
              v-if="scope.row.enabled" role="img" aria-label="Enabled"
              style="color: #85ce61; font-size: 18px; vertical-align: middle"
            >
              <SuccessFilled />
            </el-icon>
            <span v-else>-</span>
          </template>
        </el-table-column>

        <el-table-column label="PID" min-width="80">
          <template #default="scope">
            <span v-if="scope.row.pstree">
              <el-link underline="always" :title="scope.row.pstree">
                {{ formatEmpty(scope.row.pid) }}
              </el-link>
            </span>
            <span v-else>-</span>
          </template>
        </el-table-column>
        <el-table-column label="User" min-width="100">
          <template #default="scope">
            {{ formatEmpty(scope.row.pid_user) }}
          </template>
        </el-table-column>
        <el-table-column label="Memory" min-width="90">
          <template #default="scope">
            {{ formatMemory(scope.row.memory) }}
          </template>
        </el-table-column>
        <el-table-column label="%Cpu" min-width="80">
          <template #default="scope">
            {{ formatCpu(scope.row.cpu) }}
          </template>
        </el-table-column>
        <el-table-column label="Return" min-width="80">
          <template #default="scope">
            {{ formatEmpty(scope.row.return_code) }}
          </template>
        </el-table-column>
        <el-table-column label="Starts" min-width="80">
          <template #default="scope">
            {{ formatEmpty(scope.row.starts) }}
          </template>
        </el-table-column>
        <el-table-column label="Age" min-width="90">
          <template #default="scope">
            {{ formatEmpty(scope.row.age) }}
          </template>
        </el-table-column>
        <el-table-column label="Duration" min-width="100">
          <template #default="scope">
            {{ formatEmpty(scope.row.duration) }}
          </template>
        </el-table-column>
        <el-table-column prop="last_start_time" label="Last Start Time" min-width="210">
          <template #default="scope">
            <span v-if="scope.row.last_start_time">
              <template v-if="canApp('app-output-view', 'output')">
                <el-link
                  underline="always" title="Show log" role="button" tabindex="0" @click="showLog(scope.row)"
                  @keydown.enter.prevent="showLog(scope.row)" @keyup.space.prevent="showLog(scope.row)"
                >
                  <el-icon><Document /></el-icon>
                  <el-icon style="margin-right: 5px"><Clock /></el-icon>
                  {{ formatDate(scope.row.last_start_time) }}
                </el-link>
              </template>
              <template v-else>
                <el-icon><Document /></el-icon>
                <el-icon style="margin-right: 5px"><Clock /></el-icon>
                {{ formatDate(scope.row.last_start_time) }}
              </template>
            </span>
            <span v-else>-</span>
          </template>
        </el-table-column>
        <el-table-column label="Command" min-width="200" show-overflow-tooltip>
          <template #default="scope">
            {{ formatEmpty(scope.row.command) }}
          </template>
        </el-table-column>
        <template #empty>
          <list-empty :error="listError" @retry="fetchData" />
        </template>
      </el-table>
    </el-row>

    <el-drawer v-model="registerFormVisible" class="right-drawer" size="50%">
      <template #header><span>{{ drawerTitle }}</span></template>
      <app-reg :prop-form="selectedForm" @close="registerFormVisible = false" @success="regSuccess()" />
    </el-drawer>

    <!-- show application detail -->
    <el-drawer v-model="isShowDetail" size="50%">
      <template #header>
        <span>
          <el-icon><ViewIcon /></el-icon>
          &nbsp;&nbsp;{{ currentRow ? currentRow.name : "Please select one application" }}
          <svg-icon v-if="currentRow && currentRow.docker_image" icon-class="Docker" class-name="docker-app-icon" />
        </span>
      </template>
      <div v-loading="isLoadingDetail" class="detail-card">
        <app-detail :record="currentRow" />
      </div>
    </el-drawer>

    <!-- show application logs -->
    <el-drawer v-model="isShowLog" size="50%">
      <template #header>
        <span>
          <el-icon><Document /></el-icon>
          &nbsp;&nbsp;{{ currentRow ? currentRow.name : "Please select one application" }}
        </span>
      </template>
      <div v-loading="isLoadingLog" style="height: 100%; overflow: hidden">
        <app-log
          ref="appLog" :loginfo="appLogInfo" :app="currentRow" @start-loading="isLoadingLog = true"
          @loading-done="logChange"
        />
      </div>
    </el-drawer>
  </div>
</template>

<script>
import applications from "@/services/applications";
import { formatEmpty, formatMemory, formatCpu, formatDate } from "@/utils";
import { markRaw } from 'vue'
import { Plus, Edit, Delete, Open, TurnOff, Refresh, View as ViewIcon, Document, Clock, SuccessFilled, WarningFilled } from "@element-plus/icons-vue";
import AppDetail from "./appDetail/index.vue";
import AppLog from "./appLog/index.vue";
import AppReg from "./appReg/index.vue";
import ListEmpty from "@/components/ListEmpty/index.vue";
import { hasAppPermission } from "@/utils/namespacePermissions";
import { useTenancyStore } from "@/store/tenancy";
import { useUserStore } from "@/store/user";

export default {
  components: {
    AppDetail,
    AppLog,
    AppReg,
    ListEmpty,
    SuccessFilled, WarningFilled, ViewIcon, Document, Clock,
  },
  data() {
    return {
      Plus: markRaw(Plus), Edit: markRaw(Edit), Delete: markRaw(Delete), Open: markRaw(Open), TurnOff: markRaw(TurnOff),
      Refresh: markRaw(Refresh),
      isShowLog: false,
      isLoadingLog: false,
      appLogInfo: null,
      isLoadingDetail: false,
      isShowDetail: false,
      isSelected: false,
      isEnabled: false,
      tableKey: 0,
      list: null,
      listLoading: true,
      listError: false,
      application: null,
      currentRow: null,
      formLabelWidth: "100px",
      registerFormVisible: false,
      selectedForm: {},
      drawerTitle: "Add Application"
    };
  },
  computed: {
    activeNamespace() {
      return useTenancyStore().activeNamespace || "default";
    },
    effectiveActions() {
      return useTenancyStore().effectiveActions || [];
    },
    legacyPermissions() {
      return useUserStore().permissions || [];
    },
  },
  watch: {
    activeNamespace() {
      this.loadEffectiveActions();
      this.fetchData();
    },
  },
  created() {
    this.loadEffectiveActions();
    this.fetchData();
  },
  methods: {
    canApp(legacyPermission, action) {
      return hasAppPermission(this.legacyPermissions, this.effectiveActions, legacyPermission, action);
    },
    loadEffectiveActions() {
      useTenancyStore().fetchEffectiveActions(this.activeNamespace).catch(() => {});
    },
    formatEmpty,
    formatMemory,
    formatCpu,
    formatDate,
    // An enabled app between runs (no live process, last exit 0) is standing by
    // for its next schedule, not unhealthy; only failed runs keep the alarm color.
    isIdleStandby(row) {
      return row.enabled && !row.pid && row.return_code === 0;
    },
    logChange(loginfo) {
      this.isLoadingLog = false;
      this.appLogInfo = loginfo;
    },
    regSuccess() {
      this.registerFormVisible = false;
      this.fetchData();
    },
    showDetail() {
      this.isShowDetail = true;
    },
    showLog(curRow) {
      this.appLogInfo = null;
      this.currentRow = curRow;
      if (this.$refs["appLog"]) {
        this.$refs["appLog"].initCurPage();
      }
      this.isShowLog = true;
      if (!curRow.stdout_file_count) {
        return;
      }
      this.getAppLogByName(this.currentRow.name);
    },

    btnClick(action) {
      switch (action) {
        case "register": {
          this.selectedForm = {};
          this.registerFormVisible = true;
          this.drawerTitle = "Add Application";
          return;
        }
        case "update": {
          this.selectedForm = this.currentRow;
          this.registerFormVisible = true;
          this.drawerTitle = "Edit Application";
          return;
        }
        case "delete": {
          applications.removeApp(this);
          return;
        }
        case "enable": {
          applications.enableApp(this);
          return;
        }
        case "disable": {
          applications.disableApp(this);
          return;
        }
        case "restart": {
          applications.restartApp(this);
          return;
        }
      }
    },

    currentRowChange(currentRow, _oldCurrentRow) {
      this.currentRow = currentRow;
      if (!currentRow) {
        this.isSelected = false;
        this.isEnabled = false;
        return;
      }
      this.isSelected = true;
      this.isEnabled = !!currentRow.enabled;
    },
    fetchData() {
      applications.getAppList(this);
    },
    getAppByName(name) {
      applications.getAppByName(this, name);
    },
    getAppLogByName(name) {
      applications.getAppLogByName(this, name, 0);
    },
  },
};
</script>
<style lang="scss" scoped>
.el-row {
  margin-bottom: 8px;
}

.namespace-tag {
  margin-left: 8px;
  vertical-align: middle;
}

/* Flex-fill: page fills app-main; the table row fills the rest. No pixel heights. */
.app-container {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  min-height: 0;
}

.app-container > .el-row.fill-row {
  flex: 1 1 auto;
  min-height: 0;
  margin-bottom: 0;
  /* el-row is a wrapping row-flex container: a height:100% child inside it resolves
     against content height and overflows. Block layout keeps the percentage chain
     so the table's horizontal scrollbar pins to the bottom of the viewport. */
  display: block;
}

:deep(.fix-table) {
  height: 100% !important;
}

/* keep cell links on one line so show-overflow-tooltip can ellipsis them */
:deep(.el-table .cell .el-link) {
  white-space: nowrap;
}

.el-input {
  width: 200px;
  margin-right: 10px;
}

.register-card {
  height: calc(100vh - 136px) !important;
  overflow-y: auto;
}

.register-card .el-input {
  width: 350px;
  margin-right: 10px;
}

/* the register/edit form manages its own flex layout — no body padding, single scroll */
:deep(.right-drawer .el-drawer__body) {
  padding: 0;
  overflow: hidden;
}

.detail-card {
  height: 100%;
  overflow-y: auto;
}

.docker-icon {
  width: 26px;
  height: 18px;
}

.docker-app-icon {
  width: 18px;
  height: 18px;
  margin-left: 6px;
  vertical-align: middle;
}
</style>
