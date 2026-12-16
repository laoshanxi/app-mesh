<template>
  <div v-loading="loading" class="app-container">
    <h1 class="page-title">Configuration</h1>
    <el-row>
      <el-col :span="24">
        <el-tabs ref="tabs" v-model="activeTab" type="border-card">
          <el-tab-pane v-if="$hasPermission('config-view')" name="config" style="min-width: 600px">
            <template #label>
              <span>
                <el-icon><Setting /></el-icon> Configuration
              </span>
            </template>
            <!-- config-set holders edit; viewers get the same page read-only -->
            <el-form
              ref="form" class="config-form" :model="form" :rules="rules" label-width="220px" size="small"
              :disabled="!$hasPermission('config-set')"
            >
              <el-collapse v-model="activeNames">
                <el-collapse-item name="1">
                  <template #title>
                    <el-icon style="margin-right: 8px;"><Setting /></el-icon>
                    Basic
                  </template>
                  <el-form-item label="Version" prop="Version">
                    <el-input v-model="form.Version" :readonly="true" :disabled="true" />
                  </el-form-item>
                  <el-form-item label="Log level" prop="BaseConfig.LogLevel">
                    <el-select v-model="form.BaseConfig.LogLevel" placeholder="Please select">
                      <el-option v-for="item in options" :key="item.value" :label="item.label" :value="item.value">
                        <el-tooltip :content="item.description" placement="right">
                          <span>{{ item.label }}</span>
                        </el-tooltip>
                      </el-option>
                    </el-select>
                  </el-form-item>
                  <el-form-item label="Schedule period seconds" prop="BaseConfig.ScheduleIntervalSeconds">
                    <el-input-number v-model="form.BaseConfig.ScheduleIntervalSeconds" />
                  </el-form-item>
                  <el-form-item label="Default exec user" prop="BaseConfig.DefaultExecUser">
                    <el-input v-model="form.BaseConfig.DefaultExecUser" />
                  </el-form-item>

                  <el-form-item label="Disable exec user" prop="BaseConfig.DisableExecUser">
                    <el-switch
                      v-model="form.BaseConfig.DisableExecUser" active-text="Yes" :active-value="true"
                      inactive-text="No" :inactive-value="false"
                    />
                  </el-form-item>

                  <el-form-item label="Working dir" prop="BaseConfig.WorkingDirectory">
                    <el-input v-model="form.BaseConfig.WorkingDirectory" />
                  </el-form-item>
                  <el-form-item label="Posix timezone" prop="BaseConfig.PosixTimezone">
                    <el-input v-model="form.BaseConfig.PosixTimezone" :readonly="true" :disabled="true" />
                    <el-tooltip content="Requires restart to take effect" placement="right">
                      <el-icon class="field-hint"><InfoFilled /></el-icon>
                    </el-tooltip>
                  </el-form-item>
                </el-collapse-item>

                <el-collapse-item name="2">
                  <template #title>
                    <el-icon style="margin-right: 8px;"><Connection /></el-icon>
                    Web
                  </template>
                  <el-form-item label="Rest enabled" prop="REST.RestEnabled">
                    <el-switch
                      v-model="form.REST.RestEnabled" active-text="Yes" :active-value="true" inactive-text="No"
                      :inactive-value="false"
                    />
                  </el-form-item>
                  <el-form-item label="Worker threads (0 = auto)" prop="REST.WorkerThreads">
                    <el-input-number v-model="form.REST.WorkerThreads" :min="0" />
                  </el-form-item>
                  <el-form-item label="Transport IO threads (0 = auto)" prop="REST.TransportIoThreads">
                    <el-input-number v-model="form.REST.TransportIoThreads" :min="0" />
                  </el-form-item>
                  <el-form-item label="CORS disabled" prop="REST.CorsDisabled">
                    <el-switch
                      v-model="form.REST.CorsDisabled" active-text="Yes" :active-value="true"
                      inactive-text="No" :inactive-value="false"
                    />
                  </el-form-item>
                  <el-form-item label="CORS allowed origins" prop="REST.CorsAllowOrigins">
                    <el-select
                      v-model="form.REST.CorsAllowOrigins" multiple filterable allow-create default-first-option
                      :reserve-keyword="false" style="width: 100%"
                      placeholder="e.g. https://app.example.com (empty = no CORS headers)"
                    />
                  </el-form-item>
                  <el-form-item label="CSRF allowed origins" prop="REST.CsrfAllowedOrigins">
                    <el-select
                      v-model="form.REST.CsrfAllowedOrigins" multiple filterable allow-create default-first-option
                      :reserve-keyword="false" style="width: 100%"
                      placeholder="e.g. https://ui.example.com (empty = same-origin only)"
                    />
                  </el-form-item>
                  <el-form-item label="Request replay protection" prop="REST.RequestReplayProtection">
                    <el-select v-model="form.REST.RequestReplayProtection">
                      <el-option label="off" value="off" />
                      <el-option label="audit" value="audit" />
                      <el-option label="enforce" value="enforce" />
                    </el-select>
                  </el-form-item>
                  <el-form-item label="Request signature" prop="REST.RequestSignature">
                    <el-select v-model="form.REST.RequestSignature">
                      <el-option label="off" value="off" />
                      <el-option label="audit" value="audit" />
                      <el-option label="enforce" value="enforce" />
                    </el-select>
                  </el-form-item>
                  <el-form-item label="Request replay window (seconds)" prop="REST.RequestReplayWindowSeconds">
                    <el-input-number v-model="form.REST.RequestReplayWindowSeconds" :min="10" :max="3600" />
                  </el-form-item>
                  <el-form-item label="File allowed base dir" prop="REST.FileAllowedBaseDir">
                    <el-input v-model="form.REST.FileAllowedBaseDir" />
                  </el-form-item>
                  <el-form-item label="Rest listen address" prop="REST.RestListenAddress">
                    <el-input v-model="form.REST.RestListenAddress" />
                  </el-form-item>
                  <el-form-item label="Rest listen port" prop="REST.RestListenPort">
                    <el-input-number v-model="form.REST.RestListenPort" :min="1024" :max="65534" />
                  </el-form-item>

                  <el-form-item label="TCP API port" prop="REST.TcpApiPort">
                    <el-input-number v-model="form.REST.TcpApiPort" :min="1024" :max="65534" />
                  </el-form-item>

                  <el-form-item label="WebSocket port" prop="REST.WebSocketPort">
                    <el-input-number v-model="form.REST.WebSocketPort" :min="0" :max="65534" />
                  </el-form-item>

                  <el-form-item label="Prometheus exporter listen port" prop="REST.PrometheusExporterListenPort">
                    <el-input-number v-model="form.REST.PrometheusExporterListenPort" :min="0" :max="65534" />
                  </el-form-item>

                  <el-form-item label="Metrics require auth" prop="REST.MetricsRequireAuth">
                    <el-switch
                      v-model="form.REST.MetricsRequireAuth" active-text="Yes" :active-value="true"
                      inactive-text="No" :inactive-value="false"
                    />
                    <el-tooltip
                      content="Require authentication with the config-view permission on /appmesh/metrics; turn off only for a trusted-network Prometheus scraper (hot-reloadable)"
                      placement="right"
                    >
                      <el-icon class="field-hint"><InfoFilled /></el-icon>
                    </el-tooltip>
                  </el-form-item>

                  <el-form-item label="SSL enabled (restart required)" prop="REST.SSL.SSLEnabled">
                    <el-switch
                      v-model="form.REST.SSL.SSLEnabled" active-text="Yes" :active-value="true"
                      inactive-text="No" :inactive-value="false"
                    />
                  </el-form-item>
                  <el-form-item label="SSL verify server" prop="REST.SSL.VerifyServer">
                    <el-switch
                      v-model="form.REST.SSL.VerifyServer" active-text="Yes" :active-value="true"
                      inactive-text="No" :inactive-value="false"
                    />
                  </el-form-item>
                  <el-form-item label="SSL verify client" prop="REST.SSL.VerifyClient">
                    <el-switch
                      v-model="form.REST.SSL.VerifyClient" active-text="Yes" :active-value="true"
                      inactive-text="No" :inactive-value="false"
                    />
                  </el-form-item>

                  <el-form-item label="SSL certificate file" prop="REST.SSL.SSLCertificateFile">
                    <el-input v-model="form.REST.SSL.SSLCertificateFile" />
                  </el-form-item>
                  <el-form-item label="SSL certificate key file" prop="REST.SSL.SSLCertificateKeyFile">
                    <el-input v-model="form.REST.SSL.SSLCertificateKeyFile" />
                  </el-form-item>
                  <el-form-item label="SSL client certificate file" prop="REST.SSL.SSLClientCertificateFile">
                    <el-input v-model="form.REST.SSL.SSLClientCertificateFile" />
                  </el-form-item>
                  <el-form-item label="SSL client certificate key file" prop="REST.SSL.SSLClientCertificateKeyFile">
                    <el-input v-model="form.REST.SSL.SSLClientCertificateKeyFile" />
                  </el-form-item>
                  <el-form-item label="SSL CA file" prop="REST.SSL.SSLCaPath">
                    <el-input v-model="form.REST.SSL.SSLCaPath" />
                  </el-form-item>
                </el-collapse-item>

                <el-collapse-item name="3">
                  <template #title>
                    <el-icon style="margin-right: 8px;"><CollectionTag /></el-icon>
                    Docker
                  </template>
                  <el-form-item label="Enable" prop="Docker.Enable">
                    <el-switch
                      v-model="form.Docker.Enable" active-text="Yes" :active-value="true"
                      inactive-text="No" :inactive-value="false"
                    />
                    <el-tooltip
                      content="Master switch for container support on this node (container service, events push, image pulls); a node without a Docker endpoint is inert either way (hot-reloadable)"
                      placement="right"
                    >
                      <el-icon class="field-hint"><InfoFilled /></el-icon>
                    </el-tooltip>
                  </el-form-item>
                  <el-form-item label="Host security policy" prop="Docker.HostSecurityPolicy">
                    <el-select v-model="form.Docker.HostSecurityPolicy">
                      <el-option label="off" value="off" />
                      <el-option label="audit" value="audit" />
                      <el-option label="enforce" value="enforce" />
                    </el-select>
                  </el-form-item>
                </el-collapse-item>

                <el-collapse-item name="4">
                  <template #title>
                    <el-icon style="margin-right: 8px;"><Lock /></el-icon>
                    Sandbox
                  </template>
                  <el-form-item label="Enable" prop="Sandbox.Enable">
                    <el-switch
                      v-model="form.Sandbox.Enable" active-text="Yes" :active-value="true"
                      inactive-text="No" :inactive-value="false"
                    />
                    <el-tooltip
                      content="File system sandbox (Linux Landlock) for native applications; false runs every application unrestricted and ignores principal sandbox modes (hot-reloadable)"
                      placement="right"
                    >
                      <el-icon class="field-hint"><InfoFilled /></el-icon>
                    </el-tooltip>
                  </el-form-item>
                  <el-form-item label="Default mode" prop="Sandbox.Mode">
                    <el-select v-model="form.Sandbox.Mode">
                      <el-option label="off" value="off" />
                      <el-option label="write" value="write" />
                      <el-option label="strict" value="strict" />
                    </el-select>
                    <el-tooltip
                      content="Node default for applications whose owner principal sets no sandbox mode: write limits writes to the application workspace and work/share, strict also limits reads (hot-reloadable)"
                      placement="right"
                    >
                      <el-icon class="field-hint"><InfoFilled /></el-icon>
                    </el-tooltip>
                  </el-form-item>
                </el-collapse-item>
              </el-collapse>
            </el-form>
          </el-tab-pane>
          <el-tab-pane v-if="$hasPermission('label-view')" name="labels" style="min-width: 600px">
            <template #label>
              <span>
                <el-icon><CollectionTag /></el-icon> Labels
              </span>
            </template>
            <el-row>
              <el-table
                :key="tableKey" v-loading="listLoading" :data="labels" element-loading-text="Loading" border
                size="small" style="width: 100%" height="100%" class="fix-table" highlight-current-row
                @current-change="currentRowChange"
              >
                <el-table-column label="Key" width="300">
                  <template #default="scope">
                    <el-input
                      v-if="scope.row.isEdit" v-model="scope.row.key" size="small"
                      :aria-label="'Label key ' + (scope.$index + 1)" placeholder="Please enter key"
                    ></el-input>
                    <span v-else>{{ scope.row.key }}</span>
                  </template>
                </el-table-column>

                <el-table-column label="Value">
                  <template #default="scope">
                    <el-input
                      v-if="scope.row.isEdit" v-model="scope.row.value" size="small"
                      :aria-label="'Label value ' + (scope.$index + 1)" placeholder="Please enter value"
                    ></el-input>
                    <span v-else>{{ scope.row.value }}</span>
                  </template>
                </el-table-column>
                <el-table-column v-if="$hasPermission(['label-set', 'label-delete'])" label="Action" width="260">
                  <template #default="scope">
                    <el-button
                      v-if="!scope.row.isEdit" text :icon="EditIcon" :disabled="isEdit"
                      @click="editLabel(scope.row)"
                    >
                      Edit
                    </el-button>
                    <el-button v-if="scope.row.isEdit" text :icon="CircleCheck" @click="cancelUpdate(scope.row)">
                      Cancel
                    </el-button>
                    <el-button v-if="scope.row.isEdit && $hasPermission('label-set')" text :icon="CircleCheck" @click="updateLabel(scope.row)">
                      Save
                    </el-button>
                    <el-button
                      v-if="!scope.row.isNew && $hasPermission('label-delete')" text :icon="Delete" :disabled="isEdit"
                      @click="removeLabel(scope.row)"
                    >
                      Remove
                    </el-button>
                  </template>
                </el-table-column>
                <template #empty>
                  <list-empty :error="listError" @retry="refreshLabels" />
                </template>
              </el-table>
            </el-row>
          </el-tab-pane>
        </el-tabs>
      </el-col>
    </el-row>
    <div class="control">
      <el-button v-if="$hasPermission('config-set')" v-show="isConfigTab" type="primary" @click.prevent="saveConfig()">
        Save
      </el-button>
      <el-button v-if="$hasPermission('config-set')" v-show="isConfigTab" @click.prevent="reset()">
        Reset
      </el-button>
      <el-button v-if="$hasPermission('label-set')" v-show="!isConfigTab" type="primary" :icon="Plus" :disabled="isEdit" @click="addLabel()">
        Add
      </el-button>
    </div>
  </div>
</template>

<script>
import { markRaw } from 'vue'
import { Setting, Connection, CollectionTag, Edit as EditIcon, CircleCheck, Delete, Plus, InfoFilled, Lock } from '@element-plus/icons-vue'
import configService from "@/services/config";
import labelsService from "@/services/labels";
import ListEmpty from "@/components/ListEmpty/index.vue";

export default {
  components: {
    Setting,
    Connection,
    CollectionTag,
    InfoFilled,
    Lock,
    ListEmpty,
  },
  data() {
    return {
      EditIcon: markRaw(EditIcon),
      CircleCheck: markRaw(CircleCheck),
      Delete: markRaw(Delete),
      Plus: markRaw(Plus),
      loading: false,
      activeNames: ["1", "2"],
      activeTab: this.$hasPermission('config-view') ? 'config' : 'labels',
      passwordType: 'password',
      form: {
        Version: "",
        BaseConfig: {
          DefaultExecUser: "",
          DisableExecUser: false,
          ScheduleIntervalSeconds: 1,
          WorkingDirectory: "",
          LogLevel: "INFO",
          PosixTimezone: "+08",
        },
        REST: {
          RestEnabled: true,
          RestListenAddress: "127.0.0.1",
          RestListenPort: 6060,
          TcpApiPort: 6062,
          WebSocketPort: 6063,
          PrometheusExporterListenPort: 0,
          WorkerThreads: 0,
          TransportIoThreads: 0,
          CorsDisabled: false,
          CorsAllowOrigins: [],
          CsrfAllowedOrigins: [],
          RequestReplayProtection: "off",
          RequestSignature: "off",
          RequestReplayWindowSeconds: 300,
          FileAllowedBaseDir: "",
          MetricsRequireAuth: true,
          SSL: {
            SSLEnabled: true,
            SSLCaPath: "ssl/ca.pem",
            SSLCertificateFile: "ssl/server.pem",
            SSLCertificateKeyFile: "ssl/server-key.pem",
            SSLClientCertificateFile: "ssl/client.pem",
            SSLClientCertificateKeyFile: "ssl/client-key.pem",
            VerifyServer: true,
            VerifyClient: false,
          },
        },
        Docker: {
          Enable: true,
          HostSecurityPolicy: "off",
        },
        Sandbox: {
          Enable: false,
          Mode: "off",
        },
      },
      configData: null,
      rules: {
        'BaseConfig.LogLevel': [
          { required: true, message: 'Log level is required', trigger: 'change' }
        ],
        'REST.RestListenPort': [
          { type: 'number', min: 1024, max: 65534, message: 'Port must be between 1024-65534', trigger: 'blur' }
        ]
      },
      options: [
        {
          label: "DEBUG",
          value: "DEBUG",
          description: "Debug level messages"
        },
        {
          label: "INFO",
          value: "INFO",
          description: "Info level messages"
        },
        {
          label: "NOTICE",
          value: "NOTICE",
          description: "Notice level messages"
        },
        {
          label: "WARN",
          value: "WARN",
          description: "Warning level messages"
        },
        {
          label: "ERROR",
          value: "ERROR",
          description: "Error level messages"
        },
      ],
      value: '',
      inputValue: '',
      labels: [],
      tableKey: 0,
      isSelected: false,
      listLoading: false,
      listError: false,
      isEdit: false,
      currentRow: null,
    };
  },
  computed: {
    isConfigTab() {
      return this.activeTab === 'config';
    }
  },
  mounted() {
    this.refresh();
  },
  methods: {
    refresh() {
      if (this.$hasPermission('config-view')) {
        configService.refresh(this);
      }
      if (this.$hasPermission('label-view')) {
        this.refreshLabels();
      }
    },
    saveConfig() {
      configService.saveConfig(this);
    },
    reset() {
      if (this.$hasPermission('config-view')) {
        configService.refresh(this);
      }
    },
    editLabel(row) {
      this.isEdit = true;
      row.isEdit = true;
    },
    cancelUpdate(row) {
      this.isEdit = false;
      row.isEdit = false;
      if (row.isNew) {
        this.labels.splice(row.index, 1);
      }
    },
    updateLabel(row) {
      labelsService.updateLabel(this, row);
    },
    removeLabel(row) {
      labelsService.deleteLabel(this, row);
    },
    refreshLabels() {
      this.labels = [];
      this.isEdit = false;
      labelsService.getLabels(this);
    },
    addLabel() {
      let index = this.labels.length;
      this.labels.push({
        key: "",
        value: "",
        isEdit: true,
        isNew: true,
        index: index,
      });
      this.isEdit = true;
    },
    currentRowChange(currentRow, _oldCurrentRow) {
      this.currentRow = currentRow;
      if (!currentRow) {
        this.isSelected = false;
        return;
      }
      this.isSelected = true;
    },
    showPwd() {
      this.passwordType = this.passwordType === 'password' ? 'text' : 'password';
    },
  },
};
</script>

<style scoped>
.line {
  text-align: center;
}

.fix-table {
  margin-top: 10px;
}

.field-hint {
  margin-left: 8px;
  color: #909399;
  vertical-align: middle;
}

/* keep edit controls compact; input-number keeps its natural width. */
:deep(.config-form .el-input),
:deep(.config-form .el-select) {
  max-width: 360px;
}

/* Pin the page to the viewport: the tab body scrolls, the action bar stays put. */
.app-container {
  height: 100%;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.app-container > .el-row {
  flex: 1 1 auto;
  min-height: 0;
}

:deep(.el-col) {
  height: 100%;
}

:deep(.el-tabs) {
  height: 100%;
  display: flex;
  flex-direction: column;
}

:deep(.el-tabs__content) {
  flex: 1 1 auto;
  min-height: 0;
  overflow: auto;
}

/* a definite pane height lets the Labels table's height="100%" fill it */
:deep(.el-tab-pane > .el-row) {
  height: 100%;
}

.control {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 10px;
  flex: 0 0 auto;
}

.show-pwd {
  position: absolute;
  right: 5px;
  top: 0;
  height: 100%;
  display: flex;
  align-items: center;
  font-size: 16px;
  color: #889aa4;
  cursor: pointer;
  user-select: none;
  padding: 0 5px;
}
</style>

<style>
.el-collapse-item__header {
  font-size: 14px;
  font-weight: bold;
  padding: 0 15px;
  cursor: pointer;
  border-radius: 4px;
}

.el-collapse-item .el-collapse-item__header {
  height: 28px !important;
  line-height: 28px !important;
  min-height: 28px !important;
  background-color: #d6e7fa;
  border-left: 3px solid #409EFF;
}

.el-collapse-item .el-collapse-item__header:hover {
  background-color: #c5dcf5;
}

.el-collapse-item .el-collapse-item__header .el-icon {
  color: #409EFF;
}

.el-collapse-item__header .el-collapse-item__arrow {
  font-size: 16px;
  font-weight: bold;
  color: #409EFF;
}

.control {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 10px;
  height: 52px;
  padding: 0 16px;
  margin-top: 8px;
  border-top: 1px solid #ebeef5;
}
</style>
