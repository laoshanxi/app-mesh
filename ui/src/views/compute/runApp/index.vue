<template>
  <div class="app-container">
    <h1 class="page-title">Run App</h1>
    <el-card class="console-card">
      <template #header>
        <div class="toolbar">
          <el-radio-group v-model="runMode" size="small" aria-label="Run target">
            <el-radio-button value="app">Registered app</el-radio-button>
            <el-radio-button value="docker">Docker image</el-radio-button>
          </el-radio-group>
          <el-select
            v-if="runMode === 'app'"
            v-model="selectedApp" filterable placeholder="Select app" :loading="appsLoading"
            class="app-select" aria-label="Select app"
          >
            <el-option v-for="a in apps" :key="a.name" :label="a.name" :value="a.name" />
          </el-select>
          <el-input
            v-else
            v-model="dockerForm.image" class="docker-input" placeholder="Docker image, e.g. alpine:latest"
            aria-label="Docker image"
          />
          <el-switch v-model="isSync" active-text="Sync" inactive-text="Async" />
          <span class="t-label" aria-hidden="true">Timeout</span>
          <el-input-number
            v-model="timeout" :min="5" :max="259140" :step="5" controls-position="right" class="t-num"
            aria-label="Timeout"
          />
          <span class="spacer" />
          <el-button
            v-if="$hasPermission(['app-run-sync', 'app-run-async'])"
            type="primary" :loading="running" :disabled="!canRun" @click="run"
          >
            Run
          </el-button>
          <el-button v-if="$hasPermission(['app-run-sync', 'app-run-async'])" :disabled="!running" @click="stop">
            Stop
          </el-button>
          <el-button :disabled="!output" @click="output = ''">Clear</el-button>
        </div>
        <div v-if="runMode === 'docker'" class="docker-options">
          <el-input
            v-model="dockerForm.command" class="docker-input" placeholder="Command inside the container"
            aria-label="Docker command"
          />
          <el-input
            v-model="dockerForm.ports" class="docker-input" placeholder="Ports, comma separated (8080:80)"
            aria-label="Docker ports"
          />
          <el-input
            v-model="dockerForm.volumes" class="docker-input" placeholder="Volumes, comma separated (/host:/container)"
            aria-label="Docker volumes"
          />
          <el-input
            v-model="dockerForm.network" class="docker-input" placeholder="Network (host, bridge, none, name)"
            aria-label="Docker network"
          />
          <span class="docker-hint">
            On-demand runs use a local image and never pull it; the command is required. Sync buffers output until the run ends.
          </span>
        </div>
      </template>
      <div ref="out" v-loading="running" class="console-body">
        <pre class="console-pre">{{ output }}</pre>
      </div>
    </el-card>
  </div>
</template>

<script>
import runApp from "@/services/runApp";

export default {
  name: "RunApp",
  data() {
    return {
      apps: [],
      appsLoading: false,
      selectedApp: "",
      runMode: "app",
      dockerForm: { image: "", command: "", ports: "", volumes: "", network: "" },
      isSync: false,
      timeout: 300,
      running: false,
      runningApp: "",
      runToken: null,
      stopped: false,
      output: "",
    };
  },
  computed: {
    canRun() {
      if (this.running) return false;
      if (this.runMode === "docker") {
        return !!(this.dockerForm.image || "").trim() && !!(this.dockerForm.command || "").trim();
      }
      return !!this.selectedApp;
    },
  },
  mounted() {
    runApp.getRegisteredApps(this);
  },
  methods: {
    run() {
      runApp.runByName(this);
    },
    stop() {
      runApp.stop(this);
    },
  },
};
</script>

<style scoped>
/* follow Shell: dark, full-height body flush to card edges */
/* Fill app-main below the page title (same pattern as the other pages). */
.app-container {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  min-height: 0;
}

.console-card {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  min-height: 0;
}

.console-card :deep(.el-card__body) {
  flex: 1 1 auto;
  min-height: 0;
  display: flex;
  flex-direction: column;
  padding: 0;
}

.console-card :deep(.el-card__header) {
  padding: 10px 16px;
}

.toolbar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}

.toolbar .app-select {
  width: 200px;
}

.toolbar .docker-input {
  width: 220px;
}

.toolbar .t-num {
  width: 120px;
}

.t-label {
  color: #606266;
}

.spacer {
  flex: 1;
}

.docker-options {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 10px;
}

.docker-options .docker-input {
  width: 220px;
}

.docker-hint {
  width: 100%;
  color: #606266;
  font-size: 12px;
  line-height: 1.5;
}

/* Same face, size and line rhythm as the Shell console. */
.console-body {
  flex: 1 1 auto;
  min-height: 0;
  overflow: auto;
  width: 100%;
  background-color: var(--console-bg);
  color: var(--console-fg);
  padding: 10px;
  font-family: var(--mono-font);
  font-size: 14px;
  line-height: 20px;
}

.console-pre {
  margin: 0;
  white-space: pre-wrap;
  word-break: break-word;
  font-family: var(--mono-font);
}
</style>
