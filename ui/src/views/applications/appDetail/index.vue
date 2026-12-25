<template>
  <div v-if="record" class="app-detail">
    <section v-for="sec in sections" :key="sec.title" class="kv-section">
      <h3 class="kv-title">{{ sec.title }}</h3>
      <div class="kv-grid">
        <div v-for="it in sec.items" :key="it.k" class="kv" :class="{ 'kv--full': it.full }">
          <span class="k">{{ it.k }}</span>
          <span class="v">
            <el-tag v-if="it.tag" size="small" :type="it.tag.type" effect="light">{{ it.tag.label }}</el-tag>
            <template v-else-if="'bool' in it">
              <el-tag size="small" effect="light" :type="it.bool ? 'success' : 'info'">{{ it.bool ? "Yes" : "No" }}</el-tag>
            </template>
            <el-tooltip v-else-if="it.offIcon" content="Disabled" placement="top">
              <el-icon role="img" aria-label="Disabled" style="color: #909399; font-size: 18px; vertical-align: middle"><TurnOff /></el-icon>
            </el-tooltip>
            <span v-else :class="{ mono: it.mono, empty: isEmpty(it.v) }">{{ display(it.v) }}</span>
          </span>
        </div>
      </div>
    </section>

    <section v-if="record.env && Object.keys(record.env).length" class="kv-section">
      <h3 class="kv-title">Environment variables</h3>
      <div class="kv-grid kv-grid--one">
        <div v-for="(value, name) in record.env" :key="name" class="kv kv--full">
          <span class="k mono">{{ name }}</span>
          <span class="v mono" :class="{ empty: isEmpty(value) }">{{ display(value) }}</span>
        </div>
      </div>
    </section>

    <section v-if="record.metadata" class="kv-section">
      <h3 class="kv-title">Metadata</h3>
      <pre class="meta-json">{{ metadataText }}</pre>
    </section>
  </div>
</template>

<script>
import { TurnOff } from "@element-plus/icons-vue";
import { formatEmpty, formatMemory, formatCpu } from "@/utils";

export default {
  name: "AppDetail",
  components: { TurnOff },
  props: { record: { type: Object, default: null } },
  computed: {
    sections() {
      const r = this.record;
      if (!r) return [];
      const dl = r.daily_limitation
        ? `${r.daily_limitation.daily_start_TEXT} - ${r.daily_limitation.daily_end_TEXT}`
        : null;
      const rl = r.resource_limit || {};
      const depends = r.depends_on && r.depends_on.length ? r.depends_on.join(", ") : null;
      const waiting = r.waiting_for && r.waiting_for.length ? r.waiting_for.join(", ") : null;
      const codeActions = r.behavior && r.behavior.exit_code_actions
        ? Object.entries(r.behavior.exit_code_actions).map(([code, action]) => `${code}: ${action}`).join(", ")
        : null;
      return [
        {
          title: "Basic information",
          items: [
            { k: "Name", v: r.name },
            { k: "Add time", v: r.register_time_TEXT },
            // daemon emits owner_display_name (mutable label) + owner_principal_id (stable key); there is no plain `owner`
            { k: "Owner", v: r.owner_display_name || r.owner_principal_id },
            { k: "Execution user", v: r.execution_user },
            { k: "System app", bool: !!r.system },
            { k: "Startup phase", v: r.startup_phase || "normal" },
            { k: "Command", v: r.command, mono: true },
            { k: "Permission", v: r.permission },
            { k: "State", tag: r.enabled ? { type: "success", label: "Enabled" } : null, offIcon: !r.enabled },
            { k: "Working dir", v: r.working_dir, mono: true },
            { k: "Sandbox mode", v: r.sandbox_mode },
            { k: "Sandbox workdir", v: r.sandbox_workdir, mono: true },
            { k: "Shell mode", bool: !!r.shell },
            { k: "Session login", bool: !!r.session_login },
            { k: "Healthcheck cmd", v: r.health_check_cmd, mono: true },
            { k: "Depends on", v: depends, mono: true },
            { k: "Start time", v: r.start_time_TEXT },
            { k: "End time", v: r.end_time_TEXT },
            { k: "Run interval", v: r.interval },
            { k: "Cron schedule", v: r.cron_schedule },
            { k: "Stop grace period", v: r.stop_grace_period },
            { k: "Exit behavior", v: r.behavior && r.behavior.exit },
            { k: "Exit code actions", v: codeActions, mono: true },
            { k: "Docker image", v: r.docker_image },
            { k: "Docker network", v: r.docker_network },
            {
              k: "Docker ports",
              v: r.docker_ports && r.docker_ports.length ? r.docker_ports.join(", ") : null,
              mono: true
            },
            {
              k: "Docker volumes",
              v: r.docker_volumes && r.docker_volumes.length ? r.docker_volumes.join(", ") : null,
              mono: true
            },
            { k: "Stdout backup count", v: r.stdout_backup_count },
            { k: "Description", v: r.description, full: true },
          ],
        },
        {
          title: "Runtime information",
          items: [
            { k: "PID", v: r.pid },
            { k: "PID user", v: r.pid_user },
            {
              k: "Health",
              tag: r.health === 0
                ? { type: "success", label: "Healthy" }
                // Between runs (enabled, no process, last exit 0) is standby, not a failure.
                : r.enabled && !r.pid && r.return_code === 0
                  ? { type: "info", label: "Standby" }
                  : (r.health === 1 ? { type: "danger", label: "Unhealthy" } : null)
            },
            { k: "Memory", v: formatMemory(r.memory) },
            { k: "CPU usage", v: formatCpu(r.cpu) },
            { k: "Next start time", v: r.next_start_time_TEXT },
            { k: "Last start time", v: r.last_start_time ? r.last_start_time_TEXT : null },
            { k: "Return", v: r.return_code },
            { k: "Last exit time", v: r.last_exit_time ? r.last_exit_time_TEXT : null },
            { k: "Start number", v: r.starts },
            { k: "File descriptors", v: r.fd },
            { k: "Container id", v: r.container_id, mono: true },
            { k: "Pending task", v: r.task_id },
            { k: "Pending task status", v: r.task_status },
            { k: "Last error", v: r.last_error, full: true, mono: true },
            { k: "Waiting for", v: waiting, mono: true },
            { k: "Process tree", v: r.pstree, full: true, mono: true },
          ],
        },
        {
          title: "Extra information",
          items: [
            { k: "Daily limitation", v: dl },
            { k: "Physical memory (Mi)", v: rl.memory_mb },
            { k: "Virtual memory (Mi)", v: rl.memory_virt_mb },
            { k: "CPU cores", v: rl.cpu },
            { k: "CPU shares", v: rl.cpu_shares },
            { k: "Stdout file count", v: r.stdout_file_count },
          ],
        },
      ];
    },

    // Metadata is a display value, not a tree to click through. Valid JSON is
    // pretty-printed; any other format is kept exactly as the daemon sent it.
    metadataText() {
      const m = this.record.metadata;
      if (typeof m !== "string") {
        try {
          return JSON.stringify(m, null, 2);
        } catch {
          return String(m);
        }
      }
      const trimmed = m.trim();
      if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
        try {
          return JSON.stringify(JSON.parse(trimmed), null, 2);
        } catch {
          // not valid JSON after all — keep it verbatim below
        }
      }
      return m;
    },
  },
  methods: {
    formatEmpty,
    isEmpty(v) {
      return v === null || v === undefined || v === "" || v === "-";
    },
    display(v) {
      return this.isEmpty(v) ? "–" : v;
    },
  },
};
</script>

<style lang="scss" scoped>
.app-detail {
  padding: 4px 4px 16px;
  font-family: "Helvetica Neue", Helvetica, "PingFang SC", "Microsoft YaHei", Arial, sans-serif;
}

.kv-section + .kv-section {
  margin-top: 18px;
}

.kv-title {
  margin: 0 0 10px;
  padding-left: 9px;
  font-size: 13px;
  font-weight: 600;
  line-height: 1.2;
  color: #303133;
  border-left: 3px solid #409eff;
}

.kv-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  column-gap: 28px;
  row-gap: 0;

  // Env var names are identifiers of arbitrary length, so a flex row with a fixed
  // label width let long names paint straight over the value beside them. Table
  // layout auto-sizes the label column to the longest name: names stay on one line
  // and the values stay aligned. Only the environment section uses this modifier.
  &--one {
    display: table;
    width: 100%;

    .kv {
      display: table-row;
      padding: 0;
      border-bottom: 0;
    }

    .k,
    .v {
      display: table-cell;
      padding: 6px 0;
      border-bottom: 1px dashed #ebeef5;
      vertical-align: baseline;
    }

    .v {
      padding-left: 10px; // replaces the flex row's gap
    }
  }
}

.kv {
  display: flex;
  align-items: baseline;
  gap: 10px;
  min-width: 0;
  padding: 6px 0;
  border-bottom: 1px dashed #ebeef5;
  font-size: 13px;
  line-height: 1.5;

  &--full {
    grid-column: 1 / -1;
  }
}

.k {
  flex: 0 0 auto;
  width: 150px;
  color: #606266;
  white-space: nowrap;
}

.v {
  flex: 1 1 auto;
  min-width: 0;
  color: #303133;
  word-break: break-all;

  &.mono {
    font-family: var(--mono-font);
    font-size: 12px;
  }

  &.empty {
    color: #606266;
  }
}

.meta-json {
  margin: 0;
  font-size: 12px;
  line-height: 1.5;
  font-family: var(--mono-font);
  color: #303133;
  border-radius: 6px;
  background-color: #fafafa;
  padding: 8px 10px;
  white-space: pre-wrap; // wrap long values instead of scrolling sideways
  word-break: break-all;
}
</style>
