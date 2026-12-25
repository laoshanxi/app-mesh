import { getClient } from '@/utils/appmeshClient'
import { ElMessage, ElMessageBox } from 'element-plus'
import { parseDateFromUtcSeconds, formatEpochSeconds, formatDaySeconds } from '@/utils';
// A double-click on a toolbar button must not stack a second confirm box over the
// first; the open box closes and destroys on Confirm and Cancel/ESC alike.
let appConfirmOpen = false;
function confirmAppAction(message, onOk) {
  if (appConfirmOpen) return;
  appConfirmOpen = true;
  ElMessageBox.confirm(message, 'Confirm', {
    confirmButtonText: 'Confirm',
    cancelButtonText: 'Cancel',
    type: 'warning'
  }).then(() => {
    appConfirmOpen = false;
    onOk();
  }).catch(() => {
    appConfirmOpen = false;
  });
}
export default {
  // Populate the *_TEXT display fields that appDetail/appReg read. The daemon
  // emits epoch seconds (or day seconds for daily_limitation); it never sends *_TEXT.
  addDisplayFields: function (app) {
    if (!app) return;
    app.register_time_TEXT = formatEpochSeconds(app.register_time);
    app.start_time_TEXT = formatEpochSeconds(app.start_time);
    app.end_time_TEXT = formatEpochSeconds(app.end_time);
    app.next_start_time_TEXT = formatEpochSeconds(app.next_start_time);
    app.last_start_time_TEXT = formatEpochSeconds(app.last_start_time);
    app.last_exit_time_TEXT = formatEpochSeconds(app.last_exit_time);
    if (app.daily_limitation) {
      app.daily_limitation.daily_start_TEXT = formatDaySeconds(app.daily_limitation.daily_start);
      app.daily_limitation.daily_end_TEXT = formatDaySeconds(app.daily_limitation.daily_end);
    }
  },
  getAppList: function (vueComp) {
    const selectedName = vueComp.currentRow ? vueComp.currentRow.name : null;
    vueComp.listLoading = true;
    getClient().listApps().then(data => {
      data.forEach(m => {
        m.desc = m.description
        this.addDisplayFields(m);
        m.age = this.humanReadableDuration(parseDateFromUtcSeconds(m.register_time), new Date())
        if (m.last_start_time && m.pid) {
          m.duration = this.humanReadableDuration(parseDateFromUtcSeconds(m.last_start_time), new Date())
        } else {
          m.duration = '-'
        }
      })
      vueComp.list = data;
      vueComp.listError = false;
      vueComp.listLoading = false;
      if (selectedName && vueComp.$refs.appTable) {
        const row = data.find(r => r.name === selectedName);
        if (row) {
          vueComp.$nextTick(() => {
            vueComp.$refs.appTable.setCurrentRow(row);
          });
        }
      }
    }, () => {
      vueComp.listError = true; // failed fetch: retryable empty-state, not "No Data"
      vueComp.listLoading = false;
    })
  },
  humanReadableDuration(start, end) {
    const ms = end.getTime() - start.getTime();
    if (ms < 0) return 'N/A';

    const days = Math.floor(ms / (24 * 3600 * 1000));
    const hours = Math.floor((ms % (24 * 3600 * 1000)) / (3600 * 1000));
    const minutes = Math.floor((ms % (3600 * 1000)) / (60 * 1000));
    const seconds = Math.round((ms % (60 * 1000)) / 1000);

    if (days > 0) return hours > 0 ? `${days}d${hours}h` : `${days}d`;
    if (hours > 0) return minutes > 0 ? `${hours}h${minutes}m` : `${hours}h`;
    if (minutes > 0) return seconds > 0 ? `${minutes}m${seconds}s` : `${minutes}m`;
    return `${seconds}s`;
  },
  getAppByName: function (vueComp, name) {
    vueComp.isLoadingDetail = true
    getClient().getApp(name).then(data => {
      this.addDisplayFields(data);
      vueComp.application = data;
      vueComp.isLoadingDetail = false
    }, () => {
      vueComp.isLoadingDetail = false;
    })
  },
  getAppLogByName: function (vueComp, name, pageNo, position) {
    vueComp.isLoadingLog = true
    this.readAppOutput(name, pageNo || 0, position || 0).then((result) => {
      this.notifyOutputTruncated(result);
      vueComp.appLogInfo = result.output;
      vueComp.isLoadingLog = false
    }, () => {
      vueComp.isLoadingLog = false;
    })
  },
  getAppLogForLogPage: function (vueComp, name, pageNo, position) {
    vueComp.$emit("startLoading");
    vueComp.isLoadingLog = true
    this.readAppOutput(name, pageNo || 0, position || 0).then((result) => {
      this.notifyOutputTruncated(result);
      vueComp.$emit("loadingDone", result.output);
    }, () => {
      vueComp.$emit("loadingDone", null);
    })
  },

  // One getAppOutput call returns one stdout_maxsize page; follow the byte cursor
  // in 256 KiB pages until a short page ends this file, capped at 5 MiB.
  readAppOutput: async function (name, pageNo, position) {
    const PAGE_SIZE_BYTES = 262144; // 256 KiB per request
    const TOTAL_LIMIT_BYTES = 5 * 1024 * 1024; // daemon clamps stdout_maxsize to 5 MiB
    const encoder = new TextEncoder();
    const chunks = [];
    let totalBytes = 0;
    let cursor = position || 0;
    let truncated = false;
    for (;;) {
      const res = await getClient().getAppOutput(name, cursor, pageNo, PAGE_SIZE_BYTES);
      const out = res.output || "";
      chunks.push(out);
      // res.output is a UTF-8-decoded string: .length counts characters, the
      // cursor and page size count bytes — measure the chunk in bytes.
      const bytes = encoder.encode(out).length;
      totalBytes += bytes;
      if (Number.isInteger(res.outPosition) && res.outPosition > cursor) {
        cursor = res.outPosition;
      } else {
        cursor += bytes;
      }
      if (bytes < PAGE_SIZE_BYTES) {
        break; // short page: this output file is fully read
      }
      if (totalBytes >= TOTAL_LIMIT_BYTES) {
        truncated = true;
        break;
      }
    }
    return { output: chunks.join(""), truncated, totalBytes };
  },

  notifyOutputTruncated: function (result) {
    if (result?.truncated) {
      ElMessage({
        message: "Output truncated at 5 MiB — the run's full log is longer than the view limit.",
        type: "warning",
        duration: 6000,
        grouping: true,
      });
    }
  },

  enableApp: function (vueComp) {
    confirmAppAction(`Do you want to enable the application <${vueComp.currentRow.name}>?`, () => {
      getClient().enableApp(vueComp.currentRow.name).then(() => {
        ElMessage.success('Application ' + vueComp.currentRow.name + ' enabled successfully.');
        vueComp.fetchData();
      }, () => {
      });
    });
  },
  disableApp: function (vueComp) {
    confirmAppAction(`Do you want to disable the application <${vueComp.currentRow.name}>?`, () => {
      getClient().disableApp(vueComp.currentRow.name).then(() => {
        ElMessage.success('Application ' + vueComp.currentRow.name + ' disabled successfully.');
        vueComp.fetchData();
      }, () => {
      });
    });
  },
  restartApp: function (vueComp) {
    confirmAppAction(`Do you want to restart the application <${vueComp.currentRow.name}>?`, () => {
      const name = vueComp.currentRow.name;
      getClient().disableApp(name).then(() => getClient().enableApp(name)).then(() => {
        ElMessage.success('Application ' + name + ' restarted successfully.');
        vueComp.fetchData();
      }, () => {
      });
    });
  },
  removeApp: function (vueComp) {
    confirmAppAction(`Do you want to remove the application <${vueComp.currentRow.name}>?`, () => {
      getClient().deleteApp(vueComp.currentRow.name).then(() => {
        ElMessage.success(`Application <${vueComp.currentRow.name}> removed successfully.`);
        vueComp.fetchData();
      }, () => {
      });
    });
  },

  registerApp: function (vueComp) {
    function removeEmptyProperties(obj) {
      let hasValue = false;
      for (const p in obj) {
        let isNull = false;
        if (Object.prototype.toString.call(obj[p]) === '[object Object]') {
          isNull = !removeEmptyProperties(obj[p]);
        }
        if (obj[p] == null || obj[p].length === 0 || isNull) {
          delete obj[p];
        } else {
          hasValue = true;
        }
      }
      return hasValue;
    }
    function formatData(data) {
      if (data.stdout_backup_count) data.stdout_backup_count = parseInt(data.stdout_backup_count);
      if (data.permission) data.permission = parseInt(data.permission);
      if (data.pid) data.pid = parseInt(data.pid);
      if (data.resource_limit) {
        if (data.resource_limit.cpu_shares) data.resource_limit.cpu_shares = parseInt(data.resource_limit.cpu_shares);
        if (data.resource_limit.memory_mb) data.resource_limit.memory_mb = parseInt(data.resource_limit.memory_mb);
        if (data.resource_limit.memory_virt_mb) data.resource_limit.memory_virt_mb = parseInt(data.resource_limit.memory_virt_mb);
      }
    }
    vueComp.$refs["regForm"].validate((valid) => {
      if (valid) {
        let data = JSON.parse(JSON.stringify(vueComp.registerForm));
        // both times empty means no daily window: drop the whole object so the
        // daemon doesn't persist a 0:00-0:00 DailyLimitation
        if (data.daily_limitation && !data.daily_limitation.daily_start_TEXT && !data.daily_limitation.daily_end_TEXT) {
          delete data.daily_limitation;
        } else if (data.daily_limitation) {
          // *_TEXT are UI helpers; the daemon only reads daily_start/daily_end
          delete data.daily_limitation.daily_start_TEXT;
          delete data.daily_limitation.daily_end_TEXT;
        }
        let envs = {
        };
        for (let i = 0; i < vueComp.registerForm.envs.length; i++) {
          envs[vueComp.registerForm.envs[i].name] = vueComp.registerForm.envs[i].value;
        }

        data.env = data.envs.length > 0 ? envs : null;

        // secret_env: write-only, never returned by the daemon — send only what the user (re)entered
        let secretEnvs = {};
        for (let i = 0; i < (vueComp.registerForm.secretEnvs || []).length; i++) {
          const item = vueComp.registerForm.secretEnvs[i];
          if (item.name && item.value) secretEnvs[item.name] = item.value;
        }
        data.secret_env = Object.keys(secretEnvs).length > 0 ? secretEnvs : null;
        delete data.secretEnvs;
        delete data.exitCodeActions; // UI-only rows; behavior.exit_code_actions carries the payload

        // blank rows would fail the daemon's port/volume spec parsing
        data.docker_ports = (data.docker_ports || []).filter((spec) => spec && spec.trim());
        data.docker_volumes = (data.docker_volumes || []).filter((spec) => spec && spec.trim());
        // the pull timeout rides as an env var (daemon contract); it arrives as a number
        // from the input control, so stringify it before the env map goes out
        if (data.APP_DOCKER_IMG_PULL_TIMEOUT != null) {
          data.env = !data.env ? {} : data.env;
          data.env["APP_DOCKER_IMG_PULL_TIMEOUT"] = String(data.APP_DOCKER_IMG_PULL_TIMEOUT);
          delete data.APP_DOCKER_IMG_PULL_TIMEOUT;
        }

        removeEmptyProperties(data);
        formatData(data);
        removeEmptyProperties(data);

        // whitelist: add_app only accepts definition keys parsed by Application::FromJson;
        // edited rows also carry runtime fields (pid state, health, pstree, register_time, ...)
        const definitionKeys = [
          'name', 'command', 'description', 'enabled', 'working_dir', 'docker_image',
          'docker_ports', 'docker_volumes', 'docker_network',
          'env', 'secret_env', 'resource_limit', 'daily_limitation', 'interval',
          'cron_schedule', 'stop_grace_period', 'stdout_backup_count', 'behavior',
          'permission', 'metadata', 'health_check_cmd', 'shell', 'session_login',
          'depends_on', 'start_time', 'end_time', 'pid'
        ];
        let payload = {};
        for (const key of definitionKeys) {
          if (data[key] === undefined || data[key] === null) continue;
          // The form always carries start_time/end_time defaults of 0; the daemon
          // treats epoch 0 as an expired window, so omit them instead of sending 0.
          if ((key === 'start_time' || key === 'end_time') && data[key] === 0) continue;
          payload[key] = data[key];
        }

        getClient().registerApp(payload.name, payload).then(() => {
          ElMessage.success('Application ' + payload.name + ' register successfully.');
          vueComp.$emit("success");
          vueComp.reset();
        }, () => {

        });

      } else {
        return false;
      }
    });
  },
}
