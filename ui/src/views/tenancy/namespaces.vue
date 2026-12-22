<template>
  <div class="app-container">
    <h1 class="page-title">
      Namespaces
      <el-tag size="small" type="warning" effect="plain" class="title-tag">active: {{ activeNamespace }}</el-tag>
    </h1>
    <el-row class="toolbar">
      <el-button-group>
        <el-button v-if="$hasPermission('namespace-set')" type="primary" :icon="Plus" @click="openCreate">
          New Namespace
        </el-button>
        <el-button :icon="Refresh" :loading="listLoading" @click="refreshData">Refresh</el-button>
      </el-button-group>
    </el-row>

    <el-alert
      v-if="listErrorText" :title="listErrorText" type="error" show-icon :closable="false"
      class="page-alert"
    />

    <el-row class="fill-row">
      <el-table
        ref="namespaceTable" v-loading="listLoading" :data="list" element-loading-text="Loading" border
        style="width: 100%" height="100%" class="fix-table" highlight-current-row
      >
        <el-table-column label="Name" min-width="200">
          <template #default="scope">
            <el-link
              underline="always" role="button" tabindex="0" @click="setActive(scope.row)"
              @keydown.enter.prevent="setActive(scope.row)" @keyup.space.prevent="setActive(scope.row)"
            >
              {{ scope.row.name }}
            </el-link>
            <el-tag v-if="isBuiltIn(scope.row)" size="small" type="info" class="inline-tag">built-in</el-tag>
          </template>
        </el-table-column>
        <el-table-column label="Description" min-width="220" show-overflow-tooltip>
          <template #default="scope">{{ scope.row.description || "-" }}</template>
        </el-table-column>
        <el-table-column label="Labels" min-width="220">
          <template #default="scope">
            <template v-if="labelEntries(scope.row.labels).length">
              <el-tag
                v-for="item in labelEntries(scope.row.labels)" :key="item.key" size="small" type="info"
                class="inline-tag"
              >
                {{ item.key }}={{ item.value }}
              </el-tag>
            </template>
            <span v-else>-</span>
          </template>
        </el-table-column>
        <el-table-column label="Created" min-width="170">
          <template #default="scope">{{ formatCreated(scope.row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="Active" width="90" align="center">
          <template #default="scope">
            <el-tag v-if="scope.row.name === activeNamespace" size="small" type="success">Active</el-tag>
            <span v-else>-</span>
          </template>
        </el-table-column>
        <el-table-column label="Actions" width="190" align="center">
          <template #default="scope">
            <el-button size="small" :disabled="scope.row.name === activeNamespace" @click="setActive(scope.row)">
              Use
            </el-button>
            <el-button
              v-if="canDeleteNamespace" size="small" type="danger"
              :disabled="isBuiltIn(scope.row)" @click="openDelete(scope.row)"
            >
              Delete
            </el-button>
          </template>
        </el-table-column>
        <template #empty>
          <list-empty :error="listError" @retry="refreshData" />
        </template>
      </el-table>
    </el-row>

    <el-dialog v-model="createVisible" title="Create Namespace" width="min(560px, 92vw)" align-center @closed="resetCreateDialog">
      <el-alert
        v-if="createError" :title="createError" type="error" show-icon :closable="false"
        class="dialog-alert"
      />
      <el-form
        ref="createFormRef" :model="createForm" :rules="createRules" label-width="110px"
        class="responsive-form" @submit.prevent="submitCreate"
      >
        <el-form-item label="Name" prop="name">
          <el-input v-model="createForm.name" placeholder="team-a" autocomplete="off" />
        </el-form-item>
        <el-form-item label="Description" prop="description">
          <el-input v-model="createForm.description" placeholder="Optional description" autocomplete="off" />
        </el-form-item>
        <el-form-item label="Labels">
          <div class="label-rows">
            <div v-for="(label, index) in createForm.labels" :key="index" class="label-row">
              <el-input v-model="label.key" placeholder="key" aria-label="Label key" />
              <el-input v-model="label.value" placeholder="value" aria-label="Label value" />
              <el-button
                :icon="Delete" aria-label="Remove label"
                :disabled="createForm.labels.length === 1" @click="createForm.labels.splice(index, 1)"
              />
            </div>
            <el-button size="small" :icon="Plus" @click="createForm.labels.push({ key: '', value: '' })">
              Add label
            </el-button>
          </div>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="createVisible = false">Cancel</el-button>
        <el-button type="primary" :loading="creating" @click="submitCreate">Create</el-button>
      </template>
    </el-dialog>

    <el-dialog v-model="deleteVisible" title="Delete Namespace" width="min(540px, 92vw)" align-center>
      <el-alert
        v-if="deleteError" :title="deleteError" type="error" show-icon :closable="false"
        class="dialog-alert"
      />
      <p v-if="deleteTarget">
        Delete namespace <strong>{{ deleteTarget.name }}</strong>?
      </p>
      <el-alert
        type="warning" :closable="false" show-icon style="margin-bottom: 12px"
        title="The daemon refuses to delete a namespace that contains applications or bindings."
      />
      <el-checkbox v-model="deleteForce" :disabled="!canForceDelete">
        Force delete (also delete all applications and bindings in this namespace)
      </el-checkbox>
      <div v-if="!canForceDelete" class="force-hint">
        Force delete requires policy-set or app-manage-all administrator capability; namespace-set alone is insufficient.
      </div>
      <template #footer>
        <el-button @click="deleteVisible = false">Cancel</el-button>
        <el-button type="danger" :loading="deleting" @click="submitDelete">Delete</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script>
import { markRaw } from "vue";
import { Plus, Delete, Refresh } from "@element-plus/icons-vue";
import { ElMessage } from "element-plus";
import ListEmpty from "@/components/ListEmpty/index.vue";
import { listNamespaces, createNamespace, deleteNamespace, apiErrorMessage } from "@/services/tenancy";
import { formatToLocalIso } from "@/utils";
import { canForceDeleteNamespace } from "@/utils/namespacePermissions";
import { useTenancyStore } from "@/store/tenancy";
import { useUserStore } from "@/store/user";

const NAMESPACE_NAME_RE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;

export default {
  name: "TenancyNamespaces",
  components: { ListEmpty },
  data() {
    const validateName = (_rule, value, callback) => {
      const name = String(value || "").trim();
      if (!name) {
        callback(new Error("Namespace name is required"));
      } else if (!NAMESPACE_NAME_RE.test(name)) {
        callback(new Error("Use a DNS label: lower-case letters, digits, and hyphens (max 63 characters)"));
      } else {
        callback();
      }
    };
    return {
      Plus: markRaw(Plus),
      Delete: markRaw(Delete),
      Refresh: markRaw(Refresh),
      list: [],
      listLoading: false,
      listError: false,
      listErrorText: "",
      createVisible: false,
      creating: false,
      createError: "",
      createForm: { name: "", description: "", labels: [{ key: "", value: "" }] },
      createRules: { name: [{ validator: validateName, trigger: "blur" }] },
      deleteVisible: false,
      deleting: false,
      deleteError: "",
      deleteForce: false,
      deleteTarget: null,
    };
  },
  computed: {
    activeNamespace() {
      return useTenancyStore().activeNamespace;
    },
    canDeleteNamespace() {
      return this.$hasPermission("namespace-set");
    },
    canForceDelete() {
      return canForceDeleteNamespace(useUserStore().permissions);
    },
  },
  created() {
    this.refreshData();
  },
  methods: {
    async refreshData() {
      this.listLoading = true;
      this.listError = false;
      this.listErrorText = "";
      try {
        const data = await listNamespaces();
        this.list = Array.isArray(data) ? data : [];
        useTenancyStore().setNamespaces(this.list);
      } catch (error) {
        this.listError = true;
        this.listErrorText = apiErrorMessage(error);
      } finally {
        this.listLoading = false;
      }
    },
    isBuiltIn(row) {
      return row?.name === "default" || row?.name === "system" || !!row?.system;
    },
    labelEntries(labels) {
      if (!labels || typeof labels !== "object" || Array.isArray(labels)) return [];
      return Object.entries(labels).map(([key, value]) => ({ key, value }));
    },
    formatCreated(value) {
      if (!value) return "-";
      return formatToLocalIso(value) || value;
    },
    setActive(row) {
      if (!row?.name) return;
      useTenancyStore().setActiveNamespace(row.name);
      ElMessage.success(`Active namespace set to ${row.name}`);
    },
    openCreate() {
      this.createForm = { name: "", description: "", labels: [{ key: "", value: "" }] };
      this.createError = "";
      this.createVisible = true;
    },
    resetCreateDialog() {
      this.createError = "";
      this.createForm = { name: "", description: "", labels: [{ key: "", value: "" }] };
    },
    submitCreate() {
      this.$refs.createFormRef.validate(async (valid) => {
        if (!valid) return;
        const labels = {};
        for (const label of this.createForm.labels) {
          const key = String(label.key || "").trim();
          if (key) labels[key] = String(label.value || "").trim();
        }
        const body = {
          name: String(this.createForm.name || "").trim(),
          description: String(this.createForm.description || "").trim(),
          labels,
        };
        this.creating = true;
        this.createError = "";
        try {
          await createNamespace(body);
          ElMessage.success(`Namespace ${body.name} created.`);
          this.createVisible = false;
          this.refreshData();
        } catch (error) {
          this.createError = apiErrorMessage(error);
        } finally {
          this.creating = false;
        }
      });
    },
    openDelete(row) {
      this.deleteTarget = row;
      this.deleteForce = false;
      this.deleteError = "";
      this.deleteVisible = true;
    },
    async submitDelete() {
      if (!this.deleteTarget) return;
      if (this.deleteForce && !this.canForceDelete) {
        this.deleteError = "Force delete requires policy-set or app-manage-all administrator capability.";
        return;
      }
      const name = this.deleteTarget.name;
      this.deleting = true;
      this.deleteError = "";
      try {
        await deleteNamespace(name, this.deleteForce);
        ElMessage.success(`Namespace ${name} deleted.`);
        if (name === this.activeNamespace) {
          await useTenancyStore().setActiveNamespace("default");
        }
        this.deleteVisible = false;
        this.refreshData();
      } catch (error) {
        this.deleteError = apiErrorMessage(error);
      } finally {
        this.deleting = false;
      }
    },
  },
};
</script>

<style scoped>
.label-rows {
  width: 100%;
}

.label-row {
  display: flex;
  gap: 8px;
  margin-bottom: 6px;
}

.force-hint {
  margin-top: 8px;
  color: #e6a23c;
  font-size: 12px;
  line-height: 1.5;
}

@media (max-width: 600px) {
  .responsive-form :deep(.el-form-item) {
    display: block;
  }

  .responsive-form :deep(.el-form-item__label) {
    width: auto !important;
    height: auto;
    justify-content: flex-start;
    line-height: 22px;
  }

  .responsive-form :deep(.el-form-item__content) {
    margin-left: 0 !important;
  }

  .label-row {
    flex-wrap: wrap;
  }

  .label-row .el-input {
    width: calc(50% - 24px);
  }
}
</style>

<style scoped>
.el-row.toolbar {
  margin-bottom: 8px;
}

.page-alert,
.dialog-alert {
  margin-bottom: 10px;
}

.title-tag,
.inline-tag {
  margin-left: 6px;
  vertical-align: middle;
}

.label-row {
  display: flex;
  gap: 8px;
  width: 100%;
  margin-bottom: 6px;
}

.label-row .el-input {
  flex: 1;
  max-width: none !important;
}

/* Flex-fill: page fills app-main; the table row fills the rest. */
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
  display: block;
}

:deep(.fix-table) {
  height: 100% !important;
}
</style>
