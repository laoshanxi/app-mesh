<template>
  <div class="app-container">
    <h1 class="page-title">Roles</h1>
    <el-row>
      <el-button-group>
        <el-button v-if="$hasPermission('role-set')" type="primary" :icon="Plus" @click="btnClick('new')">New</el-button>
        <el-button
          v-if="$hasPermission('role-delete')" type="danger" :icon="Delete" :disabled="!isSelected"
          @click="btnClick('delete')"
        >
          Delete
        </el-button>
        <el-button
          v-if="$hasPermission('role-set')" type="success" :icon="Key" :disabled="!isSelected"
          @click="btnClick('permissions')"
        >
          Permissions
        </el-button>
      </el-button-group>
    </el-row>
    <el-row class="fill-row">
      <el-table
        ref="roleTable" :key="tableKey" v-loading="listLoading" :data="list" element-loading-text="Loading" border
        style="width: 100%" height="100%" class="fix-table" highlight-current-row @current-change="currentRowChange"
      >
        <el-table-column label="Name" width="200">
          <template #default="scope">{{ scope.row.name }}</template>
        </el-table-column>

        <el-table-column label="Permissions">
          <template #default="scope">
            <el-tag
              v-for="permission in scope.row.permissions" :key="permission" type="info"
              style="margin:0px 5px 5px 0px;"
            >
              {{ permission }}
            </el-tag>
          </template>
        </el-table-column>
        <template #empty>
          <list-empty :error="listError" @retry="refreshData" />
        </template>
      </el-table>
    </el-row>
    <el-drawer
      v-model="permissionsVisible"
      class="right-drawer" size="60%"
    >
      <template #header><span>{{ selectedForm.name == null ? 'Add role' : 'Update role permissions' }}</span></template>
      <permissions :prop-form="selectedForm" @close="permissionsVisible = false" @success="updatePermissionsSuccess()">
      </permissions>
    </el-drawer>
  </div>
</template>

<script>
import { getClient } from '@/utils/appmeshClient'
import { ElMessageBox, ElMessage } from "element-plus";
import { markRaw } from 'vue'
import { Plus, Delete, Key } from "@element-plus/icons-vue";
import permissions from "./permissions/index.vue";
import ListEmpty from "@/components/ListEmpty/index.vue";
import { useUserStore } from "@/store/user";

export default {
  components: {
    permissions,
    ListEmpty,
  },
  data() {
    return {
      Plus: markRaw(Plus), Delete: markRaw(Delete), Key: markRaw(Key),
      tableKey: 0,
      isSelected: false,
      list: null,
      listLoading: false,
      listError: false,

      currentRow: null,
      permissionsVisible: false,
      selectedForm: {},
    };
  },
  computed: {
    canSet() {
      return useUserStore().permissions?.includes("role-set");
    },
    canDelete() {
      return useUserStore().permissions?.includes("role-delete");
    },
  },
  mounted() {
    this.refreshData();
  },
  methods: {
    updatePermissionsSuccess() {
      this.refreshData();
    },
    refreshData() {
      const selectedName = this.currentRow ? this.currentRow.name : null;
      this.listLoading = true;
      this.list = [];
      getClient().listRoles().then((res) => {
          if (res) {
            for (let p in res) {
              this.list.push({
                name: p,
                permissions: res[p],
              });
            }
          }
          this.listLoading = false;
          this.listError = false;
          if (selectedName && this.$refs.roleTable) {
            const row = this.list.find(r => r.name === selectedName);
            if (row) {
              this.$nextTick(() => {
                this.$refs.roleTable.setCurrentRow(row);
              });
            }
          }
        },
        () => {
          this.listError = true; // failed fetch: retryable empty-state, not "No Data"
          this.listLoading = false;
        }
      ).catch((err) => { console.warn(err); this.listError = true; });
    },
    btnClick(action) {
      switch (action) {
        case "new": {
          this.selectedForm = {};
          this.permissionsVisible = true;
          return;
        }
        case "delete": {
          this.delRole();
          return;
        }
        case "permissions": {
          this.selectedForm = {
            name: this.currentRow.name,
            permissions: this.currentRow.permissions,
          };
          this.permissionsVisible = true;
          return;
        }
      }
    },
    delRole() {
      ElMessageBox.confirm(
        `Do you want to delete the role <${this.currentRow.name}>?`,
        "Confirm",
        {
          confirmButtonText: "Confirm",
          cancelButtonText: "Cancel",
          type: "warning",
        }
      ).then(() => {
        this.listLoading = true;
        getClient().deleteRole(this.currentRow.name).then(
          () => {
            ElMessage.success("Role " + this.currentRow.name + " had deleted.");
            this.refreshData();
          },
          () => {
            this.listLoading = false;
          }
        );
      }).catch(() => {
        ElMessage({
          type: 'info',
          message: 'Delete canceled'
        });
      });
    },
    currentRowChange(currentRow, _oldCurrentRow) {
      this.currentRow = currentRow;
      if (!currentRow) {
        this.isSelected = false;
        return;
      }
      this.isSelected = true;
    },
  },
};
</script>

<style scoped>
.el-table th.gutter {
  display: table-cell !important;
}

.el-row {
  margin-bottom: 8px;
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
</style>
