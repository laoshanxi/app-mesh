<template>
  <div>
    <el-card shadow="never" class="register-card">
      <el-form ref="permissionFormDom" :model="permissionForm" :rules="permissionRules" label-width="160px">
        <el-form-item label="Role">
          <label v-if="propForm.name != null && propForm.name.length > 0">{{ propForm.name }}</label>
          <el-input v-if="propForm.name == null || propForm.name.length === 0" v-model="permissionForm.name"></el-input>
        </el-form-item>
        <el-form-item label="Permissions" prop="permissions">
          <div style="width: 100%;">
            <el-transfer
              v-model="permissionForm.permissions" class="permission-transfer" filterable
              filter-placeholder="Filter" :titles="['All permissions', 'Role permissions']"
              :data="permissions"
            ></el-transfer>
          </div>
        </el-form-item>
      </el-form>
    </el-card>
    <div class="dialog-footer">
      <el-button @click="cancel()">Cancel</el-button>
      <el-button @click="reset()">Reset</el-button>
      <el-button type="primary" :disabled="permissionsLoadFailed" @click="savePermissions()">Save</el-button>
    </div>
  </div>
</template>

<script>
import { getClient } from '@/utils/appmeshClient'
import { ElMessage, ElMessageBox } from "element-plus";

export default {
  name: "RoleForm",
  props: { propForm: { type: Object, default: () => ({}) } },
  emits: ['close', 'success'],
  data() {
    return {
      permissionForm: {
        permissions: [],
      },
      permissions: [],
      permissionsLoadFailed: false,
      permissionRules: {},
      // Permissions the role had when the form was filled: the baseline for
      // the save-time empty-list confirmation.
      initialPermissions: [],
    };
  },
  watch: {
    propForm: {
      handler: function (val, old) {
        if (val === old) {
          return;
        }

        this.setFromWithProps();
      },
      immediate: false,
    },
  },
  created() {
    this.resetForm();
    this.setFromWithProps();
    this.initData();
  },
  mounted() { },
  methods: {
    initData() {
      getClient().listPermissions()
        .then((res) => {
          if (res) {
            let permission = null;
            for (let i = 0; i < res.length; i++) {
              permission = res[i]
              this.permissions.push({
                label: permission,
                key: permission,
                pinyin: permission,
              });
            }
          }
          // The transfer only renders model keys that exist in :data, and its
          // add-to-right rebuilds the model from :data — a role permission
          // absent from the catalog would be invisible AND silently stripped
          // on the next move. Surface it as a regular entry so it stays
          // visible and survives editing.
          const known = new Set(this.permissions.map((p) => p.key));
          for (const permission of this.permissionForm.permissions || []) {
            if (!known.has(permission)) {
              this.permissions.push({
                label: permission,
                key: permission,
                pinyin: permission,
              });
            }
          }
          this.permissionsLoadFailed = false;
        })
        .catch((err) => {
          console.warn(err);
          this.permissionsLoadFailed = true;
          ElMessage.error("Failed to load the permission list (requires the \"permission-list\" permission); saving is disabled.");
        })
        .then(() => { });
    },
    setFromWithProps() {
      if (Object.keys(this.propForm).length !== 0) {
        this.permissionForm = this.merge(this.propForm, this.permissionForm);
        // el-transfer replaces the v-model array on every move; copy the
        // prop's array instead of binding the roles-table row's live one.
        this.permissionForm.permissions = Array.isArray(this.propForm.permissions)
          ? this.propForm.permissions.slice()
          : [];
      } else {
        this.resetForm();
      }
      this.initialPermissions = (this.permissionForm.permissions || []).slice();
    },
    resetForm() {
      this.permissionForm = {
        permissions: [],
      };
    },
    cancel() {
      this.$emit("close");
    },
    reset() {
      // Not $refs.permissionFormDom.resetFields(): the drawer content mounts
      // once and is reused across roles, so form-item "initial" values would
      // be the first-opened role's. Re-sync from the current prop instead.
      this.setFromWithProps();
    },

    async savePermissions() {
      if (this.permissionsLoadFailed) return;
      const target = this.permissionForm.permissions || [];
      // Data-loss guard: clearing a role that had permissions is a one-click
      // foot-gun in the transfer UI — require an explicit second confirmation.
      if (this.initialPermissions.length > 0 && target.length === 0) {
        try {
          await ElMessageBox.confirm(
            `Save an empty permission list for role <${this.permissionForm.name}>? ` +
            `This removes all ${this.initialPermissions.length} permissions it currently has.`,
            "Confirm",
            {
              confirmButtonText: "Clear all permissions",
              cancelButtonText: "Cancel",
              type: "warning",
            }
          );
        } catch (e) {
          return; // canceled: keep the drawer open with the current selection
        }
      }
      getClient().updateRole(
        this.permissionForm.name,
        this.permissionForm.permissions
      ).then(() => {
          if (this.propForm.name == null) {
            ElMessage.success("Role " + this.permissionForm.name + " add successfully.");
          } else {
            ElMessage.success("Role " + this.permissionForm.name + " update successfully.");
          }

          this.$emit("success");
          this.cancel();
        })
        .catch((err) => { console.warn(err); })
        .then(() => { });
    },

    merge(local, origin) {
      for (const key in local) {
        origin[key] =
          origin[key] && origin[key].toString() === "[object Object]"
            ? this.merge(origin[key], local[key])
            : (origin[key] = local[key]);
      }
      return origin;
    },
  },
};
</script>

<style scoped>
.register-card {
  height: calc(100vh - 136px) !important;
  overflow-y: auto;
}

.register-card .el-input {
  width: 350px;
  margin-right: 10px;
}

.right-drawer .dialog-footer {
  /* same action-bar metrics as the Configuration page footer */
  border-top: 1px solid #ebeef5;
  background-color: #ffffff;
  width: 100%;
  position: absolute;
  bottom: 0px;
  box-sizing: border-box;
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 10px;
  height: 52px;
  padding: 0 16px;
}

.detail-card {
  height: calc(100vh - 77px) !important;
  overflow-y: auto;
}
</style>
<style>
.permission-transfer .el-transfer-panel {
  width: 222px;
  height: 400px;
}

.permission-transfer .el-transfer-panel .el-transfer-panel__body,
.permission-transfer .el-transfer-panel .el-transfer-panel__list.is-filterable {
  height: 296px;
}

.permission-transfer .el-transfer__buttons {
  padding: 0 10px;
}

.permission-transfer .el-transfer__buttons .el-button + .el-button {
  margin-left: 0;
}
</style>
