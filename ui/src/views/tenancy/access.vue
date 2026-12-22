<template>
  <div class="app-container access-page">
    <h1 class="page-title">
      Access Control
      <el-tag size="small" type="warning" effect="plain" class="title-tag">namespace: {{ activeNamespace }}</el-tag>
    </h1>

    <el-tabs v-model="activeTab" class="access-tabs">
      <!-- Bindings -->
      <el-tab-pane label="Bindings" name="bindings">
        <el-row class="toolbar">
          <el-button-group>
            <el-button v-if="canManageAllowBindings" type="primary" :icon="Plus" @click="openCreateBinding">New Binding</el-button>
            <el-button :icon="Refresh" :loading="bindingsLoading" @click="loadBindings">Refresh</el-button>
          </el-button-group>
          <span class="toolbar-hint">
            Allow bindings can be managed by policy-set holders and namespace-admin; deny bindings require policy-set.
          </span>
        </el-row>
        <el-alert
          v-if="!canManageAllowBindings" type="info" :closable="false" show-icon class="page-alert"
          title="Creating and deleting allow bindings requires policy-set or the full namespace-admin capability. Deny bindings always require policy-set."
        />
        <el-alert
          v-if="bindingsError" :title="bindingsError" type="error" show-icon :closable="false"
          class="page-alert"
        />
        <el-table
          v-loading="bindingsLoading" :data="bindings" element-loading-text="Loading" border
          style="width: 100%" max-height="520" highlight-current-row
        >
          <el-table-column label="ID" min-width="180" show-overflow-tooltip>
            <template #default="scope">{{ scope.row.id }}</template>
          </el-table-column>
          <el-table-column label="Effect" width="95" align="center">
            <template #default="scope">
              <el-tag size="small" :type="scope.row.effect === 'deny' ? 'danger' : 'success'">
                {{ scope.row.effect || "allow" }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="Role / Actions" min-width="240">
            <template #default="scope">
              <el-tag v-if="scope.row.role" size="small" type="info">{{ scope.row.role }}</el-tag>
              <template v-else>
                <el-tag
                  v-for="resource in scope.row.resources || []" :key="'resource-' + resource"
                  size="small" type="info" class="inline-tag"
                >
                  {{ resource }}
                </el-tag>
                <el-tag
                  v-for="action in scope.row.actions || []" :key="'action-' + action"
                  size="small" class="inline-tag"
                >
                  {{ action }}
                </el-tag>
              </template>
            </template>
          </el-table-column>
          <el-table-column label="Subjects" min-width="240">
            <template #default="scope">
              <el-tag
                v-for="subject in scope.row.subjects || []" :key="subject.kind + ':' + subject.name"
                size="small" type="warning" class="inline-tag"
              >
                {{ subject.kind }}:{{ subject.name }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="Resource Names" min-width="160">
            <template #default="scope">
              <template v-if="(scope.row.resourceNames || []).length">
                <el-tag
                  v-for="name in scope.row.resourceNames" :key="name" size="small"
                  class="inline-tag"
                >
                  {{ name }}
                </el-tag>
              </template>
              <span v-else>-</span>
            </template>
          </el-table-column>
          <el-table-column v-if="canManageAllowBindings" label="Actions" width="185" align="center">
            <template #default="scope">
              <el-button
                size="small" :icon="Edit" :disabled="!canManageBinding(scope.row)"
                :title="canManageBinding(scope.row) ? 'Edit binding' : 'Deny bindings require policy-set permission'"
                @click="openEditBinding(scope.row)"
              >
                Edit
              </el-button>
              <el-button
                size="small" type="danger" :icon="Delete" :disabled="!canManageBinding(scope.row)"
                :title="canManageBinding(scope.row) ? 'Delete binding' : 'Deny bindings require policy-set permission'"
                @click="removeBinding(scope.row)"
              >
                Delete
              </el-button>
            </template>
          </el-table-column>
          <template #empty>
            <list-empty :error="!!bindingsError" @retry="loadBindings" />
          </template>
        </el-table>
      </el-tab-pane>

      <!-- Roles (view) -->
      <el-tab-pane label="Roles" name="roles">
        <el-row class="toolbar">
          <el-button-group>
            <el-button :icon="Refresh" :loading="rolesLoading" @click="loadRoles">Refresh</el-button>
          </el-button-group>
          <span class="toolbar-hint">
            Role definitions are cluster-wide and read-only here. Built-in roles cannot be changed.
          </span>
        </el-row>
        <el-alert
          v-if="rolesError" :title="rolesError" type="error" show-icon :closable="false"
          class="page-alert"
        />
        <el-table
          v-loading="rolesLoading" :data="roles" element-loading-text="Loading" border
          style="width: 100%" max-height="520"
        >
          <el-table-column label="Name" min-width="180">
            <template #default="scope">{{ scope.row.name }}</template>
          </el-table-column>
          <el-table-column label="Type" width="110" align="center">
            <template #default="scope">
              <el-tag size="small" :type="scope.row.builtin ? 'info' : 'primary'">
                {{ scope.row.builtin ? "built-in" : "custom" }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="Rules" min-width="460">
            <template #default="scope">
              <div v-for="(rule, index) in scope.row.rules || []" :key="index" class="rule-line">
                <el-tag
                  v-for="resource in rule.resources || []" :key="'resource-' + resource"
                  size="small" type="info" class="inline-tag"
                >
                  {{ resource }}
                </el-tag>
                <el-tag
                  v-for="action in rule.actions || []" :key="'action-' + action"
                  size="small" class="inline-tag"
                >
                  {{ action }}
                </el-tag>
                <span v-if="rule.resourceNames && rule.resourceNames.length" class="rule-names">
                  names: {{ rule.resourceNames.join(", ") }}
                </span>
              </div>
            </template>
          </el-table-column>
          <template #empty>
            <list-empty :error="!!rolesError" @retry="loadRoles" />
          </template>
        </el-table>
      </el-tab-pane>

      <!-- Groups -->
      <el-tab-pane label="Groups" name="groups">
        <el-row class="toolbar">
          <el-button-group>
            <el-button v-if="hasPolicySet" type="primary" :icon="Plus" @click="openCreateGroup">
              New Group
            </el-button>
            <el-button :icon="Refresh" :loading="groupsLoading" @click="loadGroups">Refresh</el-button>
          </el-button-group>
        </el-row>
        <el-alert
          v-if="!hasPolicySet" type="info" :closable="false" show-icon class="page-alert"
          title="Group management requires the policy-set permission"
        />
        <el-alert
          v-if="groupsError" :title="groupsError" type="error" show-icon :closable="false"
          class="page-alert"
        />
        <el-table
          v-loading="groupsLoading" :data="groups" element-loading-text="Loading" border
          style="width: 100%" max-height="520"
        >
          <el-table-column label="Name" min-width="180">
            <template #default="scope">{{ scope.row.name }}</template>
          </el-table-column>
          <el-table-column label="Members" min-width="320">
            <template #default="scope">
              <template v-if="(scope.row.members || []).length">
                <el-tag
                  v-for="member in scope.row.members" :key="member" size="small" type="info"
                  class="inline-tag"
                >
                  {{ member }}
                </el-tag>
              </template>
              <span v-else>-</span>
            </template>
          </el-table-column>
          <el-table-column v-if="hasPolicySet" label="Actions" width="270" align="center">
            <template #default="scope">
              <el-button size="small" :icon="Edit" @click="openMembers(scope.row)">Members</el-button>
              <el-button size="small" type="danger" :icon="Delete" @click="removeGroup(scope.row)">
                Delete
              </el-button>
            </template>
          </el-table-column>
          <template #empty>
            <list-empty :error="!!groupsError" @retry="loadGroups" />
          </template>
        </el-table>
      </el-tab-pane>

      <!-- Effective permissions -->
      <el-tab-pane label="Effective Permissions" name="effective">
        <el-form :inline="true" class="effective-form" @submit.prevent="checkEffective">
          <el-form-item label="Subject">
            <el-input
              v-model="effectiveForm.subject" placeholder="Principal ID or group name"
              aria-label="Subject" class="effective-input"
            />
          </el-form-item>
          <el-form-item label="Resource">
            <el-input
              v-model="effectiveForm.resource" placeholder="apps or apps/orders-api (optional)"
              aria-label="Resource" class="effective-input"
            />
          </el-form-item>
          <el-form-item>
            <el-button type="primary" :icon="Search" :loading="effectiveLoading" @click="checkEffective">
              Check
            </el-button>
          </el-form-item>
        </el-form>
        <p class="hint">
          The subject is a principal ID or group name. The resource is a resource type or a
          resource name (for example <code>apps</code> or <code>apps/orders-api</code>).
        </p>
        <el-alert
          v-if="effectiveError" :title="effectiveError" type="error" show-icon :closable="false"
          class="page-alert"
        />
        <el-card v-if="effectiveResult" shadow="never" class="result-card">
          <el-descriptions :column="1" border>
            <el-descriptions-item label="Decision">
              <el-tag :type="effectiveResult.allow ? 'success' : 'danger'">
                {{ effectiveResult.allow ? "Allowed" : "Denied" }}
              </el-tag>
            </el-descriptions-item>
            <el-descriptions-item label="Reason">
              {{ effectiveResult.reason || "-" }}
            </el-descriptions-item>
            <el-descriptions-item label="Revision">
              {{ effectiveResult.revision ?? "-" }}
            </el-descriptions-item>
            <el-descriptions-item label="Effective actions">
              <template v-if="(effectiveResult.effective_actions || []).length">
                <el-tag
                  v-for="action in effectiveResult.effective_actions" :key="action"
                  size="small" class="inline-tag"
                >
                  {{ action }}
                </el-tag>
              </template>
              <span v-else>-</span>
            </el-descriptions-item>
          </el-descriptions>
        </el-card>
      </el-tab-pane>

      <!-- Policy export / apply -->
      <el-tab-pane label="Policy" name="policy">
        <h3 class="sec-title">Export policy</h3>
        <el-row class="toolbar">
          <el-button-group>
            <el-button
              v-if="hasPolicyView" type="primary" :icon="Refresh" :loading="policyExportLoading"
              @click="loadPolicyExport"
            >
              Export policy
            </el-button>
            <el-button v-if="policyExport" :icon="Download" @click="downloadPolicy">
              Download JSON
            </el-button>
          </el-button-group>
        </el-row>
        <el-alert
          v-if="!hasPolicyView" type="info" :closable="false" show-icon class="page-alert"
          title="Exporting policy requires the policy-view permission"
        />
        <el-alert
          v-if="policyExportError" :title="policyExportError" type="error" show-icon :closable="false"
          class="page-alert"
        />
        <div v-if="policyExport" class="export-panel">
          <div class="hint">Policy revision: {{ policyExport.revision ?? "-" }}</div>
          <pre class="policy-json" aria-label="Exported policy JSON">{{ policyExportText }}</pre>
        </div>

        <el-divider />

        <h3 class="sec-title">Apply policy</h3>
        <el-alert
          v-if="!hasPolicySet" type="info" :closable="false" show-icon class="page-alert"
          title="Applying policy requires the policy-set permission"
        />
        <el-alert
          v-if="policyApplyError" :title="policyApplyError" type="error" show-icon :closable="false"
          class="page-alert"
        />
        <el-input
          v-model="policyText" type="textarea" :autosize="{ minRows: 10, maxRows: 20 }"
          class="policy-textarea" aria-label="Policy YAML or JSON"
          placeholder="Paste multi-document YAML or JSON policy documents (Namespace, Role, RoleBinding)."
        />
        <div class="apply-actions">
          <span class="hint">Every apply starts with a dry run and requires confirmation of the change summary.</span>
          <el-button
            v-if="hasPolicySet" type="primary" :loading="policyApplying" @click="submitPolicyApply"
          >
            Review changes (dry run)
          </el-button>
        </div>
        <div v-if="policyApplyResult" class="result-card">
          <el-alert
            :type="policyApplyResult.applied ? 'success' : 'info'" :closable="false" show-icon
            :title="policyApplyResult.dry_run ? 'Dry run result (not applied)'
              : (policyApplyResult.applied ? 'Policy applied' : 'No policy changes applied')"
          />
          <p class="result-line">
            Revision: {{ policyApplyResult.revision ?? "-" }} · Applied:
            {{ policyApplyResult.applied_count ?? "-" }}
          </p>
          <el-table :data="policyApplyResult.changes || []" size="small" border style="width: 100%">
            <el-table-column prop="kind" label="Kind" width="140" />
            <el-table-column prop="namespace" label="Namespace" min-width="120">
              <template #default="scope">{{ scope.row.namespace || "-" }}</template>
            </el-table-column>
            <el-table-column prop="name" label="Name" min-width="180" />
            <el-table-column label="Action" width="120">
              <template #default="scope">
                <el-tag size="small" :type="changeTagType(scope.row.action)">
                  {{ scope.row.action }}
                </el-tag>
              </template>
            </el-table-column>
            <template #empty>
              <span class="hint">No changes.</span>
            </template>
          </el-table>
        </div>
      </el-tab-pane>
    </el-tabs>

    <el-dialog
      v-model="policyConfirmVisible" title="Confirm policy changes" width="min(720px, 92vw)" align-center
      :close-on-click-modal="false"
    >
      <el-alert
        type="warning" show-icon :closable="false" class="dialog-alert"
        title="The dry run has not changed policy. Applying will commit every create, update, and delete listed below."
      />
      <el-table :data="policyApplyResult?.changes || []" size="small" border style="width: 100%" max-height="360">
        <el-table-column prop="kind" label="Kind" width="130" />
        <el-table-column prop="namespace" label="Namespace" min-width="110">
          <template #default="scope">{{ scope.row.namespace || "-" }}</template>
        </el-table-column>
        <el-table-column prop="name" label="Name" min-width="160" />
        <el-table-column label="Action" width="110">
          <template #default="scope">
            <el-tag size="small" :type="changeTagType(scope.row.action)">{{ scope.row.action }}</el-tag>
          </template>
        </el-table-column>
      </el-table>
      <template #footer>
        <el-button @click="policyConfirmVisible = false">Cancel</el-button>
        <el-button type="danger" :loading="policyApplying" @click="confirmPolicyApply">Apply reviewed changes</el-button>
      </template>
    </el-dialog>

    <!-- Create or edit binding dialog -->
    <el-dialog
      v-model="bindingDialogVisible" :title="bindingOperation === 'create' ? 'Create Binding' : `Edit Binding — ${bindingOriginalId}`"
      width="min(720px, 92vw)" align-center :close-on-click-modal="false"
    >
      <el-alert
        v-if="bindingDialogError" :title="bindingDialogError" type="error" show-icon :closable="false"
        class="dialog-alert"
      />
      <el-form label-width="130px" class="responsive-form" @submit.prevent="submitBinding">
        <el-form-item label="Binding ID" :error="bindingFieldErrors.id">
          <el-input
            v-model="bindingForm.id" :disabled="bindingOperation === 'edit'"
            placeholder="Leave blank to generate automatically" autocomplete="off"
          />
        </el-form-item>
        <el-form-item label="Effect" :error="bindingFieldErrors.effect">
          <el-select v-model="bindingForm.effect" style="width: 100%">
            <el-option label="allow" value="allow" />
            <el-option label="deny" value="deny" :disabled="!hasPolicySet" />
          </el-select>
          <div v-if="bindingForm.effect === 'deny'" class="hint warning-hint">
            Deny bindings require the policy-set permission and override every allow and owner rule.
          </div>
        </el-form-item>
        <el-form-item label="Grant">
          <el-radio-group v-model="bindingMode">
            <el-radio-button value="role">Role</el-radio-button>
            <el-radio-button value="inline">Inline rule</el-radio-button>
          </el-radio-group>
        </el-form-item>
        <template v-if="bindingMode === 'role'">
          <el-form-item label="Role" :error="bindingFieldErrors.role">
            <el-select
              v-model="bindingForm.role" filterable allow-create default-first-option
              placeholder="Select or type a role" style="width: 100%"
            >
              <el-option
                v-for="role in roles" :key="role.name"
                :label="role.builtin ? role.name + ' (built-in)' : role.name" :value="role.name"
              />
            </el-select>
          </el-form-item>
        </template>
        <template v-else>
          <el-form-item label="Resources" :error="bindingFieldErrors.resources">
            <el-select v-model="bindingForm.resources" multiple placeholder="Select resource types" style="width: 100%">
              <el-option label="apps" value="apps" />
            </el-select>
          </el-form-item>
          <el-form-item label="Actions" :error="bindingFieldErrors.actions">
            <el-select
              v-model="bindingForm.actions" multiple filterable allow-create default-first-option
              placeholder="Select or type actions" style="width: 100%"
            >
              <el-option-group label="apps actions">
                <el-option v-for="action in appActions" :key="'apps-' + action" :label="action" :value="action" />
              </el-option-group>
            </el-select>
          </el-form-item>
          <el-form-item label="Resource names" :error="bindingFieldErrors.resourceNames">
            <el-input
              v-model="bindingForm.resourceNamesText"
              placeholder="Optional: comma-separated exact names (no wildcards)"
              autocomplete="off"
            />
          </el-form-item>
        </template>
        <el-form-item label="Subjects" :error="bindingFieldErrors.subjects">
          <div class="subject-rows">
            <div v-for="(subject, index) in bindingForm.subjects" :key="index" class="subject-row">
              <el-select v-model="subject.kind" class="subject-kind" aria-label="Subject kind">
                <el-option label="principal" value="principal" />
                <el-option label="group" value="group" />
                <el-option label="service" value="service" />
              </el-select>
              <el-input
                v-model="subject.name" placeholder="Principal ID or group name"
                aria-label="Subject name" style="flex: 1" autocomplete="off"
              />
              <el-button
                :icon="Delete" aria-label="Remove subject"
                :disabled="bindingForm.subjects.length === 1"
                @click="bindingForm.subjects.splice(index, 1)"
              />
            </div>
            <el-button size="small" :icon="Plus" @click="bindingForm.subjects.push({ kind: 'group', name: '' })">
              Add subject
            </el-button>
          </div>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="bindingDialogVisible = false">Cancel</el-button>
        <el-button
          :type="bindingForm.effect === 'deny' ? 'danger' : 'primary'" :loading="bindingSaving"
          @click="submitBinding"
        >
          {{ bindingOperation === 'create' ? 'Create binding' : 'Save changes' }}
        </el-button>
      </template>
    </el-dialog>

    <!-- Create group dialog -->
    <el-dialog
      v-model="createGroupVisible" :title="createGroupExisting && createGroupReplace ? 'Replace Group' : 'New Group'"
      width="min(480px, 92vw)" align-center
      @closed="createGroupError = ''; createGroupReplace = false; createGroupExisting = null"
    >
      <el-alert
        v-if="createGroupError" :title="createGroupError" type="error" show-icon :closable="false"
        class="dialog-alert"
      />
      <el-form label-width="90px" class="responsive-form" @submit.prevent="submitCreateGroup">
        <el-form-item label="Name" required>
          <el-input v-model="createGroupForm.name" placeholder="team-a" autocomplete="off" />
        </el-form-item>
        <el-form-item label="Replace">
          <el-checkbox v-model="createGroupReplace">
            Replace the existing group and permanently clear all its members
          </el-checkbox>
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="createGroupVisible = false">Cancel</el-button>
        <el-button
          :type="createGroupExisting && createGroupReplace ? 'danger' : 'primary'"
          :loading="creatingGroup" @click="submitCreateGroup"
        >
          {{ createGroupExisting && createGroupReplace ? 'Replace group and clear members' : 'Create group' }}
        </el-button>
      </template>
    </el-dialog>

    <!-- Group members dialog -->
    <el-dialog
      v-model="membersDialogVisible" :title="`Members — ${membersGroupName}`" width="min(620px, 92vw)" align-center
      :close-on-click-modal="false"
    >
      <el-alert
        v-if="membersError" :title="membersError" type="error" show-icon :closable="false"
        class="dialog-alert"
      />
      <div class="member-list">
        <div v-for="(member, index) in membersList" :key="member" class="member-row">
          <span class="member-name">{{ member }}</span>
          <el-button
            size="small" :icon="Delete" aria-label="Remove member"
            @click="membersList.splice(index, 1)"
          />
        </div>
        <span v-if="!membersList.length" class="hint">No members.</span>
      </div>
      <div class="member-add">
        <el-input
          v-model="newMember" placeholder="Principal ID" aria-label="New group member"
          autocomplete="off" @keyup.enter="addMember"
        />
        <el-button :icon="Plus" @click="addMember">Add</el-button>
      </div>
      <div class="hint">
        Add or remove members, then Save. The full member list is sent with PUT; every member must be an active principal ID.
      </div>
      <template #footer>
        <el-button @click="membersDialogVisible = false">Cancel</el-button>
        <el-button type="primary" :loading="membersSaving" @click="saveMembers">Save</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script>
import { markRaw } from "vue";
import { Plus, Delete, Edit, Refresh, Search, Download } from "@element-plus/icons-vue";
import { ElMessage, ElMessageBox } from "element-plus";
import ListEmpty from "@/components/ListEmpty/index.vue";
import {
  listBindings,
  putBinding,
  deleteBinding,
  listRoles,
  listGroups,
  getGroup,
  getBinding,
  putGroup,
  deleteGroup,
  effectiveBindings,
  exportPolicy,
  applyPolicy,
  parsePolicyDocuments,
  apiErrorMessage,
} from "@/services/tenancy";
import {
  bindingCreateConflictMessage,
  GROUP_NAME_RE,
  groupCreateConflictMessage,
  parseResourceNames,
  validateBindingInput,
} from "@/utils/tenancyRules";
import {
  APP_ACTIONS,
  canManageAllowBindings as allowBindingsPermitted,
  canManageBinding as bindingPermitted,
} from "@/utils/namespacePermissions";
import { useTenancyStore } from "@/store/tenancy";
import { useUserStore } from "@/store/user";

export default {
  name: "TenancyAccess",
  components: { ListEmpty },
  data() {
    return {
      Plus: markRaw(Plus),
      Delete: markRaw(Delete),
      Edit: markRaw(Edit),
      Refresh: markRaw(Refresh),
      Search: markRaw(Search),
      Download: markRaw(Download),
      activeTab: "bindings",
      appActions: APP_ACTIONS,

      bindings: [],
      bindingsLoading: false,
      bindingsError: "",

      roles: [],
      rolesLoading: false,
      rolesError: "",

      groups: [],
      groupsLoading: false,
      groupsError: "",

      bindingDialogVisible: false,
      bindingSaving: false,
      bindingDialogError: "",
      bindingFieldErrors: {},
      bindingOperation: "create",
      bindingOriginalId: "",
      bindingMode: "role",
      bindingForm: {
        id: "",
        effect: "allow",
        role: "",
        resources: [],
        actions: [],
        resourceNamesText: "",
        subjects: [{ kind: "principal", name: "" }],
      },

      createGroupVisible: false,
      creatingGroup: false,
      createGroupError: "",
      createGroupReplace: false,
      createGroupExisting: null,
      createGroupForm: { name: "" },

      membersDialogVisible: false,
      membersSaving: false,
      membersError: "",
      membersGroupName: "",
      membersList: [],
      newMember: "",

      effectiveForm: { subject: "", resource: "" },
      effectiveLoading: false,
      effectiveError: "",
      effectiveResult: null,

      policyText: "",
      policyDryRun: true,
      policyDocuments: [],
      policyConfirmVisible: false,
      policyExport: null,
      policyExportLoading: false,
      policyExportError: "",
      policyApplying: false,
      policyApplyError: "",
      policyApplyResult: null,
    };
  },
  computed: {
    activeNamespace() {
      return useTenancyStore().activeNamespace;
    },
    effectiveActions() {
      return useTenancyStore().effectiveActions || [];
    },
    legacyPermissions() {
      return useUserStore().permissions || [];
    },
    canManageAllowBindings() {
      return allowBindingsPermitted(this.legacyPermissions, this.effectiveActions);
    },
    hasPolicySet() {
      return this.hasPermission("policy-set");
    },
    hasPolicyView() {
      return this.hasPermission("policy-view");
    },
    policyExportText() {
      return this.policyExport ? JSON.stringify(this.policyExport, null, 2) : "";
    },
  },
  watch: {
    activeNamespace() {
      this.bindingDialogVisible = false;
      this.createGroupVisible = false;
      this.membersDialogVisible = false;
      this.policyConfirmVisible = false;
      this.effectiveResult = null;
      this.effectiveError = "";
      this.policyExport = null;
      this.policyExportError = "";
      this.policyApplyResult = null;
      this.policyApplyError = "";
      this.loadBindings();
      this.loadRoles();
      this.loadGroups();
      this.loadEffectiveActions();
    },
  },
  created() {
    this.effectiveForm.subject = useUserStore().account || "";
    this.loadEffectiveActions();
    this.loadBindings();
    this.loadRoles();
    this.loadGroups();
  },
  methods: {
    hasPermission(required) {
      const granted = this.legacyPermissions;
      const list = Array.isArray(required) ? required : [required];
      return list.some((permission) => granted.includes(permission));
    },
    canManageBinding(binding) {
      return bindingPermitted(this.legacyPermissions, this.effectiveActions, binding);
    },
    loadEffectiveActions() {
      return useTenancyStore().fetchEffectiveActions(this.activeNamespace).catch(() => {});
    },
    async loadBindings() {
      this.bindingsLoading = true;
      this.bindingsError = "";
      try {
        const data = await listBindings(this.activeNamespace);
        this.bindings = Array.isArray(data) ? data : [];
      } catch (error) {
        this.bindings = [];
        this.bindingsError = apiErrorMessage(error);
      } finally {
        this.bindingsLoading = false;
      }
    },
    async loadRoles() {
      this.rolesLoading = true;
      this.rolesError = "";
      try {
        const data = await listRoles(this.activeNamespace);
        this.roles = Array.isArray(data) ? data : [];
      } catch (error) {
        this.roles = [];
        this.rolesError = apiErrorMessage(error);
      } finally {
        this.rolesLoading = false;
      }
    },
    async loadGroups() {
      this.groupsLoading = true;
      this.groupsError = "";
      try {
        const data = await listGroups();
        this.groups = Array.isArray(data) ? data : [];
      } catch (error) {
        this.groups = [];
        this.groupsError = apiErrorMessage(error);
      } finally {
        this.groupsLoading = false;
      }
    },

    openCreateBinding() {
      this.bindingOperation = "create";
      this.bindingOriginalId = "";
      this.bindingMode = "role";
      this.bindingForm = {
        id: "",
        effect: "allow",
        role: "",
        resources: [],
        actions: [],
        resourceNamesText: "",
        subjects: [{ kind: "principal", name: useUserStore().account || "" }],
      };
      this.bindingDialogError = "";
      this.bindingFieldErrors = {};
      this.bindingDialogVisible = true;
    },
    openEditBinding(row) {
      if (!this.canManageBinding(row)) return;
      this.bindingOperation = "edit";
      this.bindingOriginalId = row.id;
      this.bindingMode = row.role ? "role" : "inline";
      this.bindingForm = {
        id: row.id,
        effect: row.effect || "allow",
        role: row.role || "",
        resources: [...(row.resources || [])],
        actions: [...(row.actions || [])],
        resourceNamesText: (row.resourceNames || []).join(", "),
        subjects: (row.subjects || []).map(subject => ({ ...subject })),
      };
      this.bindingDialogError = "";
      this.bindingFieldErrors = {};
      this.bindingDialogVisible = true;
    },
    generateBindingId(effect) {
      const suffix = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
      return `b-${effect === "deny" ? "deny" : "allow"}-${suffix}`;
    },
    async submitBinding() {
      const form = this.bindingForm;
      const id = String(form.id || "").trim() || this.generateBindingId(form.effect);
      this.bindingDialogError = "";
      this.bindingFieldErrors = validateBindingInput({ ...form, mode: this.bindingMode }, id);
      const firstError = Object.values(this.bindingFieldErrors)[0];
      if (firstError) {
        this.bindingDialogError = firstError;
        return;
      }
      if (form.effect === "deny" && !this.hasPolicySet) {
        this.bindingFieldErrors.effect = "Deny bindings require policy-set permission.";
        this.bindingDialogError = this.bindingFieldErrors.effect;
        return;
      }

      this.bindingSaving = true;
      try {
        if (this.bindingOperation === "create") {
          try {
            await getBinding(this.activeNamespace, id);
            this.bindingFieldErrors.id = bindingCreateConflictMessage(id);
            this.bindingDialogError = this.bindingFieldErrors.id;
            return;
          } catch (error) {
            if (error?.statusCode !== 404) throw error;
          }
        }
        if (form.effect === "deny") {
          try {
            await ElMessageBox.confirm(
              `Create or update deny binding <${id}> in namespace <${this.activeNamespace}>? ` +
              "Its matching actions will be blocked even when another binding or ownership allows them.",
              "Confirm deny binding",
              {
                confirmButtonText: this.bindingOperation === "create" ? "Create deny binding" : "Save deny binding",
                cancelButtonText: "Cancel",
                type: "warning",
              }
            );
          } catch {
            return;
          }
        }
        const body = {
          id,
          namespace: this.activeNamespace,
          effect: form.effect,
          subjects: form.subjects.map(subject => ({
            kind: subject.kind,
            name: String(subject.name || "").trim(),
          })),
        };
        if (this.bindingMode === "role") {
          body.role = String(form.role || "").trim();
          const names = parseResourceNames(form.resourceNamesText);
          if (names.length) body.resourceNames = names;
        } else {
          body.resources = [...form.resources];
          body.actions = [...form.actions];
          const names = parseResourceNames(form.resourceNamesText);
          if (names.length) body.resourceNames = names;
        }
        await putBinding(this.activeNamespace, id, body);
        ElMessage.success(`Binding ${id} ${this.bindingOperation === "create" ? "created" : "updated"}.`);
        this.bindingDialogVisible = false;
        this.loadBindings();
        this.loadEffectiveActions();
      } catch (error) {
        this.bindingDialogError = this.bindingOperation === "create" && error?.statusCode === 409
          ? bindingCreateConflictMessage(id)
          : apiErrorMessage(error);
      } finally {
        this.bindingSaving = false;
      }
    },
    async removeBinding(row) {
      if (!this.canManageBinding(row)) return;
      try {
        await ElMessageBox.confirm(
          `Delete ${row.effect === "deny" ? "deny " : ""}binding <${row.id}> from namespace <${this.activeNamespace}>?`,
          row.effect === "deny" ? "Confirm deny binding deletion" : "Confirm binding deletion",
          { confirmButtonText: "Delete", cancelButtonText: "Cancel", type: "warning" }
        );
      } catch {
        return;
      }
      this.bindingsError = "";
      try {
        await deleteBinding(this.activeNamespace, row.id);
        ElMessage.success(`Binding ${row.id} deleted.`);
        this.loadBindings();
        this.loadEffectiveActions();
      } catch (error) {
        this.bindingsError = apiErrorMessage(error);
        ElMessage.error(this.bindingsError);
      }
    },

    openCreateGroup() {
      this.createGroupForm = { name: "" };
      this.createGroupReplace = false;
      this.createGroupExisting = null;
      this.createGroupError = "";
      this.createGroupVisible = true;
    },
    async submitCreateGroup() {
      const name = String(this.createGroupForm.name || "").trim();
      if (!name) {
        this.createGroupError = "Group name is required.";
        return;
      }
      if (!GROUP_NAME_RE.test(name) || name.length > 128) {
        this.createGroupError = "Group name must use letters, digits, '_', or '-' (max 128 characters).";
        return;
      }
      this.creatingGroup = true;
      this.createGroupError = "";
      try {
        let existing = null;
        try {
          existing = await getGroup(name);
        } catch (error) {
          if (error?.statusCode !== 404) {
            this.createGroupError = apiErrorMessage(error);
            return;
          }
        }
        this.createGroupExisting = existing;
        if (existing && !this.createGroupReplace) {
          this.createGroupError = groupCreateConflictMessage(name);
          return;
        }
        if (existing) {
          const memberCount = Array.isArray(existing.members) ? existing.members.length : 0;
          try {
            await ElMessageBox.confirm(
              `Replace group <${name}> with an empty group? This permanently removes all ${memberCount} existing members. ` +
              "Bindings that reference the group will remain, but will not match removed members.",
              "Confirm group replacement",
              {
                confirmButtonText: "Replace group and clear members",
                cancelButtonText: "Cancel",
                type: "warning",
              }
            );
          } catch {
            return;
          }
        }
        await putGroup(name, { name, members: [] });
        ElMessage.success(`Group ${name} ${existing ? "replaced; all previous members were cleared" : "created"}.`);
        this.createGroupVisible = false;
        this.loadGroups();
      } catch (error) {
        this.createGroupError = apiErrorMessage(error);
      } finally {
        this.creatingGroup = false;
      }
    },
    async removeGroup(row) {
      try {
        await ElMessageBox.confirm(
          `Delete group <${row.name}>? Bindings that reference this group stop matching it.`,
          "Confirm",
          { confirmButtonText: "Delete", cancelButtonText: "Cancel", type: "warning" }
        );
      } catch {
        return;
      }
      this.groupsError = "";
      try {
        await deleteGroup(row.name);
        ElMessage.success(`Group ${row.name} deleted.`);
        this.loadGroups();
      } catch (error) {
        this.groupsError = apiErrorMessage(error);
        ElMessage.error(this.groupsError);
      }
    },
    openMembers(row) {
      this.membersGroupName = row.name;
      this.membersList = Array.isArray(row.members) ? [...row.members] : [];
      this.newMember = "";
      this.membersError = "";
      this.membersDialogVisible = true;
    },
    addMember() {
      const member = String(this.newMember || "").trim();
      if (!member) return;
      if (this.membersList.includes(member)) {
        ElMessage.info(`${member} is already in the list.`);
        return;
      }
      this.membersList.push(member);
      this.newMember = "";
    },
    async saveMembers() {
      this.membersSaving = true;
      this.membersError = "";
      try {
        await putGroup(this.membersGroupName, {
          name: this.membersGroupName,
          members: [...this.membersList],
        });
        ElMessage.success(`Group ${this.membersGroupName} members saved.`);
        this.membersDialogVisible = false;
        this.loadGroups();
      } catch (error) {
        this.membersError = apiErrorMessage(error);
      } finally {
        this.membersSaving = false;
      }
    },

    async checkEffective() {
      const subject = String(this.effectiveForm.subject || "").trim();
      if (!subject) {
        this.effectiveError = "Subject is required.";
        this.effectiveResult = null;
        return;
      }
      this.effectiveLoading = true;
      this.effectiveError = "";
      this.effectiveResult = null;
      try {
        this.effectiveResult = await effectiveBindings(
          this.activeNamespace, subject, this.effectiveForm.resource || ""
        );
      } catch (error) {
        this.effectiveError = apiErrorMessage(error);
      } finally {
        this.effectiveLoading = false;
      }
    },

    async loadPolicyExport() {
      this.policyExportLoading = true;
      this.policyExportError = "";
      try {
        this.policyExport = await exportPolicy();
      } catch (error) {
        this.policyExport = null;
        this.policyExportError = apiErrorMessage(error);
      } finally {
        this.policyExportLoading = false;
      }
    },
    downloadPolicy() {
      if (!this.policyExport) return;
      const blob = new Blob([this.policyExportText], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "appmesh-policy.json";
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    },
    async submitPolicyApply() {
      const text = String(this.policyText || "").trim();
      this.policyApplyError = "";
      this.policyApplyResult = null;
      this.policyConfirmVisible = false;
      if (!text) {
        this.policyApplyError = "Paste YAML or JSON policy documents first.";
        return;
      }
      let documents;
      try {
        documents = parsePolicyDocuments(text);
      } catch (error) {
        this.policyApplyError = error.message;
        ElMessage.error(error.message);
        return;
      }
      this.policyApplying = true;
      try {
        const result = await applyPolicy(documents, true);
        this.policyDocuments = documents;
        this.policyDryRun = true;
        this.policyApplyResult = result;
        if ((result.changes || []).some(change => change.action !== "unchanged")) {
          this.policyConfirmVisible = true;
          ElMessage.success("Dry run completed. Review the changes before applying.");
        } else {
          ElMessage.success("Policy validated; no changes are required.");
        }
      } catch (error) {
        this.policyApplyError = apiErrorMessage(error);
        ElMessage.error(this.policyApplyError);
      } finally {
        this.policyApplying = false;
      }
    },
    async confirmPolicyApply() {
      if (!this.policyDocuments.length) return;
      this.policyApplying = true;
      this.policyApplyError = "";
      try {
        this.policyApplyResult = await applyPolicy(this.policyDocuments, false);
        this.policyConfirmVisible = false;
        ElMessage.success("Policy changes applied.");
        this.loadBindings();
        this.loadRoles();
        this.loadGroups();
        this.loadEffectiveActions();
        useTenancyStore().fetchNamespaces().catch(() => {});
      } catch (error) {
        this.policyApplyError = apiErrorMessage(error);
        this.policyConfirmVisible = false;
        ElMessage.error(this.policyApplyError);
      } finally {
        this.policyApplying = false;
      }
    },
    changeTagType(action) {
      if (action === "create") return "success";
      if (action === "delete") return "danger";
      if (action === "update") return "warning";
      return "info";
    },
  },
};
</script>

<style scoped>
.title-tag {
  margin-left: 6px;
  vertical-align: middle;
}

.toolbar {
  margin-bottom: 8px;
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
}

.toolbar-hint {
  color: #909399;
  font-size: 12px;
}

.page-alert,
.dialog-alert {
  margin-bottom: 10px;
}

.inline-tag {
  margin: 0 5px 5px 0;
}

.rule-line {
  margin-bottom: 4px;
}

.rule-names {
  color: #606266;
  font-size: 12px;
  margin-left: 4px;
}

.hint {
  color: #606266;
  font-size: 12px;
  line-height: 1.5;
}

.warning-hint {
  color: #e6a23c;
  width: 100%;
}

.sec-title {
  font-size: 14px;
  font-weight: 600;
  color: #303133;
  margin: 0 0 8px;
}

.access-tabs {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  min-height: 0;
}

.access-tabs :deep(.el-tabs__content) {
  flex: 1 1 auto;
  min-height: 0;
  height: auto !important;
  overflow: auto;
}

.effective-form .effective-input {
  width: 300px;
  max-width: none !important;
}

.result-card {
  margin-top: 10px;
}

.result-line {
  margin: 10px 0;
  color: #606266;
}

.export-panel {
  margin-top: 8px;
}

.policy-json {
  margin: 6px 0 0;
  padding: 10px;
  max-height: 320px;
  overflow: auto;
  background: #f5f7fa;
  border: 1px solid #ebeef5;
  border-radius: 4px;
  font-family: var(--mono-font);
  font-size: 12px;
  white-space: pre;
}

.policy-textarea :deep(textarea) {
  max-width: none !important;
  font-family: var(--mono-font);
  font-size: 12px;
}

.apply-actions {
  display: flex;
  align-items: center;
  gap: 12px;
  margin: 10px 0;
}

.subject-rows,
.label-rows {
  width: 100%;
}

.subject-row {
  display: flex;
  gap: 8px;
  margin-bottom: 6px;
}

.subject-kind {
  width: 140px;
  flex: 0 0 140px;
}

.member-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  max-height: 240px;
  overflow: auto;
  margin-bottom: 10px;
}

.member-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 4px 8px;
  border: 1px solid #ebeef5;
  border-radius: 4px;
}

.member-name {
  font-family: var(--mono-font);
  font-size: 12px;
  word-break: break-all;
}

.member-add {
  display: flex;
  gap: 8px;
  margin-bottom: 6px;
}

.member-add .el-input {
  flex: 1;
  max-width: none !important;
}

.app-container {
  display: flex;
  flex-direction: column;
  flex: 1 1 auto;
  min-height: 0;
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

  .subject-row {
    flex-wrap: wrap;
  }

  .subject-kind {
    width: 100%;
    flex-basis: 100%;
  }

  .effective-form .effective-input {
    width: min(300px, calc(100vw - 64px));
  }

  .apply-actions {
    align-items: flex-start;
    flex-direction: column;
  }
}
</style>
