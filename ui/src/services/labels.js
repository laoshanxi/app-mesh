import { getClient } from '@/utils/appmeshClient'
import { ElMessage, ElMessageBox } from 'element-plus'

export default {
  getLabels(vueComp) {
    getClient().listLabels()
      .then(res => {
        vueComp.labels = Object.entries(res).map(([key, value]) => ({ key, value }));
        vueComp.listError = false;
      })
      .catch(() => {
        vueComp.listError = true;
      })
      .finally(() => {
        vueComp.listLoading = false;
      });
  },

  updateLabel(vueComp, row) {
    if (!row?.key?.trim() || !row?.value?.trim()) {
      ElMessage.error('Label key and value cannot be empty');
      return;
    }
    if (/[/*]/.test(row.key.trim())) {
      ElMessage.error('Label key cannot contain "/" or "*"');
      return;
    }

    vueComp.listLoading = true;
    return getClient().updateLabel(row.key.trim(), row.value.trim())
      .then(() => {
        ElMessage.success('Label updated successfully');
        vueComp.refresh();
      })
      .catch(() => { })
      .finally(() => {
        vueComp.listLoading = false;
      });
  },

  deleteLabel(vueComp, row) {
    if (!row?.key) {
      ElMessage.error('Invalid label key');
      return;
    }

    return ElMessageBox.confirm(
      `Do you want to remove the label "${row.key}"?`,
      'Confirm',
      {
        confirmButtonText: 'Confirm',
        cancelButtonText: 'Cancel',
        type: 'warning'
      }
    )
      .then(() => {
        vueComp.listLoading = true;
        return getClient().deleteLabel(row.key);
      })
      .then(() => {
        ElMessage.success(`Label "${row.key}" removed successfully`);
        vueComp.refresh();
      })
      .catch(() => { })
      .finally(() => {
        vueComp.listLoading = false;
      });
  }
}
