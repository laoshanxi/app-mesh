<template>
  <el-empty v-if="error" :image-size="60" description="Failed to load data">
    <el-button size="small" type="primary" :icon="Refresh" @click="$emit('retry')">Retry</el-button>
  </el-empty>
  <el-empty v-else :image-size="60" description="No Data" />
</template>

<script>
import { markRaw } from "vue";
import { Refresh } from "@element-plus/icons-vue";

export default {
  name: "ListEmpty",
  props: {
    error: { type: Boolean, default: false }
  },
  emits: ["retry"],
  data() {
    return { Refresh: markRaw(Refresh) };
  }
};
</script>
