<template>
  <span
    class="auto-select"
    :class="{ 'auto-select--small': size === 'small', 'auto-select--large': size === 'large' }"
  >
    <span class="auto-select__sizer" aria-hidden="true">{{ sizerText }}</span>
    <el-select
      v-bind="$attrs"
      :model-value="modelValue"
      :placeholder="placeholder"
      :size="size || undefined"
      class="auto-select__select"
      @update:model-value="onUpdate"
    >
      <slot>
        <el-option
          v-for="item in normalizedOptions"
          :key="item.value"
          :label="item.label"
          :value="item.value"
          :disabled="item.disabled"
        />
      </slot>
    </el-select>
  </span>
</template>

<script>
import { normalizeOptions, selectedLabel } from "@/utils/autoSelect";

// Inline select whose trigger width follows the selected text, matching the
// navbar's namespace/node selectors. Multi-select tag inputs stay full width.
export default {
  name: "AutoSelect",
  inheritAttrs: false,
  props: {
    modelValue: { type: [String, Number, Boolean], default: "" },
    options: { type: Array, default: () => [] },
    optionLabel: { type: String, default: "label" },
    optionValue: { type: String, default: "value" },
    placeholder: { type: String, default: "" },
    size: { type: String, default: "" },
  },
  emits: ["update:modelValue"],
  computed: {
    normalizedOptions() {
      return normalizeOptions(this.options, this.optionLabel, this.optionValue);
    },
    sizerText() {
      return selectedLabel(this.normalizedOptions, this.modelValue, this.placeholder);
    },
  },
  methods: {
    onUpdate(value) {
      this.$emit("update:modelValue", value);
    },
  },
};
</script>

<style scoped>
.auto-select {
  position: relative;
  display: inline-flex;
  align-items: center;
  max-width: 100%;
  min-width: 0;
  vertical-align: middle;
}

.auto-select__sizer {
  box-sizing: border-box;
  visibility: hidden;
  max-width: 100%;
  padding: 0 32px 0 12px;
  overflow: hidden;
  font-size: 14px;
  line-height: 32px;
  text-overflow: ellipsis;
  white-space: nowrap;
  pointer-events: none;
}

.auto-select--small .auto-select__sizer {
  padding: 0 24px 0 8px;
  font-size: 12px;
  line-height: 24px;
}

.auto-select--large .auto-select__sizer {
  line-height: 40px;
}

.auto-select__select {
  position: absolute;
  inset: 0;
  width: 100% !important;
}
</style>
