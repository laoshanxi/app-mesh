// Width sizer helpers for AutoSelect: resolve option labels and the selected text.
export function normalizeOptions(options = [], optionLabel = "label", optionValue = "value") {
  return options.map((item) => {
    if (item && typeof item === "object" && !Array.isArray(item)) {
      return {
        label: String(item[optionLabel] ?? ""),
        value: item[optionValue],
        disabled: item.disabled,
      };
    }
    return { label: String(item ?? ""), value: item };
  });
}

export function selectedLabel(options, value, placeholder = "") {
  const match = options.find((item) => item.value === value);
  const label = match ? match.label : String(value ?? "");
  return label !== "" ? label : (placeholder || "\u00A0");
}
