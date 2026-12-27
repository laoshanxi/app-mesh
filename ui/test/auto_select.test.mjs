import assert from "node:assert/strict";
import test from "node:test";
import { normalizeOptions, selectedLabel } from "../src/utils/autoSelect.js";

test("AutoSelect sizer resolves option labels, raw values, and placeholder", () => {
  const options = normalizeOptions([
    { label: "allow", value: "allow" },
    { label: "deny", value: "deny", disabled: true },
  ]);
  assert.equal(selectedLabel(options, "deny", "Pick"), "deny");
  assert.equal(selectedLabel(options, "custom", "Pick"), "custom");
  assert.equal(selectedLabel(options, "", "Pick"), "Pick");
  assert.equal(selectedLabel(options, "", ""), "\u00A0");
  assert.equal(options[1].disabled, true);
});

test("AutoSelect accepts custom option keys and empty-string values", () => {
  const named = normalizeOptions([{ name: "llm-agent" }], "name", "name");
  assert.equal(named[0].label, "llm-agent");
  assert.equal(named[0].value, "llm-agent");

  const sandbox = normalizeOptions([
    { label: "follow node default", value: "" },
    { label: "strict", value: "strict" },
  ]);
  assert.equal(selectedLabel(sandbox, "", "Placeholder"), "follow node default");
});
