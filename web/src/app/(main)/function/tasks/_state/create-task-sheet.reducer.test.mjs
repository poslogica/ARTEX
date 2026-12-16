import { createTaskSheetReducer, initialCreateTaskSheetState } from "./create-task-sheet.reducer.ts";
import assert from "node:assert/strict";
import test from "node:test";

const reduce = (actions, state = initialCreateTaskSheetState) => actions.reduce(createTaskSheetReducer, state);

test("defaults to goal mode with web_api profile, coverage enabled, and turbo enabled", () => {
  assert.equal(initialCreateTaskSheetState.form.taskMode, "goal");
  assert.equal(initialCreateTaskSheetState.form.coverageProfile, "web_api");
  assert.equal(initialCreateTaskSheetState.form.coverageEnabled, true);
  assert.equal(initialCreateTaskSheetState.form.turbo, true);
});

test("switching to coverage mode forces coverageEnabled on; disabling coverage resets mode to goal", () => {
  const s1 = reduce([
    { type: "formFieldChanged", patch: { coverageEnabled: false } },
    { type: "formFieldChanged", patch: { taskMode: "coverage", coverageProfile: "auth_access" } },
  ]);
  assert.equal(s1.form.taskMode, "coverage");
  assert.equal(s1.form.coverageEnabled, true);
  assert.equal(s1.form.coverageProfile, "auth_access");

  const s2 = reduce([{ type: "formFieldChanged", patch: { coverageEnabled: false } }], s1);
  assert.equal(s2.form.coverageEnabled, false);
  assert.equal(s2.form.taskMode, "goal");
});

test("taskCreated resets taskMode, coverageProfile, and turbo to defaults", () => {
  const s = reduce([
    { type: "openChanged", open: true },
    { type: "formFieldChanged", patch: { taskMode: "coverage", coverageProfile: "recon_surface", turbo: false } },
    { type: "taskCreated" },
  ]);
  assert.equal(s.open, false);
  assert.equal(s.form.taskMode, "goal");
  assert.equal(s.form.coverageProfile, "web_api");
  assert.equal(s.form.turbo, true);
});

test("openRequested opens the drawer in the requested mode and clears a previous answer", () => {
  const wizard = { mode: "check", checks: { ok: true }, warnings: [] };
  const s1 = reduce([
    { type: "intentChanged", intent: "check the portal" },
    { type: "wizardLoaded", wizard },
    { type: "openRequested", assisted: true },
  ]);
  assert.equal(s1.open, true);
  assert.equal(s1.mode, "assisted");
  assert.equal(s1.wizard, null, "a stale wizard answer must not survive a reopen");
  assert.equal(s1.intent, "check the portal", "the brief survives so it can be re-drafted");

  const s2 = reduce([{ type: "openRequested", assisted: false }], s1);
  assert.equal(s2.open, true);
  assert.equal(s2.mode, "plain");
});

test("closing the drawer drops the wizard answer but keeps the form and the brief", () => {
  const s = reduce([
    { type: "openRequested", assisted: true },
    { type: "intentChanged", intent: "check the portal" },
    { type: "formFieldChanged", patch: { goal: "a goal" } },
    { type: "wizardLoaded", wizard: { mode: "draft", checks: { ok: true }, warnings: [] } },
    { type: "openChanged", open: false },
  ]);
  assert.equal(s.open, false);
  assert.equal(s.wizard, null);
  assert.equal(s.intent, "check the portal");
  assert.equal(s.form.goal, "a goal");
});

test("taskCreated resets the assisted mode, the brief and the wizard answer", () => {
  const s = reduce([
    { type: "openRequested", assisted: true },
    { type: "intentChanged", intent: "check the portal" },
    { type: "wizardLoaded", wizard: { mode: "check", checks: { ok: true }, warnings: [] } },
    { type: "taskCreated" },
  ]);
  assert.equal(s.mode, "plain");
  assert.equal(s.intent, "");
  assert.equal(s.wizard, null);
});

test("editing the goal or description clears the wizard report; renaming does not", () => {
  const wizard = { mode: "draft", checks: { ok: true }, warnings: [] };
  const base = reduce([
    { type: "openRequested", assisted: true },
    { type: "wizardLoaded", wizard },
  ]);
  assert.equal(base.wizard, wizard);

  const renamed = reduce([{ type: "formFieldChanged", patch: { name: "a name" } }], base);
  assert.equal(renamed.wizard, wizard, "the goal is unchanged, so the report still describes it");

  const retargeted = reduce([{ type: "formFieldChanged", patch: { goal: "a different goal" } }], base);
  assert.equal(retargeted.wizard, null, "the report describes the old goal and must not be shown as current");

  const redesc = reduce([{ type: "formFieldChanged", patch: { description: "new background" } }], base);
  assert.equal(redesc.wizard, null);
});

test("android_apk coverage profile can be selected and resets on taskCreated", () => {
  const selected = reduce([
    { type: "formFieldChanged", patch: { taskMode: "coverage", coverageProfile: "android_apk" } },
  ]);
  assert.equal(selected.form.taskMode, "coverage");
  assert.equal(selected.form.coverageProfile, "android_apk");
  assert.equal(selected.form.coverageEnabled, true);

  const reset = reduce([{ type: "taskCreated" }], selected);
  assert.equal(reset.form.coverageProfile, "web_api");
});
