// Builder rows for MR-580: irontrellis doctor on histories that hold names with a prefix now reserved for Hooks. The finding
// is a WARN that carries the COUNT of distinct names and never a name. Fixtures: the Core pair under
// packages/core/test/fixtures/m5b (written before the reservation by the build at lane commit ab0ccc9) and the
// pre-reservation history Astra recorded for the Hooks tests (fixtures/m5/existing.json).
// Each finding is pinned twice: in the text output and in --json (FABLE-REVIEW-M5-02 finding 1c). The proofs that a row fails
// when its finding is removed or carries a name are recorded in M5B-BUILDER-ROWS-02-README.md.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const bin = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const CLOCK = new URL("./support/clock-after-fixture.mjs", import.meta.url).href;
const coreFixture = (name) => JSON.parse(readFileSync(new URL("../../core/test/fixtures/m5b/" + name + ".json", import.meta.url), "utf8")).files;
const hooksFixture = () => JSON.parse(readFileSync(new URL("../../hooks/test/fixtures/m5/existing.json", import.meta.url), "utf8"));

/** doctor on a private copy of the files, with or without the state snapshot; every home and temp variable points into the copy's own folder. */
function doctor(t, files, snapshot, hookConfig, json = false) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "m5b-doctor-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const [name, text] of Object.entries(files)) {
    if (snapshot || !(name.endsWith(".state") || name.endsWith(".state.journal"))) writeFileSync(join(root, name), text, { flag: "wx", mode: 0o600 });
  }
  const env = { HOME: root, USERPROFILE: root, TMPDIR: root, TEMP: root, TMP: root, IRONTRELLIS_HOME: root };
  const words = ["--history", join(root, "history"), "doctor", "--offline"];
  if (hookConfig !== undefined) {
    writeFileSync(join(root, "irontrellis-hook.json"), JSON.stringify({ history: join(root, "history"), ...hookConfig }), { flag: "wx", mode: 0o600 });
    words.push("--hook-config", join(root, "irontrellis-hook.json"));
  }
  if (json) words.push("--json");
  const result = spawnSync(process.execPath, ["--import", CLOCK, bin, ...words], { cwd: root, env, encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr);
  if (json) {
    // --json: standard output is one JSON report and nothing else; the returned text is every byte doctor printed.
    assert.equal(result.stderr, "");
    const report = JSON.parse(result.stdout);
    assert.equal(report.ok, true);
    assert.equal(report.summary.fail, 0);
    assert.equal(report.findings.filter((item) => item.code === "HISTORY_VERIFIES" && item.level === "OK").length, 1);
    return { text: result.stdout, report };
  }
  assert.match(result.stdout, /^ {2}OK {4}HISTORY_VERIFIES {2}/m);
  assert.match(result.stdout, / 0 FAIL$/m);
  return result.stdout + result.stderr;
}
/** The one finding with this code in a --json report, and proof that the code appears nowhere else in the output. */
function onlyFinding(out, code) {
  const found = out.report.findings.filter((item) => item.code === code);
  assert.equal(found.length, 1, out.text);
  assert.equal(out.text.split(code).length, 2, out.text);
  return found[0];
}
const NAMES = /grant-sha256:|tenure-sha256:/;

for (const snapshot of [true, false]) {
  const mode = snapshot ? "with" : "without";
  for (const [label, files] of [["the Core fixture", () => coreFixture("legacy-reserved")], ["Astra's recorded history", hooksFixture]]) {
    test("doctor " + mode + " the snapshot, " + label + ": six legacy names give one WARN with the count and no name", (t) => {
      const source = files();
      assert.match(source.history, NAMES); // the names are in the file doctor reads
      const text = doctor(t, source, snapshot);
      const lines = text.split("\n");
      const at = lines.indexOf("  WARN  LEGACY_HOOK_IDS  6 existing IDs use a prefix now reserved for Hooks.");
      assert.notEqual(at, -1, text);
      assert.equal(lines[at + 1], "        fix: Core still reads these IDs. Revoke a grant by its recorded ID. Hooks refuses reserved prefixes in configuration names.");
      assert.equal(lines.filter((line) => line.includes("LEGACY_HOOK_IDS")).length, 1);
      assert.doesNotMatch(text, NAMES);
    });
    // FABLE-REVIEW-M5-02 finding 1c: the same finding in --json. The whole object is pinned, so a name in any field fails.
    test("doctor --json " + mode + " the snapshot, " + label + ": six legacy names give one WARN object with the count and no name", (t) => {
      const source = files();
      assert.match(source.history, NAMES);
      const out = doctor(t, source, snapshot, undefined, true);
      assert.deepEqual(onlyFinding(out, "LEGACY_HOOK_IDS"), {
        level: "WARN", area: "history", code: "LEGACY_HOOK_IDS",
        message: "6 existing IDs use a prefix now reserved for Hooks.",
        fix: "Core still reads these IDs. Revoke a grant by its recorded ID. Hooks refuses reserved prefixes in configuration names.",
      });
      assert.doesNotMatch(out.text, NAMES);
    });
  }
  test("doctor " + mode + " the snapshot, rc.3.2-form names: no legacy finding", (t) => {
    const text = doctor(t, coreFixture("rc32-form"), snapshot);
    assert.doesNotMatch(text, /LEGACY_HOOK_IDS/);
    assert.doesNotMatch(text, /reserved for Hooks/);
    const out = doctor(t, coreFixture("rc32-form"), snapshot, undefined, true);
    assert.equal(out.report.findings.filter((item) => item.code === "LEGACY_HOOK_IDS").length, 0);
    assert.doesNotMatch(out.text, /LEGACY_HOOK_IDS|reserved for Hooks/);
  });
}

// M5d: a hook configuration that names identities with a reserved prefix. Hooks refuses it; doctor says how many, and which fields to check, never the names.
for (const [count, text, config] of [
  [2, "2 identities use", { owner: "grant-sha256:owner", controller: "tenure-sha256:controller", agentId: "first", roleId: "team" }],
  [1, "1 identity uses", { owner: "o", controller: "c", agentId: "grant-sha256:agent", roleId: "team" }],
]) {
  test("doctor, hook configuration with " + count + " reserved-prefix " + (count === 1 ? "name" : "names") + ": one WARN with the count and no name", (t) => {
    const out = doctor(t, coreFixture(count === 2 ? "legacy-owner-controller" : "legacy-reserved"), true, config);
    const lines = out.split("\n");
    const at = lines.indexOf("  WARN  HOOKS_CONFIG_INVALID  Hooks refuses this configuration because " + text + " a reserved identifier prefix (grant-sha256: or tenure-sha256:).");
    assert.notEqual(at, -1, out);
    assert.equal(lines[at + 1], "        fix: Check the owner, controller, agent, role and connector agent. Use other names for Hooks. Keep the recorded IDs in the history.");
    assert.equal(lines.filter((line) => line.includes("HOOKS_CONFIG_INVALID")).length, 1);
    assert.doesNotMatch(out, /grant-sha256:[a-z0-9]|tenure-sha256:[a-z0-9]/);
    assert.doesNotMatch(out, /HOOKS_INSTALLED|HOOKS_PROTECT_COVERS/);
  });
  // FABLE-REVIEW-M5-02 finding 1c: the same finding in --json. The message names the two prefixes and nothing after a prefix.
  test("doctor --json, hook configuration with " + count + " reserved-prefix " + (count === 1 ? "name" : "names") + ": one WARN object with the count and no name", (t) => {
    const fixtureName = count === 2 ? "legacy-owner-controller" : "legacy-reserved";
    for (const name of Object.values(config)) if (NAMES.test(name)) assert.match(name, /^(grant|tenure)-sha256:[a-z0-9]/); // each reserved name of the configuration would be seen by the check below
    const out = doctor(t, coreFixture(fixtureName), true, config, true);
    assert.deepEqual(onlyFinding(out, "HOOKS_CONFIG_INVALID"), {
      level: "WARN", area: "hooks", code: "HOOKS_CONFIG_INVALID",
      message: "Hooks refuses this configuration because " + text + " a reserved identifier prefix (grant-sha256: or tenure-sha256:).",
      fix: "Check the owner, controller, agent, role and connector agent. Use other names for Hooks. Keep the recorded IDs in the history.",
    });
    assert.doesNotMatch(out.text, /grant-sha256:[a-z0-9]|tenure-sha256:[a-z0-9]/);
    assert.doesNotMatch(out.text, /HOOKS_INSTALLED|HOOKS_PROTECT_COVERS/);
    // The history of this fixture holds legacy names too: its own finding is there, with its count and no name.
    assert.equal(onlyFinding(out, "LEGACY_HOOK_IDS").message, (count === 2 ? "2" : "6") + " existing IDs use a prefix now reserved for Hooks.");
  });
}
test("doctor, hook configuration with ordinary names: no configuration finding", (t) => {
  const out = doctor(t, coreFixture("rc32-form"), true, { owner: "o", controller: "c", agentId: "builder", roleId: "project" });
  assert.doesNotMatch(out, /HOOKS_CONFIG_INVALID/);
  assert.doesNotMatch(out, /LEGACY_HOOK_IDS/);
  const json = doctor(t, coreFixture("rc32-form"), true, { owner: "o", controller: "c", agentId: "builder", roleId: "project" }, true);
  assert.doesNotMatch(json.text, /HOOKS_CONFIG_INVALID|LEGACY_HOOK_IDS/);
});

// MR-580 addendum 2, MR-581 M4 (addenda 48, 49, 64): doctor on a CLEAN history (the rc.3.2-form fixture: no reserved-prefix name
// in it, no LEGACY_HOOK_IDS finding) whose hook configuration uses a reserved prefix in one of the five names Hooks checks:
// owner, controller, agent, role, connector agent. Five kinds times two prefixes, ten cases. doctor reports
// HOOKS_CONFIG_INVALID with the reason and the count only: never the configured name, in the text or in --json, and it makes
// no positive protection claim beside it. Hooks' own refusal of the same ten is packages/hooks/test/m5-config-names.test.mjs.
const ORDINARY = { owner: "o", controller: "c", agentId: "builder", roleId: "project" };
const CONFIG_KINDS = [
  ["owner", (value) => ({ ...ORDINARY, owner: value })],
  ["controller", (value) => ({ ...ORDINARY, controller: value })],
  ["agent", (value) => ({ ...ORDINARY, agentId: value })],
  ["role", (value) => ({ ...ORDINARY, roleId: value })],
  ["connector agent", (value) => ({ ...ORDINARY, connector: { agentId: value } })],
];
const CONFIG_MESSAGE = (count) => "Hooks refuses this configuration because " + (count === 1 ? "1 identity uses" : count + " identities use") + " a reserved identifier prefix (grant-sha256: or tenure-sha256:).";
const CONFIG_FIX = "Check the owner, controller, agent, role and connector agent. Use other names for Hooks. Keep the recorded IDs in the history.";
/** Both outputs of doctor for this configuration on the clean history, each checked for the one finding and for no name. */
function cleanHistoryConfig(t, config, count, names) {
  const source = coreFixture("rc32-form");
  assert.doesNotMatch(source.history, NAMES); // the premise: a clean history
  const text = doctor(t, source, true, config);
  const lines = text.split("\n");
  const at = lines.indexOf("  WARN  HOOKS_CONFIG_INVALID  " + CONFIG_MESSAGE(count));
  assert.notEqual(at, -1, text);
  assert.equal(lines[at + 1], "        fix: " + CONFIG_FIX);
  assert.equal(lines.filter((line) => line.includes("HOOKS_CONFIG_INVALID")).length, 1);
  const json = doctor(t, source, true, config, true);
  assert.deepEqual(onlyFinding(json, "HOOKS_CONFIG_INVALID"), { level: "WARN", area: "hooks", code: "HOOKS_CONFIG_INVALID", message: CONFIG_MESSAGE(count), fix: CONFIG_FIX });
  for (const out of [text, json.text]) {
    for (const name of names) {
      assert.match(name, /^(grant|tenure)-sha256:[a-z0-9]/); // the pattern below would see this name
      assert.ok(!out.includes(name), "the configured name is not shown: " + out);
      assert.ok(!out.includes(name.slice(name.indexOf(":") + 1)), "no part of the configured name after its prefix is shown: " + out);
    }
    assert.doesNotMatch(out, /grant-sha256:[a-z0-9]|tenure-sha256:[a-z0-9]/);
    assert.doesNotMatch(out, /LEGACY_HOOK_IDS|reserved for Hooks/); // the history is clean: the configuration finding stands alone
    assert.doesNotMatch(out, /HOOKS_INSTALLED|HOOKS_PROTECT_COVERS/); // no positive protection claim
  }
}
for (const [kind, configFor] of CONFIG_KINDS) {
  for (const prefix of ["grant-sha256:", "tenure-sha256:"]) {
    test("doctor, clean history, hook configuration whose " + kind + " name starts with " + prefix + ": HOOKS_CONFIG_INVALID with the reason and the count 1, never the name (text and --json)", (t) => {
      const name = prefix + "m5name" + kind.replace(" ", "");
      cleanHistoryConfig(t, configFor(name), 1, [name]);
    });
  }
}
test("doctor, clean history, hook configuration with all five names reserved: HOOKS_CONFIG_INVALID with the count 5, never a name (text and --json)", (t) => {
  const names = ["grant-sha256:m5owner", "tenure-sha256:m5controller", "grant-sha256:m5agent", "tenure-sha256:m5role", "grant-sha256:m5connector"];
  cleanHistoryConfig(t, { owner: names[0], controller: names[1], agentId: names[2], roleId: names[3], connector: { agentId: names[4] } }, 5, names);
});
