// MR-489 item 1 (Astra at 48a05d7a): custodyOf validates each key file with core's AUTHORITATIVE record validation (parseKeyReference;
// key material as core's loader checks it), by the file's kind, and doctor judges the same SHARED table the same way
// (cli/test/mr489-doctor.test.mjs). A refusal names the field and the reason and never shows a private file's value whole. Red at
// 48a05d7a: references without scheme/publicKey, or with a bad publicKey or an extra field, were taken as valid, and an unknown
// version was shown whole (JSON.stringify).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
const core = await import("@ramex-labs/irontrellis");
const setup = await import("../dist/setup.js");
const { custodyOf } = await import("../dist/protect.js");
const { PROTOCOLS } = await import("../dist/protocols/index.js");
const { keyRecordTable, rowFile, LEAK } = await import("../../core/test/helpers/key-record-table.mjs");

async function project(t) {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr489-validate-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = join(root, "project");
  fs.mkdirSync(dir, { mode: 0o700 });
  const result = await setup.init({ protocol: PROTOCOLS["claude-code"], project: dir, history: "history.jsonl", stateHome: join(root, "state"), owner: undefined, controller: undefined,
    agentId: undefined, roleId: undefined, allow: [], expiresAt: Date.now() + 86_400_000, force: false, acceptSameUserRisk: false, now: () => Date.now() });
  return { config: result.config, env: { HOME: join(root, "home"), IRONTRELLIS_HOME: join(root, "state"), PATH: process.env.PATH } };
}

for (const row of keyRecordTable(core)) {
  test(`MR-489 item 1, the shared table (hook): ${row.name}: ${row.valid ? "valid" : "INVALID: the inventory is incomplete, named by field and reason"}`, async (t) => {
    const p = await project(t);
    const file = rowFile(p.config.history, row);
    fs.rmSync(file, { force: true });
    fs.writeFileSync(file, JSON.stringify(row.record) + "\n", { mode: 0o600 });
    const c = custodyOf(p.config, p.env);
    if (row.valid) assert.equal(c.incomplete, undefined, "valid (48a05d7a judged it otherwise?): " + c.incomplete);
    else {
      assert.match(c.incomplete ?? "", /is not a valid key or key reference \(/, "invalid, named (48a05d7a: taken as valid)");
      assert.ok(!c.incomplete.includes(LEAK), "the private file's value is never shown whole: " + c.incomplete.slice(0, 300));
      assert.ok(!c.incomplete.includes("SECRET-MARKER-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), "not even its first 40 characters past the marker");
    }
  });
}
