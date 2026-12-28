import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { hookInitReceipt } from "@ramex-labs/irontrellis/internal-operator";
import { join } from "node:path";
import { test } from "node:test";
import { accountPlatform, policyReviewFinding, applyRestoreAdvice } from "../dist/hook-approvals.js";

const only = { skip: accountPlatform ? false : "No account receipts on this platform" };

function fixture(t, withReceipt = false) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "doctor-restore-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "project"), state = join(root, "state");
  for (const dir of [project, state]) mkdirSync(dir, { mode: 0o700 });
  const history = join(state, "history.jsonl"), historyId = "0x" + "1".repeat(64);
  const document = { history, historyId, connector: { agentId: "hooks:codex" }, policy: { sideEffecting: [], readOnly: [] } };
  const source = { path: join(project, "irontrellis-hook.json"), document };
  if (withReceipt) {
    const receipt = hookInitReceipt(source.path, "a".repeat(64), history, historyId);
    assert.ok(receipt);
    writeFileSync(receipt.path, receipt.text, { flag: "wx", mode: 0o600 });
  }
  const findings = [], checks = [];
  findings.push(policyReviewFinding(source, [], "a".repeat(64), undefined, checks));
  return { findings, checks, history, historyId, source };
}

test("a matching verified restore keeps the origin warning and the project file", only, t => {
  const { findings, checks, history, historyId } = fixture(t);
  applyRestoreAdvice(findings, checks, history, historyId);
  assert.equal(findings[0].code, "HOOKS_PROJECT_ORIGIN_UNVERIFIED");
  assert.equal(findings[0].level, "WARN");
  assert.match(findings[0].message, /receipt is missing.*restore/i);
  assert.match(findings[0].fix, /keep.*project file/i);
  assert.doesNotMatch(findings[0].fix, /remove/i);
  assert.equal(findings[1].code, "HOOKS_CONNECTOR_KEY_MISSING");
  assert.equal(findings[1].level, "WARN");
  assert.match(findings[1].fix, /owner.*init --renew-connector/i);
  assert.doesNotMatch(findings[1].fix, /--force|--allow/);
});

test("a different verified history leaves the original advice intact", only, t => {
  const { findings, checks, history, historyId } = fixture(t);
  const original = findings[0];
  applyRestoreAdvice(findings, checks, history, "0x" + "2".repeat(64));
  applyRestoreAdvice(findings, checks, history + ".other", historyId);
  assert.deepEqual(findings, [original]);
  assert.match(original.fix, /remove it/);
});

test("an existing connector file is never called missing", only, t => {
  const { findings, checks, history, historyId } = fixture(t);
  writeFileSync(history + ".connector.json", "present", { flag: "wx", mode: 0o600 });
  applyRestoreAdvice(findings, checks, history, historyId);
  assert.equal(findings.length, 1);
  assert.match(findings[0].fix, /keep.*project file/i);
});

test("a project file that changed after its preparation is not taken for a restore: its receipt is there, for the earlier bytes", only, t => {
  const { history, historyId, source } = fixture(t, true);
  const findings = [], checks = [];
  findings.push(policyReviewFinding(source, [], "b".repeat(64), undefined, checks));
  applyRestoreAdvice(findings, checks, history, historyId);
  assert.equal(findings[0].code, "HOOKS_PROJECT_ORIGIN_UNVERIFIED");
  assert.doesNotMatch(findings[0].message, /expected after a restore/i);
  assert.doesNotMatch(findings[0].fix, /^keep the project file/i);
});

test("a matching receipt keeps its own finding when the connector key is absent", only, t => {
  const { findings, checks, history, historyId } = fixture(t, true);
  applyRestoreAdvice(findings, checks, history, historyId);
  assert.deepEqual(findings.map(f => f.code), ["HOOKS_INIT_RECEIPT_MATCH", "HOOKS_CONNECTOR_KEY_MISSING"]);
});
