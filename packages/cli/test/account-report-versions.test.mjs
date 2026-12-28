import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { accountReportRows } from "../dist/hook-approvals.js";

test("doctor keeps project policy names and histories distinct in a version 2 report", { skip: process.platform === "win32" }, () => {
  const home = "/home/operator", uid = 501;
  const entries = ["codex", "cursor"].map((host, i) => {
    const path = i ? "/work/irontrellis-hook.cursor.json" : "/work/irontrellis-hook.json";
    const sha256 = String(i + 1).repeat(64);
    return { host, route: "hook", scope: "project", entriesDigest: sha256, defaults: null,
      settings: "/work/." + host + "/hooks.json",
      project: { path: "/work", identity: "1:20", config: { path, sha256 } },
      selectors: { history: home + "/" + host + ".jsonl", historyId: "0x" + sha256, failOpen: false } };
  });
  const report = (version, rows) => accountReportRows(JSON.stringify({ version, uid, home, entries: rows }) + "\n", uid, home);
  assert.equal(report("irontrellis-guard-account/1", entries.slice(0, 1))[0].binding.history, entries[0].selectors.history);
  const rows = report("irontrellis-guard-account/2", entries);
  assert.deepEqual(rows.map(row => [row.host, row.project.file, row.binding.historyId]),
    entries.map(row => [row.host, row.project.config.path, row.selectors.historyId]));
});
