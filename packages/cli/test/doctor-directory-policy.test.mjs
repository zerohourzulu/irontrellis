// doctor's per-host failures for the working folder (src/hook-approvals.ts directoryPolicyFindings; Astra's set doctor672) against the
// hook's own answer. Every small layout is tried: three nested folders, a recorded project and a project file present or absent at
// each, a user policy outside, inside the working folder, or none, and a second host in the middle folder. For a host that some
// record covers, doctor reports a FAIL exactly when the hook would refuse its call there. Real folders, no process is started, no
// account home is read: both functions get the record and the folder as arguments.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { test } from "node:test";
import { accountReportRows, directoryPolicyFindings } from "../dist/hook-approvals.js";

const ACCOUNT = process.platform === "darwin" || process.platform === "linux";
const { CAPTURE_NAMES, decodeAccount } = await import(new URL("../../hooks/dist/guard-account.js", import.meta.url).href);
const { matchAccount } = await import(new URL("../../hooks/dist/guard-account-reader.js", import.meta.url).href);
const UID = ACCOUNT ? process.getuid() : 0, HOME = "/home/account-under-test", NAME = "irontrellis-hook.json", TEXT = "{}\n", HEX = (c) => c.repeat(64);
const SETTINGS = { "claude-code": ".claude/settings.json", codex: ".codex/hooks.json" };

function entry(host, project, defaults) {
  return {
    host, route: "hook", scope: project ? "project" : "user", token: project ? "1.project" : "1.user",
    project: project ? { path: project.path, identity: project.identity, config: { path: join(project.path, NAME), sha256: createHash("sha256").update(TEXT).digest("hex") } } : null,
    defaults: project ? null : { path: defaults, sha256: HEX("e") }, settings: join(project?.path ?? HOME, SETTINGS[host]), entriesDigest: HEX("c"),
    runtime: "/opt/node/bin/node", runtimeIdentity: "3:4", launcher: { path: "/opt/pkg/bin/irontrellis-hook.mjs", sha256: HEX("d") }, pluginPin: null,
    selectors: { capture: Object.fromEntries(CAPTURE_NAMES.map((name) => [name, null])), history: "/state/h.jsonl", historyId: "0x" + HEX("1"), stateHome: HOME + "/.irontrellis",
      failOpen: false, witnessPolicy: null, ownerReference: null, nextReference: null, retiredReferences: [] },
  };
}

test("for every small layout, doctor reports a FAIL for a covered host exactly when the hook refuses that host in the folder", { skip: ACCOUNT ? false : "doctor reads no account record on this platform (accountPlatform)" }, (t) => {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), "it-directory-policy-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const levels = ["a", "a/b", "a/b/c"].map((name) => { const path = join(root, name); mkdirSync(path, { mode: 0o700 }); const st = lstatSync(path, { bigint: true }); return { path, identity: st.dev + ":" + st.ino }; });
  const cwd = levels[2].path, codes = {};
  let refusedCalls = 0, passed = 0;
  for (let files = 0; files < 8; files++) {
    levels.forEach(({ path }, i) => files & (1 << i) ? writeFileSync(join(path, NAME), TEXT, { mode: 0o600 }) : rmSync(join(path, NAME), { force: true }));
    const nearest = [2, 1, 0].filter((i) => files & (1 << i)).map((i) => join(levels[i].path, NAME))[0];
    for (let recorded = 0; recorded < 8; recorded++) for (const user of [undefined, "/home/policies/claude.json", join(cwd, "policy.json"), join(levels[1].path, "policy.json")]) for (const second of [false, true]) {
      const rows = levels.filter((_, i) => recorded & (1 << i)).map((level) => entry("claude-code", level));
      if (user !== undefined) rows.push(entry("claude-code", undefined, user));
      if (second) rows.push(entry("codex", levels[1]));
      const text = JSON.stringify({ version: "irontrellis-guard-account/1", uid: UID, home: HOME, entries: rows }) + "\n";
      let account;
      try { account = decodeAccount(text, UID, HOME); } catch { continue; } // a user policy inside a recorded project: no such record exists
      const findings = directoryPolicyFindings(accountReportRows(text, UID, HOME), cwd, nearest);
      for (const host of ["claude-code", ...(second ? ["codex"] : [])]) {
        const own = rows.filter((row) => row.host === host);
        if (own.length === 0) continue;
        // The hook: the walk (matchAccount), then its rule on user policies inside the folder (src/guard-account-policy selection).
        const refuses = [...new Set(own.map((row) => row.token))].every((token) => { try { matchAccount(account, { host, route: "hook", token }, cwd); return false; } catch { return true; } }) ||
          own.some((row) => row.defaults?.path.startsWith(cwd + sep));
        const reported = findings.filter((item) => item.message.includes(" for " + host));
        assert.equal(reported.length > 0, refuses, JSON.stringify({ files, recorded, user, second, host, nearest, reported }));
        for (const item of reported) { assert.equal(item.level, "FAIL"); codes[item.code] = (codes[item.code] ?? 0) + 1; }
        if (refuses) refusedCalls++; else passed++;
      }
    }
  }
  assert.ok(passed > 50 && refusedCalls > 50, passed + " and " + refusedCalls);
  assert.deepEqual(Object.keys(codes).sort(), ["HOOKS_PROJECT_BLOCKS_HOST", "HOOKS_PROJECT_POLICY_MISSING", "HOOKS_USER_POLICY_INSIDE"], "each kind of failure occurred");
  t.diagnostic(passed + " covered calls go on, " + refusedCalls + " are refused; " + JSON.stringify(codes));
});
