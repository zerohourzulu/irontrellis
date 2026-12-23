import assert from "node:assert/strict";
import { spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { mapTool } from "../dist/policy.js";
import { cursor } from "../dist/protocols/cursor.js";
import { init, initStateRoot, physicalInstallProject } from "../dist/setup.js";
import { hookHeapRaisePlan } from "../dist/start-plan.js";
import { canonicalProject, initHistoryPath, sha256Hex } from "../dist/state-paths.js";

const accountPlatform = process.platform === "darwin" || process.platform === "linux";

test("init grants once for the installation project and preserves history selection", t => checkProject(t, false));

test("init uses the physical spelling for a grant through alternate capitalization", {
  skip: accountPlatform ? false : "The account installation path applies to macOS and Linux.",
}, t => checkProject(t, true));

async function checkProject(t, alternate) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-p-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "Example"), variant = join(root, "example"), stateHome = join(root, "state");
  mkdirSync(project, { mode: 0o700 });
  mkdirSync(stateHome, { mode: 0o700 });
  if (alternate && !statSync(variant, { throwIfNoEntry: false })) {
    t.skip("The temporary volume is case-sensitive. Alternate capitalization needs a case-insensitive volume.");
    return;
  }
  const input = alternate ? variant : project;
  const original = canonicalProject(input);
  const installed = accountPlatform ? physicalInstallProject(input) : original;
  if (alternate) {
    const actual = statSync(input, { bigint: true }), expected = statSync(project, { bigint: true });
    assert.ok(actual.isDirectory());
    assert.equal(actual.dev, expected.dev);
    assert.equal(actual.ino, expected.ino);
    assert.equal(installed, project);
    t.diagnostic("Checked alternate capitalization on a case-insensitive volume.");
  }
  const expected = join(stateHome, "projects", sha256Hex(original).slice(0, 16), "history.jsonl");
  const relative = join("state", "local.jsonl"), absolute = join(stateHome, "chosen.jsonl");
  for (const [history, path] of [[undefined, expected], [relative, resolve(original, relative)], [absolute, absolute]]) {
    const args = ["init", "--agent", "cursor", "--dir", input, ...(history ? ["--history", history] : [])];
    assert.equal(initHistoryPath({ project: input, stateHome, history }), path);
    assert.equal(hookHeapRaisePlan(args, { IRONTRELLIS_HOME: stateHome }, root).historyPath, path);
  }
  const result = await init({
    project: input, protocol: cursor, stateHome, allow: ["write-file"], force: false,
    acceptSameUserRisk: false, now: Date.now, expiresAt: Date.now() + 86_400_000,
  });
  assert.equal(result.history, expected);
  assert.equal(result.configFile, join(installed, "irontrellis-hook.json"));
  assert.equal(result.config.project, installed);
  const mapped = mapTool(result.config.policy, { project: installed, cwd: installed, tool: "Write", toolInput: {} });
  assert.equal(mapped.kind, "side-effect");
  assert.equal(mapped.resource, "repo:" + installed);
  const store = openHistoryStore(result.history, { inspect: true, witness: false });
  try {
    const grants = [...store.state().authorities.values()].map(row => row.grant).filter(g => g.kind === "PERMISSION");
    assert.equal(grants.length, 1);
    assert.equal(grants[0].authorityId, result.grant);
    assert.deepEqual(grants[0].constraints.actions, [mapped.action]);
    assert.deepEqual(grants[0].constraints.resources, [mapped.resource]);
  } finally { store.close(); }
  if (accountPlatform) {
    assert.equal(initStateRoot(installed, input, join(original, "state")), original);
    assert.equal(initStateRoot(installed, input, join(installed, "..reports")), installed);
    assert.equal(initStateRoot(installed, input, stateHome), undefined);
  }
}

for (const alternate of [false, true]) {
  test(`init explains the history spelling for install (${alternate ? "alternate" : "on-disk"} capitalization)`, {
    skip: accountPlatform ? false : "Account installation applies to macOS and Linux.",
  }, t => {
    const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-history-"));
    t.after(() => rmSync(root, { recursive: true, force: true }));
    const project = join(root, "Example"), home = join(root, "home"), state = join(root, "state");
    for (const dir of [project, home, state]) mkdirSync(dir, { mode: 0o700 });
    const input = alternate ? join(root, "example") : project;
    if (alternate && !statSync(input, { throwIfNoEntry: false })) {
      t.skip("Alternate capitalization needs a case-insensitive volume.");
      return;
    }
    const bin = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
    const history = "data/history.jsonl";
    const result = spawnSync(process.execPath, [bin, "init", "--agent", "cursor", "--dir", input, "--history", history, "--json"], {
      cwd: home, encoding: "utf8", env: withTestCondition({ HOME: home, IRONTRELLIS_HOME: state, TMPDIR: root }),
    });
    assert.equal(result.status, 0);
    const report = JSON.parse(result.stdout);
    const config = JSON.parse(readFileSync(join(project, "irontrellis-hook.json"), "utf8"));
    assert.equal(config.history, initHistoryPath({ project: input, history, stateHome: state }));
    assert.equal(config.history, report.history);
    assert.equal(config.historyId, report.publish.historyId);
    assert.equal(realpathSync.native(config.history), join(project, history));
    const shouldWarn = config.history !== realpathSync.native(config.history);
    const notice = "correct the history path in irontrellis-hook.json";
    for (const lines of [report.warnings, report.notes]) {
      assert.equal(lines.filter(line => line.includes(notice)).length, shouldWarn ? 1 : 0);
    }
    assert.equal(result.stderr.includes(notice), shouldWarn);
  });
}

test("an absolute history uses its own spelling of the project for local state", {
  skip: accountPlatform ? false : "Account preparation applies to macOS and Linux.",
}, t => {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-abs-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const parent = join(root, "Workspace"), project = join(parent, "Example");
  const alternate = join(parent, "EXAMPLE"), sibling = join(parent, "Example Two");
  for (const dir of [parent, project, sibling]) mkdirSync(dir, { mode: 0o700 });
  const local = (dir, base) => initStateRoot(project, dir, join(base, "data", "nested"));
  assert.equal(local(project, sibling), undefined);
  if (!statSync(alternate, { throwIfNoEntry: false })) {
    mkdirSync(alternate, { mode: 0o700 });
    assert.equal(local(project, alternate), undefined);
    t.diagnostic("Distinct case-sensitive directories stay separate.");
    return;
  }
  assert.equal(realpathSync.native(alternate), project);
  assert.equal(local(project, alternate), alternate);
  assert.equal(local(join(parent, "example"), alternate), alternate);
  const otherParent = join(root, "workspace", "Example");
  if (statSync(otherParent, { throwIfNoEntry: false })) {
    assert.equal(realpathSync.native(otherParent), project);
    assert.equal(local(project, otherParent), otherParent);
  }
  assert.equal(initStateRoot(project, project, alternate), alternate);
  const home = join(root, "home"), state = join(root, "state");
  for (const dir of [home, state]) mkdirSync(dir, { mode: 0o700 });
  const history = join(alternate, "data", "nested", "history.jsonl");
  const bin = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
  const result = spawnSync(process.execPath, [bin, "init", "--agent", "cursor", "--dir", project, "--history", history, "--json"], {
    cwd: home, encoding: "utf8", env: withTestCondition({ HOME: home, IRONTRELLIS_HOME: state, TMPDIR: root }),
  });
  assert.equal(result.status, 0);
  const report = JSON.parse(result.stdout);
  assert.equal(report.history, history);
  assert.deepEqual(report.gitignores, [join(alternate, "data", ".gitignore")]);
  assert.ok(readFileSync(join(project, "data", ".gitignore"), "utf8").split("\n").includes("*"));
  assert.equal(statSync(join(project, "data", "nested")).mode & 0o777, 0o700);
  assert.ok(report.notes.some(line => line.includes("inside the project")));
  assert.ok(report.warnings.some(line => line.includes("inside the project")));
  t.diagnostic("Verified the local warning and the outermost new state directory's ignore file.");
});
