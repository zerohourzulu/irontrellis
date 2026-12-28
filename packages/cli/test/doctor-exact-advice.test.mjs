// Doctor's advice that a reader copies: the history of an approved project file after init's receipt no longer matches, and the exact
// commands that end a recorded fail-open and renew a connector key. The process rows get a throwaway passwd home through a preload
// (support/doctor-record-home.mjs), so they are not unseamed rows; under a shared temporary folder they are named skips.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { appendFileSync, chmodSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { applyRestoreAdvice, errorPolicyWarnings, policyReviewFinding } from "../dist/hook-approvals.js";

const ACCOUNT = process.platform === "darwin" || process.platform === "linux";
const only = { skip: ACCOUNT ? false : "doctor reads no account record on this platform (accountPlatform)" };
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)), PACKAGE = fileURLToPath(new URL("..", import.meta.url));
const PRELOAD = new URL("./support/doctor-record-home.mjs", import.meta.url).href;
const HEX = (c) => c.repeat(64), digest = (text) => createHash("sha256").update(text).digest("hex");
function sharedAncestor(folder) {
  for (let at = folder; ; at = dirname(at)) {
    const st = lstatSync(at);
    if ((st.uid !== process.getuid() && st.uid !== 0) || (st.mode & 0o022) !== 0) return at;
    if (at === dirname(at)) return undefined;
  }
}
const shared = ACCOUNT ? sharedAncestor(realpathSync.native(tmpdir())) : undefined;
const REPLACED = { skip: !ACCOUNT ? only.skip : shared !== undefined ? "the temporary folder is under " + shared + ", which others can write or own: doctor stops at the record there. Set TMPDIR to a folder of this account alone. Skipped, not passed." : false };

test("an approved project file that changed since init: doctor without a history names the history, and never advises to remove the file; an unapproved one is not followed", REPLACED, (t) => {
  const root = realpathSync.native(mkdtempSync(join(tmpdir(), "doctor-exact-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "home"), guard = join(home, ".irontrellis", "guard"), project = join(root, "my app"), file = join(project, "irontrellis-hook.json");
  mkdirSync(guard, { recursive: true, mode: 0o700 }); for (const dir of [home, join(home, ".irontrellis"), guard]) chmodSync(dir, 0o700);
  mkdirSync(project, { mode: 0o700 });
  const history = join(home, "the history.jsonl"), historyId = "0x" + HEX("1"), text = JSON.stringify({ protocol: "claude-code", historyId, history, policy: { sideEffecting: [], readOnly: [] } }) + "\n";
  const passwd = (name) => ({ DOCTOR_RECORD_TEST_HOME: home, DOCTOR_RECORD_TEST_PROOF: join(root, "proof-" + name) });
  // init's receipt, made for the throwaway passwd home, as init in that account makes it.
  const receipt = 'import { hookInitReceipt } from "@ramex-labs/irontrellis/internal-operator"; import { writeFileSync } from "node:fs"; const r = hookInitReceipt(...JSON.parse(process.argv[1])); writeFileSync(r.path, r.text, { flag: "wx", mode: 0o600 });';
  writeFileSync(file, text, { mode: 0o600 });
  const made = spawnSync(process.execPath, ["--import", PRELOAD, "--input-type=module", "-e", receipt, JSON.stringify([file, digest(text), history, historyId])], { cwd: PACKAGE, encoding: "utf8", env: { ...process.env, ...passwd("init") } });
  assert.equal(made.status, 0, made.stderr);
  const approve = () => {
    const st = lstatSync(project, { bigint: true });
    const entry = { host: "claude-code", route: "hook", scope: "project", project: { path: project, identity: st.dev + ":" + st.ino, config: { path: file, sha256: digest(readFileSync(file)) } }, defaults: null,
      settings: join(project, ".claude/settings.json"), entriesDigest: HEX("c"), pluginPin: null, selectors: { capture: { CLAUDE_CONFIG_DIR: null }, history, historyId, failOpen: false } };
    writeFileSync(join(guard, "account.json"), JSON.stringify({ version: "irontrellis-guard-account/1", uid: process.getuid(), home, entries: [entry] }) + "\n", { mode: 0o600 });
  };
  let n = 0;
  const doctor = () => {
    const r = spawnSync(process.execPath, ["--import", PRELOAD, BIN, "doctor", "--offline", "--json"], { cwd: project, encoding: "utf8", timeout: 60_000,
      env: { HOME: home, PATH: "/usr/bin:/bin", TMPDIR: root, IRONTRELLIS_HOME: join(root, "state"), ...passwd(++n) } });
    const report = JSON.parse(r.stdout), fix = (code) => report.findings.find((f) => f.code === code)?.fix;
    return { status: r.status, codes: report.findings.map((f) => f.code), required: fix("HISTORY_REQUIRED"), origin: fix("HOOKS_PROJECT_ORIGIN_UNVERIFIED") };
  };
  approve();
  assert.ok(doctor().codes.includes("HOOKS_INIT_RECEIPT_MATCH"), "SETUP: as init and install left it, the file names the history");
  appendFileSync(file, " ");
  const edited = doctor();
  assert.equal(edited.required, "Run irontrellis doctor <history> or set IRONTRELLIS_HISTORY.", "changed and not approved again: no path is taken from it");
  approve();
  const again = doctor(), command = "irontrellis doctor '" + history + "'";
  assert.equal(again.status, 3); assert.equal(again.required, "Run " + command);
  assert.ok(again.origin.endsWith(command), again.origin); assert.doesNotMatch(again.origin, /remove/);
});

test("the origin finding of a file without an approval keeps its advice, and a path that one line cannot hold is not printed as a command", only, () => {
  const finding = (history, approved) => policyReviewFinding({ path: "/p/irontrellis-hook.json", document: { history, historyId: "0x" + HEX("1"), policy: { sideEffecting: [], readOnly: [] } }, ...(approved ? { binding: { history, historyId: "0x" + HEX("1") } } : {}) }, []);
  assert.match(finding("/h/a.jsonl", false).fix, /If no host needs the file, remove it/);
  assert.match(finding("/h/a.jsonl", true).fix, /Name it: irontrellis doctor \/h\/a\.jsonl$/);
  assert.doesNotMatch(finding("/h/a\n.jsonl", true).fix, /irontrellis doctor/);
});

test("a recorded fail-open: the fix is the exact command for that entry", only, () => {
  const row = (over) => ({ number: 1, host: "claude-code", route: "hook", scope: "project", failOpen: true, project: { path: "/work/my app" }, defaults: null, ...over });
  const fix = (over) => errorPolicyWarnings([row(over)])[0].fix;
  const P = "Preview in your own terminal, then add --write: irontrellis-hook install ";
  assert.equal(fix({}), P + "claude-code --scope project --dir '/work/my app' --no-fail-open --record-only");
  assert.equal(fix({ route: "plugin", scope: "user", project: null, defaults: { path: "/home/o/policy.json" } }), P + "claude-code --plugin --scope user --account-policy /home/o/policy.json --no-fail-open --record-only");
  assert.ok(fix({ host: "codex", route: "client" }).endsWith("ends its checks too. " + P + "codex --client --scope project --dir '/work/my app' --remove"), fix({ host: "codex", route: "client" }));
  assert.match(fix({ project: { path: "/work/a\nb" } }), /^Use the same host, scope and exact recorded absolute path with --no-fail-open --record-only\./);
  assert.deepEqual(errorPolicyWarnings([row({ failOpen: false })]), []);
});

test("a missing connector key: the fix ends with the exact renewal, and only for an approved file and a connector name that Hooks accepts", only, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "doctor-renewal-")); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "h.jsonl"), historyId = "0x" + HEX("1");
  const fix = (agentId, approved = true) => { const findings = [], checks = []; findings.push(policyReviewFinding({ path: "/p/irontrellis-hook.json", document: { history, historyId, connector: { agentId }, policy: { sideEffecting: [], readOnly: [] } }, ...(approved ? { binding: { history, historyId } } : {}) }, [], undefined, undefined, checks));
    applyRestoreAdvice(findings, checks, history, historyId); return findings.find((f) => f.code === "HOOKS_CONNECTOR_KEY_MISSING").fix; };
  assert.ok(fix("hooks:desk-1").endsWith(" The command: irontrellis-hook init --renew-connector hooks:desk-1 --history " + history + " --history-id " + historyId), fix("hooks:desk-1"));
  assert.ok(fix("x; y").endsWith("before reopening."), fix("x; y"));
  assert.ok(fix("hooks:desk-1", false).endsWith("before reopening."), "a file that the account has not approved chooses no connector for a command: " + fix("hooks:desk-1", false));
});
