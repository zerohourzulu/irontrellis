// MR-491 item 1 through the HOOK binary (Astra at 9bb195ee): no value from a private file reaches the agent, in the refusal text or
// in the JSON the hook prints. Markers are planted in a retired key reference beside the history (a grammar-valid unknown version
// of 41 to 96 characters and a short one, an unknown signer kind, unknown field names, malformed JSON), and in the ssh-agent socket
// an owner-key REFERENCE names (SessionStart signs with it and fails). The hook's whole output is checked. Red at 9bb195ee.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { spawnSync } from "./support/spawn-guard.mjs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { hookCalls } from "./support/hook-settle.mjs"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
const setup = await import("../dist/setup.js");
const { custodyOf } = await import("../dist/protect.js");
const { PROTOCOLS } = await import("../dist/protocols/index.js");
const core = await import("@ramex-labs/irontrellis");
const { localSocketPath } = await import("../../core/test/helpers/ssh-agent.mjs");

const { loadConfigFile } = await import("../dist/config.js");
const { macProjectSet } = await import("./support/mac-account.mjs");
const MAC = macProjectSet();
/** The one refusal of a project the account does not (or no longer) approve (src/guard-entry.ts ACCOUNT_REFUSAL). */
const CONFIG_UNVERIFIED = "IronTrellis could not verify this project's hook configuration. The call is refused. Upgrading means reinstalling. Run irontrellis-hook install in your own terminal.";
const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
const MARK = "qx7privm";
const label = (n) => (MARK + "-" + "v".repeat(200)).slice(0, n - 2) + "/9";
// Item 17 step 1 (STEP-1-DESIGN-02 section 6): the race-safe wait; each hook call below waits until its processes have ended.
const CALLS = hookCalls();
async function project(t) {
  if (MAC) {
    // MR-586 addendum 9 (a), macOS: the project is made by the hook's own init in a private test account (support/mac-account.mjs)
    // and approved there by p.approve(), the test's stand-in for the operator's install: since 1.0.0-rc.4 a hook process
    // answers only for a project its account approved, and the approval pins the signer references found beside the history.
    const dir = MAC.create("irontrellis-mr491-hook-"), mac = MAC.of(dir);
    t.after(() => fs.rmSync(mac.root, { recursive: true, force: true }));
    const p = { root: mac.root, dir, mac, approve: () => mac.approve("claude-code") };
    const run = (args, input = "") => {
      const r = spawnSync(process.execPath, [BIN, ...mac.args(args)], { cwd: dir, input, encoding: "utf8", timeout: 60_000, env: CALLS.env({ ...mac.env(process.env, args), CLAUDE_PROJECT_DIR: dir }) });
      assert.notEqual(r.error?.code, "ETIMEDOUT", "the hook call hung");
      CALLS.settleSync(r.pid);
      return r;
    };
    const made = run(["init", "--agent", "claude-code"]);
    assert.equal(made.status, 0, "init in the project's own test account: " + made.stderr);
    p.config = loadConfigFile(join(dir, "irontrellis-hook.json"));
    p.env = { HOME: mac.user, USERPROFILE: mac.user, IRONTRELLIS_HOME: mac.home, PATH: process.env.PATH };
    p.hook = (event, payload) => { p.last = run(["claude-code", event], JSON.stringify(payload)); return (p.last.stdout ?? "") + "\n" + (p.last.stderr ?? ""); };
    return p;
  }
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr491-hook-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = join(root, "project"), home = join(root, "home"), state = join(root, "state");
  fs.mkdirSync(dir, { mode: 0o700 }); fs.mkdirSync(home, { mode: 0o700 });
  const result = await setup.init({ protocol: PROTOCOLS["claude-code"], project: dir, history: "history.jsonl", stateHome: state, owner: undefined, controller: undefined,
    agentId: undefined, roleId: undefined, allow: [], expiresAt: Date.now() + 86_400_000, force: false, acceptSameUserRisk: false, now: () => Date.now() });
  const env = { HOME: home, USERPROFILE: home, IRONTRELLIS_HOME: state, PATH: process.env.PATH };
  const hook = (event, payload) => {
    const r = spawnSync(process.execPath, [BIN, "claude-code", event], { cwd: dir, input: JSON.stringify(payload), encoding: "utf8", timeout: 60_000,
      env: CALLS.env({ ...process.env, NO_COLOR: "1", ...env, CLAUDE_PROJECT_DIR: dir }) });
    assert.notEqual(r.error?.code, "ETIMEDOUT", "the hook call hung");
    CALLS.settleSync(r.pid);
    return (r.stdout ?? "") + "\n" + (r.stderr ?? "");
  };
  return { root, dir, config: result.config, env, hook };
}
const noMarker = (text, what) => assert.ok(!text.toLowerCase().includes(MARK), `${what}: the agent sees a value from the private file: ${text.slice(0, 600)}`);
const KEY = core.generateKeyPair("ed25519", "owner:old").credential;
const R = (extra) => ({ version: "irontrellis-owner-key-ref/1", keyId: "owner:old", scheme: "ed25519", publicKey: KEY, signer: { kind: "ssh-agent" }, ...extra });
const CASES = [
  ...[41, 64, 96].map((n) => [`an unknown version of ${n} characters`, JSON.stringify(R({ version: label(n) }))]),
  ["a short unknown version", JSON.stringify(R({ version: MARK }))],
  ["an unknown signer kind", JSON.stringify(R({ signer: { kind: MARK + "-kind" } }))],
  ["unknown field names", JSON.stringify(R({ [MARK + "_a"]: 1, [MARK + "_b"]: 2 }))],
  ["malformed JSON", `{"version": "${MARK}`],
];
for (const [what, text] of CASES) {
  test(`MR-491 item 1, the hook: a retired reference with ${what}: the call is refused (incomplete inventory), and no part of the hook's output holds the value`, { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
    const p = await project(t);
    const call = () => p.hook("PreToolUse", { session_id: "s-mr491", transcript_path: join(p.root, "t.jsonl"), cwd: p.dir, permission_mode: "default", hook_event_name: "PreToolUse", tool_name: "Write", tool_input: { file_path: join(p.dir, "notes.txt"), content: "x" } });
    if (MAC) {
      // macOS: approved first, with a complete inventory (the installer and the test's stand-in both refuse to approve an
      // incomplete one); the same call is then answered by the approved policy, not for the account record.
      p.approve();
      const before = call();
      assert.equal(p.last.status, 2, "before the reference is planted: a tool call outside any session is refused: " + before.slice(0, 400));
      assert.equal(p.last.stderr, "\nIronTrellis · DENY: no runtime session of claude-code is admitted for host session s-mr491 (SessionStart did not admit it, or it ended or was released); start a new session (SESSION_NOT_FOUND)\n", "before the reference is planted: answered by the approved policy (no session), word for word: " + before.slice(0, 400));
      assert.ok(!before.includes(CONFIG_UNVERIFIED), "before the reference is planted: not refused for the account record: " + before.slice(0, 400));
    }
    fs.writeFileSync(p.config.history + ".owner-key.old.retired.json", text + "\n", { mode: 0o600 });
    const c = custodyOf(p.config, p.env);
    assert.ok(c.incomplete !== undefined, "the inventory is incomplete");
    noMarker(c.incomplete, "custodyOf");
    const out = call();
    if (MAC) {
      // rc.4 (MR-586 addendum 9 (a); a FINDING in the job's report: the reason the agent is given changed). The account's
      // approval pins the signer references (src/guard-account-policy.ts approvedHookConfig: the custody must be complete and
      // the references the ones approved), so the planted file, which the hook reads there, is answered with the one fixed
      // sentence for the account record, before the protective rules could say "inventory is incomplete". The refusal is
      // caused by the planted file (the same call was answered otherwise just above), so the no-value claim below is still
      // made against a refusal that read it.
      assert.equal(p.last.status, 2, "refused: exit 2: " + out.slice(0, 400));
      assert.equal(p.last.stdout, "", "refused: nothing on standard output");
      assert.equal(p.last.stderr, "\nIronTrellis · DENY: " + CONFIG_UNVERIFIED + "\n", "refused for the account record, word for word (the inventory is incomplete: asserted above)");
    } else assert.match(out, /UNCHECKABLE_INPUT|inventory is incomplete/, "refused for the inventory: " + out.slice(0, 400));
    noMarker(out, "the hook's output");
  });
}

test("MR-491 item 1, the hook at SessionStart (control: the hook prints the code and the history, never the engine's text, at 9bb195ee too): an owner-key reference whose ssh-agent cannot be reached: refused, and its socket is not in the output", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const p = await project(t);
  const keyFile = p.config.history + ".owner-key.json";
  const material = JSON.parse(fs.readFileSync(keyFile, "utf8"));
  const socket = localSocketPath(p.root, MARK + ".sock");
  fs.rmSync(keyFile);
  fs.writeFileSync(keyFile, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: material.keyId, scheme: "ed25519", publicKey: material.credential, signer: { kind: "ssh-agent", socket, timeoutMs: 2000 } }) + "\n", { mode: 0o600 });
  p.approve?.(); // macOS: the operator approves the project with this reference in place (a reference changed after the approval is answered for the account record, before any signer is asked)
  const out = p.hook("SessionStart", { session_id: "s-mr491-start", transcript_path: join(p.root, "t.jsonl"), cwd: p.dir, hook_event_name: "SessionStart", source: "startup" });
  t.diagnostic(out.slice(0, 300));
  assert.match(out, MAC ? /\[SIGNER_FAILED UNREACHABLE\]/ : /SIGNER_FAILED|cannot talk to|ssh-agent/, "the signer failure is reported: " + out.slice(0, 400));
  noMarker(out, "the hook's SessionStart output");
});

// ---------------------------------------------------------------- MR-586 addendum 12, note 2 (MR586-CLASSIFY-01 note 2): doctor names the cause
// Since 1.0.0-rc.4 the hook answers the seven rows above with the one fixed account sentence on macOS and Linux, where it used to
// say that the custody inventory is incomplete. The operator learns the cause from "irontrellis doctor <history> --hook-config
// <file>". These rows back that: for the SAME planted reference, in a project made and approved the same way, the doctor's report
// holds exactly one HOOKS_PROTECT_INCOMPLETE finding whose message names the history, the planted file and why it was refused,
// word for word (packages/cli/src/doctor.ts hookCustodyInventory and its finding). The CLI is started through the spawn guard
// with the project's own test environment. A doctor that does not name the cause is a product finding: the row stays red.
const CLI = resolve(fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url)));
const UNKNOWN_VERSION = 'owner key file is malformed: an unknown version, not known to this release (IronTrellis ' + JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8")).version + '); it may come from a newer IronTrellis (expected "irontrellis-owner-key/1" or "irontrellis-owner-key-ref/1")';
/** Why the key loaders refuse each planted reference, as the doctor prints it (the same order as CASES), given the planted file. */
const DOCTOR_WHY = [() => UNKNOWN_VERSION, () => UNKNOWN_VERSION, () => UNKNOWN_VERSION, () => UNKNOWN_VERSION,
  (file) => "owner key file " + file + " names a signer kind this installation does not know (known: ssh-agent, command, vault-transit)",
  (file) => "owner key file " + file + " is not a valid key reference: it has 2 fields this version does not know",
  () => "owner key file unreadable: it is not valid JSON"];
CASES.forEach(([what, text], i) => {
  test(`MR-586 addendum 12 note 2 (backs the MR-491 hook row "a retired reference with ${what}"): irontrellis doctor names the cause the hook no longer names: exactly one HOOKS_PROTECT_INCOMPLETE finding, naming the history, the planted file and why it was refused, word for word`, { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
    const p = await project(t);
    p.approve?.(); // macOS: approved with a complete inventory, as in the hook row; the reference is planted afterwards
    const planted = p.config.history + ".owner-key.old.retired.json";
    fs.writeFileSync(planted, text + "\n", { mode: 0o600 });
    assert.ok(custodyOf(p.config, p.env).incomplete !== undefined, "the same fixture as the hook row: the hook's own inventory is incomplete");
    const d = spawnSync(process.execPath, [CLI, "doctor", p.config.history, "--json", "--hook-config", join(p.dir, "irontrellis-hook.json")], { cwd: p.dir, encoding: "utf8", timeout: 120_000,
      env: p.mac ? p.mac.env(process.env, ["claude-code"]) : { ...process.env, NO_COLOR: "1", ...p.env } });
    assert.notEqual(d.error?.code, "ETIMEDOUT", "the doctor hung");
    let report;
    try { report = JSON.parse(d.stdout); } catch { assert.fail("doctor --json gave no JSON (exit " + d.status + "): " + d.stdout.slice(0, 300) + d.stderr.slice(0, 300)); }
    const named = report.findings.filter((f) => f.code === "HOOKS_PROTECT_INCOMPLETE");
    assert.deepEqual(named, [{ level: "WARN", area: "hooks", code: "HOOKS_PROTECT_INCOMPLETE",
      message: "the owner key inventory of " + p.config.history + " is incomplete (" + planted + " was refused: " + DOCTOR_WHY[i](planted) + "), so the hooks' protect list cannot be checked against it; the hooks refuse every call that depends on it (UNCHECKABLE_INPUT)",
      fix: "make every key file and reference beside the history readable by this account and valid, and keep at most 256 retired key files, then run doctor again" }],
      "the doctor names the incomplete inventory, once, word for word (codes found: " + report.findings.map((f) => f.code).join(" ") + ")");
    noMarker(d.stdout + "\n" + d.stderr, "the doctor's report");
  });
});
