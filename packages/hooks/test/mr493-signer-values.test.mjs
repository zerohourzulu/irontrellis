// MR-493 (batch 13) through the HOOK binary, a CONTROL (green at 5b6fd136 too: the hook prints the code and the history, never the engine's
// text, at SessionStart): an owner-key reference to a command signer whose program folder and argument carry a marker, and which writes
// the marker on stderr and fails: the hook's whole output holds none of it.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { spawnSync } from "./support/spawn-guard.mjs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url"; import { LINUX_ACCOUNT_SKIP } from "./support/linux-account-skip.mjs";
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
async function project(t) {
  if (MAC) {
    // MR-586 addendum 9 (a), macOS: the project is made by the hook's own init in a private test account (support/mac-account.mjs)
    // and approved there by p.approve(), the test's stand-in for the operator's install: since 1.0.0-rc.4 a hook process
    // answers only for a project its account approved, and the approval pins the signer references found beside the history.
    const dir = MAC.create("irontrellis-mr493-hook-"), mac = MAC.of(dir);
    t.after(() => fs.rmSync(mac.root, { recursive: true, force: true }));
    const p = { root: mac.root, dir, mac, approve: () => mac.approve("claude-code") };
    const run = (args, input = "") => {
      const r = spawnSync(process.execPath, [BIN, ...mac.args(args)], { cwd: dir, input, encoding: "utf8", timeout: 60_000, env: { ...mac.env(process.env, args), CLAUDE_PROJECT_DIR: dir } });
      assert.notEqual(r.error?.code, "ETIMEDOUT", "the hook call hung");
      return r;
    };
    const made = run(["init", "--agent", "claude-code"]);
    assert.equal(made.status, 0, "init in the project's own test account: " + made.stderr);
    p.config = loadConfigFile(join(dir, "irontrellis-hook.json"));
    p.env = { HOME: mac.user, USERPROFILE: mac.user, IRONTRELLIS_HOME: mac.home, PATH: process.env.PATH };
    p.hook = (event, payload) => { p.last = run(["claude-code", event], JSON.stringify(payload)); return (p.last.stdout ?? "") + "\n" + (p.last.stderr ?? ""); };
    return p;
  }
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr493-hook-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const dir = join(root, "project"), home = join(root, "home"), state = join(root, "state");
  fs.mkdirSync(dir, { mode: 0o700 }); fs.mkdirSync(home, { mode: 0o700 });
  const result = await setup.init({ protocol: PROTOCOLS["claude-code"], project: dir, history: "history.jsonl", stateHome: state, owner: undefined, controller: undefined,
    agentId: undefined, roleId: undefined, allow: [], expiresAt: Date.now() + 86_400_000, force: false, acceptSameUserRisk: false, now: () => Date.now() });
  const env = { HOME: home, USERPROFILE: home, IRONTRELLIS_HOME: state, PATH: process.env.PATH };
  const hook = (event, payload) => {
    const r = spawnSync(process.execPath, [BIN, "claude-code", event], { cwd: dir, input: JSON.stringify(payload), encoding: "utf8", timeout: 60_000,
      env: { ...process.env, NO_COLOR: "1", ...env, CLAUDE_PROJECT_DIR: dir } });
    assert.notEqual(r.error?.code, "ETIMEDOUT", "the hook call hung");
    return (r.stdout ?? "") + "\n" + (r.stderr ?? "");
  };
  return { root, dir, config: result.config, env, hook };
}
const noMarker = (text, what) => assert.ok(!text.toLowerCase().includes(MARK), `${what}: the agent sees a value from the key reference or the signer: ${text.slice(0, 600)}`);
test("MR-493 control, the hook at SessionStart: an owner-key reference to a failing command signer (markers in its folder, its argument and its stderr): refused, and none of it is in the output", { skip: LINUX_ACCOUNT_SKIP }, async (t) => {
  const p = await project(t);
  const keyFile = p.config.history + ".owner-key.json";
  const material = JSON.parse(fs.readFileSync(keyFile, "utf8"));
  const folder = join(p.root, MARK + "-bin"); fs.mkdirSync(folder, { recursive: true });
  const script = join(folder, "sign.mjs");
  fs.writeFileSync(script, "process.stdin.resume(); process.stdin.on(\"end\", () => { process.stderr.write(\"qx7privm failed for \" + (process.argv[2] ?? \"\") + \"\\\\n\"); process.exit(3); });" + "\n", { mode: 0o700 });
  fs.rmSync(keyFile);
  fs.writeFileSync(keyFile, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: material.keyId, scheme: "ed25519", publicKey: material.credential, signer: { kind: "command", argv: [process.execPath, script, "--label=" + MARK + "-arg"], timeoutMs: 20000 } }) + "\n", { mode: 0o600 });
  p.approve?.(); // macOS: the operator approves the project with this reference in place (a reference changed after the approval is answered for the account record, before any signer is asked)
  const out = p.hook("SessionStart", { session_id: "s-mr493-start", transcript_path: join(p.root, "t.jsonl"), cwd: p.dir, hook_event_name: "SessionStart", source: "startup" });
  t.diagnostic(out.slice(0, 300));
  assert.match(out, MAC ? /\[SIGNER_FAILED EXIT\]/ : /SIGNER_FAILED|signer/, "the signer failure is reported: " + out.slice(0, 400));
  noMarker(out, "the hook's SessionStart output");
});
