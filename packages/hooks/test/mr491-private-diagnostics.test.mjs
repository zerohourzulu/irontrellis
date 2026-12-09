// MR-491 item 1 through the HOOK binary (Astra at 9bb195ee): no value from a private file reaches the agent, in the refusal text or
// in the JSON the hook prints. Markers are planted in a retired key reference beside the history (a grammar-valid unknown version
// of 41 to 96 characters and a short one, an unknown signer kind, unknown field names, malformed JSON), and in the ssh-agent socket
// an owner-key REFERENCE names (SessionStart signs with it and fails). The hook's whole output is checked. Red at 9bb195ee.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
const setup = await import("../dist/setup.js");
const { custodyOf } = await import("../dist/protect.js");
const { PROTOCOLS } = await import("../dist/protocols/index.js");
const core = await import("@ramex-labs/irontrellis");
const { localSocketPath } = await import("../../core/test/helpers/ssh-agent.mjs");

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
const MARK = "qx7privm";
const label = (n) => (MARK + "-" + "v".repeat(200)).slice(0, n - 2) + "/9";
async function project(t) {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "irontrellis-mr491-hook-")));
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
  test(`MR-491 item 1, the hook: a retired reference with ${what}: the call is refused (incomplete inventory), and no part of the hook's output holds the value`, async (t) => {
    const p = await project(t);
    fs.writeFileSync(p.config.history + ".owner-key.old.retired.json", text + "\n", { mode: 0o600 });
    const c = custodyOf(p.config, p.env);
    assert.ok(c.incomplete !== undefined, "the inventory is incomplete");
    noMarker(c.incomplete, "custodyOf");
    const out = p.hook("PreToolUse", { session_id: "s-mr491", transcript_path: join(p.root, "t.jsonl"), cwd: p.dir, permission_mode: "default", hook_event_name: "PreToolUse", tool_name: "Write", tool_input: { file_path: join(p.dir, "notes.txt"), content: "x" } });
    assert.match(out, /UNCHECKABLE_INPUT|inventory is incomplete/, "refused for the inventory: " + out.slice(0, 400));
    noMarker(out, "the hook's output");
  });
}

test("MR-491 item 1, the hook at SessionStart (control: the hook prints the code and the history, never the engine's text, at 9bb195ee too): an owner-key reference whose ssh-agent cannot be reached: refused, and its socket is not in the output", async (t) => {
  const p = await project(t);
  const keyFile = p.config.history + ".owner-key.json";
  const material = JSON.parse(fs.readFileSync(keyFile, "utf8"));
  const socket = localSocketPath(p.root, MARK + ".sock");
  fs.rmSync(keyFile);
  fs.writeFileSync(keyFile, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: material.keyId, scheme: "ed25519", publicKey: material.credential, signer: { kind: "ssh-agent", socket, timeoutMs: 2000 } }) + "\n", { mode: 0o600 });
  const out = p.hook("SessionStart", { session_id: "s-mr491-start", transcript_path: join(p.root, "t.jsonl"), cwd: p.dir, hook_event_name: "SessionStart", source: "startup" });
  t.diagnostic(out.slice(0, 300));
  assert.match(out, /SIGNER_FAILED|cannot talk to|ssh-agent/, "the signer failure is reported: " + out.slice(0, 400));
  noMarker(out, "the hook's SessionStart output");
});
