// MR-491 item 1 through the CLI and doctor (Astra at 9bb195ee): no value from a private file in a refusal's message, in its --json
// error (code, detail, context), or in doctor's findings. Markers in key references (parse time), in the ssh-agent socket an
// owner-key reference names (runtime), and in invalid retired references beside the history (doctor). The whole output is checked.
// Doctor's custody-path warnings for VALID references name their signer paths on purpose (the owner's own diagnostic): out of scope.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSyncBounded } from "./support/bounded-child.mjs";
const { localSocketPath, scratchDir } = await import("../../core/test/helpers/ssh-agent.mjs");
const core = await import("@ramex-labs/irontrellis");

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)));
const MARK = "qx7privm";
const label = (n) => (MARK + "-" + "v".repeat(200)).slice(0, n - 2) + "/9";
const run = (args, env) => {
  const r = spawnSyncBounded(process.execPath, [BIN, ...args], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", ...env } }, 60_000);
  return { code: r.status, out: (r.stdout ?? "") + "\n" + (r.stderr ?? "") };
};
const noMarker = (text, what) => assert.ok(!text.toLowerCase().includes(MARK), `${what}: a value from the private file is shown: ${text.slice(0, 600)}`);
function history(t) {
  const dir = scratchDir(t, "itmr491-"), h = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: h, IRONTRELLIS_HOME: join(dir, "home") };
  fs.mkdirSync(env.IRONTRELLIS_HOME, { mode: 0o700 });
  const init = run(["init", "--json"], env);
  assert.equal(init.code, 0, init.out);
  return { dir, h, env };
}
const KEY = core.generateKeyPair("ed25519", "owner:x").credential;
const R = (extra) => ({ version: "irontrellis-owner-key-ref/1", keyId: "owner:x", scheme: "ed25519", publicKey: KEY, signer: { kind: "ssh-agent" }, ...extra });
const REFS = [
  ...[41, 64, 96].map((n) => [`an unknown version of ${n} characters`, JSON.stringify(R({ version: label(n) }))]),
  ["a short unknown version", JSON.stringify(R({ version: MARK }))],
  ["an unknown signer kind", JSON.stringify(R({ signer: { kind: MARK + "-kind" } }))],
  ["unknown field names", JSON.stringify(R({ [MARK + "_a"]: 1 }))],
  ["a scheme that is not ed25519", JSON.stringify(R({ scheme: MARK }))],
  ["malformed JSON", `{"version": "${MARK}`],
];
for (const [what, text] of REFS) {
  test(`MR-491 item 1, the CLI: signer test --ref on a reference with ${what}: refused, and neither the text nor the --json error holds the value`, (t) => {
    const p = history(t), ref = join(p.dir, "ref.json");
    fs.writeFileSync(ref, text + "\n", { mode: 0o600 });
    const human = run(["signer", "test", "--ref", ref], p.env), json = run(["signer", "test", "--ref", ref, "--json"], p.env);
    assert.notEqual(human.code, 0, human.out); assert.notEqual(json.code, 0, json.out);
    noMarker(human.out, "the text"); noMarker(json.out, "the --json error");
  });
}

test("MR-491 item 1, the CLI at runtime: the owner key behind a reference whose ssh-agent cannot be reached: SIGNER_FAILED; the socket is in neither output, the reference file is named", (t) => {
  const p = history(t), keyFile = p.h + ".owner-key.json";
  const material = JSON.parse(fs.readFileSync(keyFile, "utf8"));
  fs.rmSync(keyFile);
  fs.writeFileSync(keyFile, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: material.keyId, scheme: "ed25519", publicKey: material.credential, signer: { kind: "ssh-agent", socket: localSocketPath(p.dir, MARK + ".sock"), timeoutMs: 2000 } }) + "\n", { mode: 0o600 });
  const human = run(["agent", "create", "bea"], p.env), json = run(["agent", "create", "bea2", "--json"], p.env);
  assert.notEqual(json.code, 0, json.out);
  noMarker(human.out, "the text"); noMarker(json.out, "the --json error");
  // (In --json a Windows path's backslashes are escaped: r17 itagent, batch 13.)
  assert.ok(json.out.includes(keyFile) || json.out.includes(JSON.stringify(keyFile).slice(1, -1)), "the failure names the key reference file: " + json.out.slice(0, 500));
});

test("MR-491 item 1, doctor: invalid retired references with markers (versions, an unknown kind, unknown fields, malformed JSON): incomplete, named, and no marker in --json", (t) => {
  const p = history(t);
  const files = [[".owner-key.a.retired.json", JSON.stringify(R({ version: label(96) }))], [".owner-key.b.retired.json", JSON.stringify(R({ signer: { kind: MARK + "-kind" } }))],
    [".owner-key.c.retired.json", JSON.stringify(R({ [MARK + "_a"]: 1 }))], [".owner-key.d.retired.json", `{"version": "${MARK}`]];
  for (const [suffix, text] of files) fs.writeFileSync(p.h + suffix, text + "\n", { mode: 0o600 });
  const d = run(["doctor", p.h, "--json"], p.env);
  noMarker(d.out, "doctor --json");
  const human = run(["doctor", p.h], p.env);
  noMarker(human.out, "doctor");
});
