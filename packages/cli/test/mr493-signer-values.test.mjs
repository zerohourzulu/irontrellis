// MR-493 (Astra at 5b6fd136, HIGH; batch 13) through the CLI: a signing failure shows no value from the key reference (the command
// signer's program folder and arguments, a free-form key id) and no text the signer wrote (its stderr), in the text or in the --json
// error (code, detail, context). The owner-run `irontrellis signer test` DOES show the signer's own output (the next step the refusal
// names is true); the hook refuses every signer command and doctor to the agent (hooks mr493-doctor-refused). Red at 5b6fd136.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSyncBounded } from "./support/bounded-child.mjs";
const { scratchDir } = await import("../../core/test/helpers/ssh-agent.mjs");

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)));
const MARK = "qx7privm";
const run = (args, env) => {
  const r = spawnSyncBounded(process.execPath, [BIN, ...args], { encoding: "utf8", env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", ...env } }, 60_000);
  return { code: r.status, out: (r.stdout ?? "") + "\n" + (r.stderr ?? "") };
};
const noMarker = (text, what) => assert.ok(!text.toLowerCase().includes(MARK), `${what}: a value from the key reference or the signer's output is shown: ${text.slice(0, 700)}`);
function history(t) {
  const dir = scratchDir(t, "itmr493-"), h = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: h, IRONTRELLIS_HOME: join(dir, "home") };
  fs.mkdirSync(env.IRONTRELLIS_HOME, { mode: 0o700 });
  const init = run(["init", "--json"], env);
  assert.equal(init.code, 0, init.out);
  return { dir, h, env, keyFile: h + ".owner-key.json" };
}
/** The history's owner key moved behind a command-signer reference: a script in a folder carrying the marker, an argument carrying it,
 *  and a signer that writes the marker on stderr and exits 3. `keyId` overrides the reference's key id (a key not in force). */
function failingReference(p, keyId) {
  const material = JSON.parse(fs.readFileSync(p.keyFile, "utf8"));
  const folder = join(p.dir, MARK + "-bin"); fs.mkdirSync(folder, { recursive: true });
  const script = join(folder, "sign.mjs");
  fs.writeFileSync(script, "process.stdin.resume(); process.stdin.on(\"end\", () => { process.stderr.write(\"qx7privm failed for \" + (process.argv[2] ?? \"\") + \"\\\\n\"); process.exit(3); });" + "\n", { mode: 0o700 });
  fs.rmSync(p.keyFile);
  const ref = { version: "irontrellis-owner-key-ref/1", keyId: keyId ?? material.keyId, scheme: "ed25519", publicKey: material.credential, signer: { kind: "command", argv: [process.execPath, script, "--label=" + MARK + "-secret-arg"], timeoutMs: 20000 } };
  fs.writeFileSync(p.keyFile, JSON.stringify(ref) + "\n", { mode: 0o600 });
  return ref;
}

test("MR-493 item 1, the CLI: an owner write whose command signer fails: refused; neither the text nor the --json error holds the argv, the program folder or the signer's stderr; the reference file and the owner's next step are named", (t) => {
  const p = history(t);
  failingReference(p);
  const human = run(["agent", "create", "bea"], p.env), json = run(["agent", "create", "bea2", "--json"], p.env);
  assert.notEqual(human.code, 0, human.out); assert.notEqual(json.code, 0, json.out);
  noMarker(human.out, "the text"); noMarker(json.out, "the --json error");
  assert.match(json.out, /SIGNER_FAILED/, json.out.slice(0, 500));
  assert.ok(json.out.includes(p.keyFile) || json.out.includes(JSON.stringify(p.keyFile).slice(1, -1)), "the key reference file is named: " + json.out.slice(0, 500));
  assert.match(json.out, /"signerOutputBytes": \d+/, "how much the signer wrote, never what: " + json.out.slice(0, 600));
  assert.match(json.out, /Run irontrellis signer test --ref .* as the owner to see the signer's own output/, "the owner's next step: " + json.out.slice(0, 800));
  assert.match(human.out, /Next: Run irontrellis signer test --ref/, human.out.slice(0, 800));
});
test("MR-493 item 4, the CLI: an owner key reference whose key id is not in force (a free-form label the history does not record): refused, and the key id is not shown", (t) => {
  const p = history(t);
  failingReference(p, "owner:" + MARK);
  const human = run(["agent", "create", "bea"], p.env), json = run(["agent", "create", "bea2", "--json"], p.env);
  assert.notEqual(human.code, 0, human.out); assert.notEqual(json.code, 0, json.out);
  noMarker(human.out, "the text"); noMarker(json.out, "the --json error");
});
test("MR-493 item 1, the CLI: a command signer that does not hold the key (its program a #! script in a folder carrying the marker): the --json context holds no program", { skip: process.platform === "win32" ? "a #! script is not a Windows signer program" : false }, (t) => {
  const p = history(t);
  const material = JSON.parse(fs.readFileSync(p.keyFile, "utf8"));
  const folder = join(p.dir, MARK + "-prog"); fs.mkdirSync(folder, { recursive: true });
  const program = join(folder, "sign");
  fs.writeFileSync(program, `#!${process.execPath}\nprocess.stdin.resume(); process.stdin.on("end", () => { process.stdout.write(JSON.stringify({ error: { code: "KEY_UNAVAILABLE", message: "${MARK} has no such key" } })); process.exit(2); });\n`, { mode: 0o700 });
  fs.rmSync(p.keyFile);
  fs.writeFileSync(p.keyFile, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: material.keyId, scheme: "ed25519", publicKey: material.credential, signer: { kind: "command", argv: [program], timeoutMs: 20000 } }) + "\n", { mode: 0o600 });
  const human = run(["agent", "create", "bea"], p.env), json = run(["agent", "create", "bea2", "--json"], p.env);
  assert.notEqual(json.code, 0, json.out);
  assert.match(json.out, /KEY_UNAVAILABLE/, json.out.slice(0, 400));
  noMarker(human.out, "the text"); noMarker(json.out, "the --json error (context included)");
});
test("MR-493 item 3, the CLI: the owner-run signer test --ref shows the signer's own output (what the refusal's next step promises)", (t) => {
  const p = history(t);
  failingReference(p);
  const r = run(["signer", "test", "--ref", p.keyFile], p.env);
  assert.notEqual(r.code, 0, r.out);
  assert.ok(r.out.includes(MARK + " failed for"), "signer test shows what the signer wrote: " + r.out.slice(0, 600));
});
