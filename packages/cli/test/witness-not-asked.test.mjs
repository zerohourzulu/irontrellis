// Client walk 2 (25 December 2026), fault 2, second part: a witness bound with witness add is not asked before reads unless
// --require-on-open was given. That rule is documented and stays; an older copy still answers ALLOW. What is new is only
// that the outputs say so: a note on authorize (text and JSON readNotes) and a sentence from witness add.
// The witness is the core's in-test fake. Build first (pnpm build).
import test from "node:test";
import assert from "node:assert/strict";
import { runBounded } from "./support/bounded-child.mjs";
import { cpSync, existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");

const run = (args, env = {}) => runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", ...env } })
  .then(({ code, stdout, stderr }) => ({ code, stdout, stderr }));
const json = async (args, env) => {
  const r = await run([...args, "--json"], env);
  let value;
  try { value = JSON.parse(r.stdout); } catch (error) { assert.fail(`not one JSON document (${error.message}):\n${r.stdout}\n${r.stderr}`); }
  return { ...r, value };
};
const ok = (r, message) => { assert.equal(r.code, 0, `${message ?? "expected exit 0"}\n${r.stdout}\n${r.stderr}`); return r; };
const scratch = (t, name) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), name)));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  return dir;
};
const NOTE = /the bound witness was not asked whether this file is the latest copy/;
const ask = ["authorize", "--actor", "bea", "--action", "pay", "--resource", "vendor:1"];

test("authorize says when the bound witness was not asked, and answers as before; witness add says that reads do not ask; with --require-on-open or without a witness neither is said", async (t) => {
  const w = await startFakeWitness({ name: "not-asked" });
  t.after(() => w.close());
  const dir = scratch(t, "irontrellis-not-asked-");
  const own = join(dir, "own"), history = join(own, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  mkdirSync(own, { mode: 0o700 });
  ok(await run(["init", "--owner", "ops"], env));
  ok(await run(["agent", "create", "bea"], env));
  ok(await run(["grant", "pay-2", "--to", "bea", "--actions", "pay", "--resources", "vendor:1", "--expires", "+1d"], env));
  // No witness: nothing to say.
  const plain = ok(await json(ask, env));
  assert.equal(plain.value.readNotes, undefined);
  assert.doesNotMatch(ok(await run(ask, env)).stdout, NOTE);

  const added = ok(await run(["witness", "add", w.url, "--verifier-key", w.verifierKey], env));
  assert.match(added.stdout, /^ADDED  remote witness /m);
  assert.match(added.stdout, /Reads \(authorize, status and the other questions\) do not ask it: .* --require-on-open /);
  const backup = join(dir, "backup"), restored = { IRONTRELLIS_HISTORY: join(backup, "h.jsonl") };
  cpSync(own, backup, { recursive: true });
  ok(await run(["revoke", "pay-2"], env));
  // The live history: DENY as before, with the note. The restored older copy: ALLOW as before (the rule is unchanged), with the note.
  const live = await json(ask, env);
  assert.equal(live.code, 2);
  assert.match(live.stdout, /"DENY"/);
  assert.equal(live.value.decision, "DENY");
  assert.equal(live.value.readNotes.filter((n) => NOTE.test(n)).length, 1);
  const asked = w.state.requests.length;
  const old = await run(ask, restored);
  assert.equal(old.code, 0, old.stdout + old.stderr);
  assert.match(old.stdout, /^ALLOW  bea: pay on vendor:1/m);
  assert.match(old.stdout, /^note: the bound witness was not asked whether this file is the latest copy: .*--require-on-open/m);
  const oldJson = await json(ask, restored);
  assert.equal(oldJson.value.decision, "ALLOW");
  assert.equal(oldJson.value.readNotes.filter((n) => NOTE.test(n)).length, 1);
  assert.equal(w.state.requests.length, asked, "the read still asks no witness");

  // Bound with the check before reads: the witness is asked, so neither sentence appears.
  const strict = join(dir, "strict", "h.jsonl"), strictEnv = { IRONTRELLIS_HISTORY: strict };
  mkdirSync(join(dir, "strict"), { mode: 0o700 });
  ok(await run(["init", "--owner", "ops"], strictEnv));
  const strictAdd = ok(await run(["witness", "add", w.url, "--verifier-key", w.verifierKey, "--require-on-open"], strictEnv));
  assert.match(strictAdd.stdout, /checked before reads/);
  assert.doesNotMatch(strictAdd.stdout, /do not ask it/);
  ok(await run(["agent", "create", "bea"], strictEnv));
  ok(await run(["grant", "pay-2", "--to", "bea", "--actions", "pay", "--resources", "vendor:1", "--expires", "+1d"], strictEnv));
  const checked = ok(await json(ask, strictEnv));
  assert.equal(checked.value.decision, "ALLOW");
  assert.equal(checked.value.readNotes, undefined);
});
