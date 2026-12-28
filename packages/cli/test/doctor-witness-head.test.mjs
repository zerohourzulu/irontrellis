// Client walk 2 (25 December 2026), fault 2: a backup restored while the bound witness holds a later head. irontrellis verify
// refuses it (ROLLBACK_DETECTED); irontrellis doctor asked the witness only who it is, said WITNESS_REACHABLE and exit 0, and
// could advise witness sync. The doctor now asks the witness for the head it holds (a second read-only request) and compares.
// The witness is the core's in-test fake. Build first (pnpm build).
import test from "node:test";
import assert from "node:assert/strict";
import { runBounded } from "./support/bounded-child.mjs";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync } from "node:fs";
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
/** The doctor's report on a history, with its exit code. */
const doctor = async (history, extra = []) => {
  const r = await json(["doctor", history, ...extra]);
  return { ...r, find: (code) => r.value.findings.find((f) => f.code === code), line: (code) => { const f = r.value.findings.find((x) => x.code === code); return f === undefined ? `(no ${code})` : `${f.level} ${f.code} ${f.message}`; } };
};

test("doctor FAILs a restored older copy when the bound witness holds a later head, and does not advise witness sync; the live history stays OK; nothing is written", async (t) => {
  const w = await startFakeWitness({ name: "doctor-head" });
  t.after(() => w.close());
  const dir = scratch(t, "irontrellis-doctor-head-");
  const own = join(dir, "own"), history = join(own, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  mkdirSync(own, { mode: 0o700 });
  ok(await run(["init", "--owner", "ops"], env));
  ok(await run(["witness", "add", w.url, "--verifier-key", w.verifierKey], env));
  ok(await run(["agent", "create", "bea"], env));
  ok(await run(["grant", "pay-2", "--to", "bea", "--actions", "pay", "--resources", "vendor:1", "--expires", "+1d"], env));
  const backup = join(dir, "backup"), restored = join(backup, "h.jsonl");
  cpSync(own, backup, { recursive: true });
  ok(await run(["revoke", "pay-2"], env)); // the witness now holds a head the backup lacks

  const live = await doctor(history);
  assert.equal(live.code, 0, live.stdout);
  assert.equal(live.find("WITNESS_REACHABLE")?.level, "OK");
  assert.equal(live.find("WITNESS_BOUND")?.level, "OK");
  assert.equal(live.find("WITNESS_HOLDS_ANOTHER_HEAD"), undefined);

  const verified = await json(["verify"], { IRONTRELLIS_HISTORY: restored });
  assert.equal(verified.code, 1);
  assert.equal(verified.value.error.code, "ROLLBACK_DETECTED", "the product refuses the restored copy");
  const files = () => Object.fromEntries(readdirSync(backup).sort().map((name) => [name, readFileSync(join(backup, name), "hex")]));
  const before = files(), asked = w.state.requests.length;
  const d = await doctor(restored);
  t.diagnostic(`restored older copy: exit ${d.code}; ${d.line("WITNESS_REACHABLE")}; ${d.line("WITNESS_HOLDS_ANOTHER_HEAD")}`);
  assert.equal(d.code, 1, d.stdout);
  const found = d.find("WITNESS_HOLDS_ANOTHER_HEAD");
  assert.equal(found?.level, "FAIL", d.stdout);
  assert.match(found.message, /holds an owner-signed head at position \d+ that is past the end of this file/);
  assert.match(found.fix, /do not write from this copy/);
  assert.equal(d.find("WITNESS_BOUND"), undefined, "no all-clear line beside the failure");
  for (const f of d.value.findings) assert.doesNotMatch(String(f.fix ?? ""), /^irontrellis witness sync/, `${f.code} must not advise a sync here`);
  assert.ok(w.state.requests.slice(asked).every((r) => r.startsWith("GET ")), `read-only requests only: ${w.state.requests.slice(asked).join(", ")}`);
  assert.deepEqual(files(), before, "the doctor wrote nothing (witness side file included)");
  // Offline the witness is not asked, and the report says so: it cannot know.
  const offline = await doctor(restored, ["--offline"]);
  assert.equal(offline.find("WITNESS_NOT_CHECKED")?.level, "WARN");
  assert.equal(offline.find("WITNESS_HOLDS_ANOTHER_HEAD"), undefined);
});

// The doctor replays the file first and asks the witness later. An owner write in between puts the witness ahead of the state the
// doctor holds: that is no older copy. The write is made here from the witness's own request handler, while the doctor waits for
// its first answer (the doctor waits 5 s for the witness; the write is one CLI run).
const withWrite = async (t, name, afterWrite) => {
  const w = await startFakeWitness({ name });
  t.after(() => w.close());
  const dir = scratch(t, "irontrellis-doctor-head-");
  const own = join(dir, "own"), history = join(own, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  mkdirSync(own, { mode: 0o700 });
  ok(await run(["init", "--owner", "ops"], env));
  ok(await run(["witness", "add", w.url, "--verifier-key", w.verifierKey], env));
  ok(await run(["agent", "create", "bea"], env));
  ok(await run(["grant", "pay-2", "--to", "bea", "--actions", "pay", "--resources", "vendor:1", "--expires", "+1d"], env));
  const asked = w.state.requests.length;
  let wrote;
  w.onRequest = async () => { wrote = await run(["revoke", "pay-2"], env); afterWrite?.(history); };
  const d = await doctor(history);
  const requests = w.state.requests.slice(asked).map((r) => r.replace(/0x[0-9a-f]{64}/, "<history>"));
  ok(wrote, "the owner write between the doctor's read and the witness's answer");
  const posted = requests.lastIndexOf("POST /v1/histories/<history>/heads"), read = requests.lastIndexOf("GET /v1/histories/<history>");
  assert.ok(posted > 0 && read > posted, `the witness took the new head before the doctor asked for it: ${requests.join(", ")}`);
  return { d, history };
};

test("an owner write between the doctor's read of the file and the witness's answer is no alarm: the file is read once more", async (t) => {
  const { d } = await withWrite(t, "doctor-head-write");
  t.diagnostic(`write in between: exit ${d.code}; ${d.line("WITNESS_REACHABLE")}; ${d.line("WITNESS_HOLDS_ANOTHER_HEAD")}`);
  assert.equal(d.find("WITNESS_REACHABLE")?.level, "OK", d.stdout);
  assert.equal(d.find("WITNESS_HOLDS_ANOTHER_HEAD"), undefined, d.stdout);
  assert.equal(d.find("WITNESS_HEAD_NOT_COMPARED"), undefined, d.stdout);
  assert.equal(d.code, 0, d.stdout);
});

test("when the file cannot be read the second time, the doctor says so and does not call it an older copy", async (t) => {
  const { d, history } = await withWrite(t, "doctor-head-gone", (path) => renameSync(path, `${path}.aside`));
  t.diagnostic(`file gone for the second read: exit ${d.code}; ${d.line("WITNESS_HEAD_NOT_COMPARED")}`);
  assert.equal(existsSync(history), false);
  assert.equal(d.find("WITNESS_HOLDS_ANOTHER_HEAD"), undefined, d.stdout);
  const found = d.find("WITNESS_HEAD_NOT_COMPARED");
  assert.equal(found?.level, "WARN", d.stdout + d.stderr);
  assert.match(found.message, /could not be read a second time/);
  assert.equal(d.find("WITNESS_BOUND"), undefined, "no all-clear line beside it");
});
