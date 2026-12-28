// Client walk 2 (25 December 2026), fault 9, first point: with the owner key file gone the doctor said OK OWNER_KEY_ELSEWHERE
// "(a programmatic signer, or another host)". That is right for a copy that is only read, so the level stays OK; the line
// now also says that the owner commands cannot write from this copy. Build first (pnpm build).
import test from "node:test";
import assert from "node:assert/strict";
import { runBounded } from "./support/bounded-child.mjs";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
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

test("doctor on a copy without any owner key file says that the owner commands cannot write from it (still OK); with the key file here it does not", async (t) => {
  const dir = scratch(t, "irontrellis-doctor-nokey-");
  const own = join(dir, "own"), history = join(own, "h.jsonl");
  mkdirSync(own, { mode: 0o700 });
  ok(await run(["init", "--history", history]));
  ok(await run(["agent", "create", "bea", "--history", history]));
  ok(await run(["grant", "g1", "--to", "bea", "--actions", "pay", "--resources", "vendor:1", "--expires", "+1d", "--history", history]));
  const here = await doctor(history, ["--offline"]);
  assert.equal(here.find("OWNER_KEY_ELSEWHERE"), undefined);
  assert.doesNotMatch(here.stdout, /cannot write from this copy/);

  const copy = join(dir, "copy"), held = join(copy, "h.jsonl");
  mkdirSync(copy, { mode: 0o700 });
  cpSync(history, held); cpSync(`${history}.head`, `${held}.head`);
  const d = await doctor(held, ["--offline"]);
  t.diagnostic(`exit ${d.code}; ${d.line("OWNER_KEY_ELSEWHERE")}`);
  const found = d.find("OWNER_KEY_ELSEWHERE");
  assert.equal(found?.level, "OK", d.stdout);
  assert.match(found.message, /no key file here holds this key \(a programmatic signer, or another host\); the owner commands \(grant, revoke and the others\) cannot write from this copy/);
  assert.equal(d.code, 0, "a copy that is only read is no failure");
  // What the line promises.
  const before = readFileSync(held);
  const refused = await run(["revoke", "g1", "--history", held]);
  assert.notEqual(refused.code, 0, refused.stdout);
  assert.deepEqual(readFileSync(held), before, "nothing was written");
});
