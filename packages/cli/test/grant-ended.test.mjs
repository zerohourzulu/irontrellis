// Client walk 2 (25 December 2026), fault 6: grant with an end time that has already passed was recorded without a word.
// The history's rules accept such a grant, so it is still recorded and the answer on standard output is unchanged; a notice
// on standard error says that it allows nothing. Build first (pnpm build).
import test from "node:test";
import assert from "node:assert/strict";
import { runBounded } from "./support/bounded-child.mjs";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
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
const NOTICE = /^NOTICE: --expires (\S+) has already passed: this permission is recorded, and it allows nothing/m;

test("grant and delegate with an end time already past are recorded as before and say so on standard error; an end time ahead says nothing", async (t) => {
  const dir = scratch(t, "irontrellis-grant-ended-");
  const history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await run(["init", "--owner", "ops"], env));
  ok(await run(["agent", "create", "bea"], env));
  ok(await run(["agent", "create", "alex"], env));
  const grant = (id, expires, more = []) => ["grant", id, "--to", "bea", "--actions", "pay", "--resources", "vendor:1", "--expires", expires, ...more];

  const ahead = ok(await run(grant("ahead", "+1d", ["--delegable", "1"]), env));
  assert.doesNotMatch(ahead.stderr, /NOTICE/);
  const past = ok(await run(grant("x1", "2025-01-31"), env));
  assert.match(past.stdout, /^RECORDED  grant x1$/m);
  assert.equal(NOTICE.exec(past.stderr)?.[1], "2025-01-31T00:00:00.000Z", past.stderr);
  const pastJson = ok(await json(grant("x2", "2025-01-31"), env));
  assert.deepEqual(Object.keys(pastJson.value), ["recorded", "eventId", "head"], "standard output is the same document");
  assert.equal(pastJson.value.recorded, "grant x2");
  assert.match(pastJson.stderr, NOTICE);
  const sub = ok(await run(["delegate", "sub", "--parent", "ahead", "--from", "bea", "--to", "alex", "--actions", "pay", "--resources", "vendor:1", "--expires", "2025-01-31"], env));
  assert.match(sub.stdout, /^RECORDED  delegation sub$/m);
  assert.match(sub.stderr, NOTICE);
  // What the notice promises: the ended grant allows nothing (a grant that is ahead does).
  ok(await run(["revoke", "ahead"], env));
  const answer = await json(["authorize", "--actor", "bea", "--action", "pay", "--resource", "vendor:1"], env);
  assert.equal(answer.code, 2);
  assert.match(answer.stdout, /"EXPIRED"/);
  assert.match(JSON.stringify(answer.value.evidence), /EXPIRED/);
  // A refused grant (unknown agent) says nothing about its end time: nothing was recorded.
  const refused = await run(["grant", "x3", "--to", "nobody", "--actions", "pay", "--resources", "vendor:1", "--expires", "2025-01-31"], env);
  assert.equal(refused.code, 1);
  assert.doesNotMatch(refused.stderr, /NOTICE/);
});
