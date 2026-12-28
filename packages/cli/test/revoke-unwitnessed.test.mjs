// Client walk 2 (25 December 2026), fault 8: revoke while the bound witness cannot be reached printed only RECORDED. The
// revocation is recorded and queued for the witness, as before; a notice on standard error now says that the witness does
// not hold it yet. The witness is the core's in-test fake. Build first (pnpm build).
import test from "node:test";
import assert from "node:assert/strict";
import { runBounded } from "./support/bounded-child.mjs";
import { existsSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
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
const NOTICE = /^NOTICE: Witness confirmation is pending for (\d+) events?\. Run irontrellis witness sync and check the result\. Do not rely on witnesses alone to detect an older copy yet\.$/m;

test("revoke while the bound witness cannot be reached is recorded as before and says that confirmation is pending; with the witness answering it says nothing", async (t) => {
  const w = await startFakeWitness({ name: "revoke-notice" });
  t.after(() => w.close());
  const dir = scratch(t, "irontrellis-revoke-notice-");
  const own = join(dir, "own"), history = join(own, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  mkdirSync(own, { mode: 0o700 });
  ok(await run(["init", "--owner", "ops"], env));
  ok(await run(["witness", "add", w.url, "--verifier-key", w.verifierKey], env));
  ok(await run(["agent", "create", "bea"], env));
  for (const id of ["g1", "g2", "g3"]) ok(await run(["grant", id, "--to", "bea", "--actions", "pay", "--resources", "vendor:1", "--expires", "+1d"], env));

  const up = ok(await run(["revoke", "g1"], env));
  assert.match(up.stdout, /^RECORDED  revocation of g1$/m);
  assert.doesNotMatch(up.stderr, /NOTICE/);
  w.down = true;
  const down = ok(await run(["revoke", "g2"], env));
  assert.match(down.stdout, /^RECORDED  revocation of g2$/m);
  assert.equal(NOTICE.exec(down.stderr)?.[1], "1", down.stderr);
  const downJson = ok(await json(["revoke", "g3"], env));
  assert.deepEqual(Object.keys(downJson.value), ["recorded", "eventId", "head"], "standard output is the same document");
  assert.equal(NOTICE.exec(downJson.stderr)?.[1], "2", downJson.stderr);
  // What the notice promises: the witness does not hold them, and witness sync delivers them.
  const status = await json(["witness", "status"], env);
  assert.equal(status.value.unwitnessedEvents, 2, JSON.stringify(status.value).slice(0, 400));
  w.down = false;
  ok(await run(["witness", "sync"], env));
  assert.equal((await json(["witness", "status"], env)).value.unwitnessedEvents, 0);
});
