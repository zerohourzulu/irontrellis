// Client walk 2 (25 December 2026), fault 1: irontrellis doctor took the verdict of its own tolerant open, so a history whose
// pinned head was deleted (alone, or after its last events were cut off) got OK HISTORY_VERIFIES "pin (MISSING)" and exit 0,
// while status and verify refuse the same file. The histories that have no pin by design answer as before. Build first (pnpm build).
import test from "node:test";
import assert from "node:assert/strict";
import { runBounded } from "./support/bounded-child.mjs";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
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
const { LEGACY, FORMAT_1, olderHistory } = await import("./older-formats.mjs");
const WINDOWS = process.platform === "win32";

test("doctor FAILs a history whose pinned head is gone, as status and verify do; a kept pin, a read-only copy, a legacy history and format 1 answer as before", async (t) => {
  const dir = scratch(t, "irontrellis-doctor-pin-");
  const own = join(dir, "own"), history = join(own, "h.jsonl");
  mkdirSync(own, { mode: 0o700 });
  ok(await run(["init", "--history", history]));
  ok(await run(["agent", "create", "bea", "--history", history]));
  ok(await run(["grant", "pay-2", "--to", "bea", "--actions", "pay", "--resources", "vendor:2", "--expires", "+1d", "--history", history]));
  ok(await run(["revoke", "pay-2", "--history", history]));
  const whole = await doctor(history, ["--offline"]);
  assert.equal(whole.code, 0, whole.stdout);
  assert.match(whole.find("HISTORY_VERIFIES").message, /pin \(MATCHES\)/);

  // The pin deleted from a copy; and the same after the last event (the revocation) was cut off.
  const lost = join(dir, "lost", "h.jsonl"), cut = join(dir, "cut", "h.jsonl");
  mkdirSync(join(dir, "lost")); mkdirSync(join(dir, "cut"));
  cpSync(history, lost);
  writeFileSync(cut, readFileSync(history, "utf8").trimEnd().split("\n").slice(0, -1).join("\n") + "\n", { mode: 0o600 });
  for (const [what, file] of [["the pin deleted", lost], ["the last event cut off and no pin", cut]]) {
    const status = await json(["status", "--history", file]);
    assert.equal(status.code, 1, what);
    assert.equal(status.value.error.code, "ROLLBACK_DETECTED", what);
    assert.equal(status.value.error.context.reason, "PIN_MISSING", what);
    assert.equal((await run(["verify", "--history", file])).code, 1, `verify fails: ${what}`);
    const d = await doctor(file, ["--offline"]);
    t.diagnostic(`${what}: exit ${d.code}; ${d.line("HISTORY_VERIFIES")}; ${d.line("HISTORY_VERIFY_FAILED")}`);
    assert.equal(d.find("HISTORY_VERIFIES"), undefined, `${what}: no OK for a file status refuses`);
    const failed = d.find("HISTORY_VERIFY_FAILED");
    assert.equal(failed?.level, "FAIL", what);
    assert.ok(failed.message.startsWith("PIN_MISSING: "), failed.message);
    assert.equal(d.code, 1, what);
    assert.equal(d.value.ok, false, what);
  }

  // Genuine cases. A copy an auditor holds: the history and its pin, no key, nothing writable.
  const copy = join(dir, "auditor"), held = join(copy, "h.jsonl");
  mkdirSync(copy);
  cpSync(history, held); cpSync(`${history}.head`, `${held}.head`);
  if (!WINDOWS) { chmodSync(held, 0o400); chmodSync(`${held}.head`, 0o400); chmodSync(copy, 0o500); }
  let auditor;
  try { auditor = await doctor(held, ["--offline"]); } finally { if (!WINDOWS) chmodSync(copy, 0o700); }
  t.diagnostic(`read-only copy with its pin: exit ${auditor.code}; ${auditor.line("HISTORY_VERIFIES")}`);
  assert.equal(auditor.code, 0, auditor.stdout);
  assert.match(auditor.find("HISTORY_VERIFIES").message, /pin \(MATCHES\)/);
  assert.deepEqual(readdirSync(copy).sort(), ["h.jsonl", "h.jsonl.head"], "the doctor wrote nothing beside it");
  // A legacy history has no pin by design (it predates pinning): never a missing pin.
  const legacy = await olderHistory(join(dir, "legacy.jsonl"), LEGACY);
  rmSync(`${legacy}.head`, { force: true });
  const l = await doctor(legacy, ["--offline"]);
  t.diagnostic(`legacy without a pin: exit ${l.code}; ${l.line("HISTORY_VERIFIES")}`);
  assert.equal(l.find("HISTORY_VERIFIES")?.level, "OK", l.stdout);
  assert.match(l.find("HISTORY_VERIFIES").message, /pin \(UNPINNED\)/);
  assert.equal(l.find("HISTORY_VERIFY_FAILED"), undefined);
  // Format 1 (read only): with the pin it was written with it verifies; without it the doctor now says what verify says.
  const one = await olderHistory(join(dir, "one.jsonl"), FORMAT_1);
  const pinned = await doctor(one, ["--offline"]);
  t.diagnostic(`format 1 as written: exit ${pinned.code}; ${pinned.line("HISTORY_VERIFIES")}`);
  assert.equal(pinned.find("HISTORY_VERIFIES")?.level, "OK", pinned.stdout);
  rmSync(`${one}.head`, { force: true });
  const bare = await doctor(one, ["--offline"]), verified = await run(["verify", "--history", one]);
  t.diagnostic(`format 1 without its pin: verify exit ${verified.code}; doctor exit ${bare.code}; ${bare.line("HISTORY_VERIFIES")}; ${bare.line("HISTORY_VERIFY_FAILED")}`);
  assert.equal(bare.find("HISTORY_VERIFIES") !== undefined, verified.code === 0, "the doctor's verdict on the pin is verify's");
});
