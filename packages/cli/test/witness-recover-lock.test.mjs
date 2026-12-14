// irontrellis witness recover-lock (WITNESS-STATE-FIX-DESIGN-02 section 4.3; Astra 20261213T001608Z): the checked recovery of
// the witness side file's lock, report-only by default. The CLI runs as a child process (bounded). Build first (`pnpm build`).
import test from "node:test";
import assert from "node:assert/strict";
import { runBounded } from "./support/bounded-child.mjs";
import { spawn } from "node:child_process";
import { setTimeout as sleep } from "node:timers/promises";
import { existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");
const POSIX = process.platform !== "win32";
const run = (args, env = {}) => runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1", ...env } }).then(({ code, stdout, stderr }) => ({ code, stdout, stderr }));
const json = async (args, env) => {
  const r = await run([...args, "--json"], env);
  let value;
  try { value = JSON.parse(r.stdout); } catch (error) { assert.fail(`not one JSON document (${error.message}):\n${r.stdout}\n${r.stderr}`); }
  return { ...r, value };
};
async function history(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-recover-lock-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const file = join(dir, "history.jsonl");
  const env = { IRONTRELLIS_HISTORY: file };
  const init = await run(["init", "--owner", "ops"], env);
  assert.equal(init.code, 0, init.stdout + init.stderr);
  return { dir, file, env, lock: file + ".witness.json.lock", temp: file + ".witness.json.tmp-0123456789abcdef0123456789abcdef" };
}
// Astra 20261213T013806Z section 1: only an ENDED lock and its own generation's files are removable; an empty (LEGACY) lock is
// report-only. Expectation change (named): the dry-run and removal cases used an empty lock; they now use an ENDED one (a writer
// killed inside its update), and the empty lock is shown as kept.
const LOCK_CHILD = resolve(here, "../../core/test/support/witness-lock-child.mjs");
const MODULE = new URL("../../core/src/witness-state.ts", import.meta.url).href;
/** POSIX: a writer killed inside its update leaves an ENDED lock; returns its generation's temporary name. */
async function endedLock(h) {
  const statePath = h.file + ".witness.json";
  const spec = { id: "dead", dir: h.dir, module: MODULE, statePath, lockPath: h.lock, edit: { kind: "pending", base: 1 }, hold: join(h.dir, "never") };
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", LOCK_CHILD, JSON.stringify(spec)], { stdio: "ignore" });
  const ended = new Promise((done) => cp.on("exit", done));
  const end = Date.now() + 15000;
  while (!existsSync(join(h.dir, "dead.inside"))) { if (Date.now() > end) throw new Error("the writer never got in"); await sleep(5); }
  cp.kill("SIGKILL");
  await ended;
  rmSync(join(h.dir, "dead.inside"));
  return statePath + ".tmp-" + JSON.parse(readFileSync(h.lock, "utf8")).generation;
}
const sideNames = (h) => readdirSync(h.dir).filter((name) => name.startsWith("history.jsonl.witness.json")).sort();

test("witness recover-lock: no history at the path is HISTORY_NOT_FOUND", async (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-recover-lock-none-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const r = await run(["witness", "recover-lock", "--json"], { IRONTRELLIS_HISTORY: join(dir, "missing.jsonl") });
  assert.notEqual(r.code, 0);
  assert.match(r.stdout + r.stderr, /HISTORY_NOT_FOUND/);
});

test("witness recover-lock without the confirmation reports and changes nothing (exit 0)", async (t) => {
  const h = await history(t);
  if (POSIX) h.temp = await endedLock(h); else writeFileSync(h.lock, "");
  writeFileSync(h.temp, "{}");
  const before = sideNames(h).map((name) => name + ":" + readFileSync(join(h.dir, name), "base64"));
  const r = await json(["witness", "recover-lock"], h.env);
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.equal(r.value.confirmed, false);
  assert.deepEqual(sideNames(h).map((name) => name + ":" + readFileSync(join(h.dir, name), "base64")), before, "nothing changed");
  const decisions = Object.fromEntries(r.value.items.map((item) => [item.name, item.decision]));
  const expected = POSIX ? "WOULD_REMOVE" : "KEPT";
  assert.equal(decisions["history.jsonl.witness.json.lock"], expected, JSON.stringify(r.value));
  assert.equal(decisions[h.temp.slice(h.dir.length + 1)], expected);
  const text = await run(["witness", "recover-lock"], h.env);
  assert.equal(text.code, 0);
  assert.match(text.stdout, /WITNESS LOCK REPORT/);
  if (POSIX) assert.match(text.stdout, /Nothing was changed\. Stop every IronTrellis process/);
  else assert.match(text.stdout, /Windows: this release has no checked removal/);
});

test("witness recover-lock --confirm-all-stopped removes an ended holder's lock and its temporary by the checked method (exit 0)", { skip: POSIX ? false : "no checked removal on Windows in this release" }, async (t) => {
  const h = await history(t);
  h.temp = await endedLock(h);
  writeFileSync(h.temp, "{}");
  const r = await json(["witness", "recover-lock", "--confirm-all-stopped"], h.env);
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.equal(r.value.confirmed, true);
  assert.deepEqual(r.value.items.map((item) => item.decision), ["REMOVED", "REMOVED"], JSON.stringify(r.value));
  assert.deepEqual(sideNames(h), [], "no lock, no temporary, no recovery claim left");
  const again = await json(["witness", "recover-lock"], h.env);
  assert.deepEqual(again.value.items, [], "nothing left to report");
});

test("witness recover-lock --confirm-all-stopped keeps a link at the lock's name and exits 1", async (t) => {
  const h = await history(t);
  try { symlinkSync(join(h.dir, "elsewhere"), h.lock); } catch (error) { t.skip("this account cannot create a symbolic link here (" + error.code + ")"); return; }
  const r = await json(["witness", "recover-lock", "--confirm-all-stopped"], h.env);
  assert.equal(r.code, 1, "a confirmed run that keeps something exits 1");
  const item = r.value.items.find((x) => x.name === "history.jsonl.witness.json.lock");
  assert.equal(item?.decision, "KEPT");
  assert.equal(item.kind, "NOT_REGULAR");
  assert.ok(lstatSync(h.lock).isSymbolicLink(), "the link is untouched");
});

test("witness recover-lock is listed in the help with the other remote-witness commands", async () => {
  const r = await run(["--help"]);
  assert.equal(r.code, 0);
  assert.match(r.stdout, /witness recover-lock/);
  const one = await run(["witness", "recover-lock", "--help"]);
  assert.equal(one.code, 0);
  assert.match(one.stdout, /--confirm-all-stopped/);
});

test("witness recover-lock --confirm-all-stopped keeps an empty (LEGACY) lock and says to remove it by hand once every writer has stopped (exit 1)", async (t) => {
  const h = await history(t);
  writeFileSync(h.lock, "");
  const r = await json(["witness", "recover-lock", "--confirm-all-stopped"], h.env);
  assert.equal(r.code, 1, r.stdout + r.stderr);
  const item = r.value.items.find((x) => x.name === "history.jsonl.witness.json.lock");
  assert.equal(item?.decision, "KEPT", JSON.stringify(r.value));
  if (POSIX) assert.match(item.reason, /remove it by hand/);
  assert.ok(existsSync(h.lock));
});

test("witness recover-lock on an incomplete set (more than 1000 names) removes nothing and exits 1, with or without the confirmation", { skip: POSIX ? false : "no checked removal on Windows in this release" }, async (t) => {
  const h = await history(t);
  const temp = await endedLock(h);
  writeFileSync(temp, "{}");
  for (let i = 0; i < 1001; i += 1) writeFileSync(h.file + ".witness.json.tmp-" + i + "-1", "");
  for (const args of [[], ["--confirm-all-stopped"]]) {
    const r = await json(["witness", "recover-lock", ...args], h.env);
    assert.equal(r.code, 1, "an incomplete recovery is not a success: " + r.stdout.slice(0, 400));
    assert.equal(r.value.truncated, true);
    assert.equal(r.value.items.filter((x) => x.decision === "REMOVED").length, 0);
  }
  assert.ok(existsSync(h.lock) && existsSync(temp), "nothing removed");
  const text = await run(["witness", "recover-lock", "--confirm-all-stopped"], h.env);
  assert.match(text.stdout, /incomplete/);
});
