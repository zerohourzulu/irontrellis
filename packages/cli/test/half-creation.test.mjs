// A creation that a full disk or a kill cut off (the next edition's check, SR-1): the command says what the file is and never advises
// accepting it, because the witness it was asked to bind may be missing. Any other history without its pin answers as before.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { runBounded } from "./support/bounded-child.mjs";
import { tracked } from "./support/tmp.mjs";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";

const BIN = resolve(fileURLToPath(new URL(".", import.meta.url)), "../bin/irontrellis.mjs");
const scratch = (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-half-creation-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  return dir;
};
const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" };
const run = (...args) => runBounded(process.execPath, [BIN, ...args], { env });
const refused = async (...args) => {
  const r = await run(...args, "--json");
  assert.equal(r.code, 1, r.stdout + r.stderr);
  return JSON.parse(r.stdout).error;
};
/** The first `count` records of `history` in a folder of their own, with the key files only, as a cut creation leaves them. */
const cut = (dir, history, count, name = "cut") => {
  const folder = join(dir, name + count), file = join(folder, "h.jsonl");
  mkdirSync(folder, { mode: 0o700 });
  writeFileSync(file, readFileSync(history, "utf8").split("\n").slice(0, count).join("\n") + "\n", { mode: 0o600 });
  for (const key of [".owner-key.json", ".owner-next-key.json"]) writeFileSync(file + key, readFileSync(history + key), { mode: 0o600 });
  return file;
};
const BEGINNING = /^The history holds only the first records of its creation: its creation was not finished, or the file was cut back to them\. No agent and no permission is in it\./;
const ADVISES_ACCEPTING = /accept-rollback|re-pin/;

test("a creation with a witness, cut after its first and second record: said as it is, never advised to accept, and init works again once it is moved aside", async (t) => {
  const w = await startFakeWitness({ name: "half-creation", seed: 95 });
  t.after(() => w.close());
  const dir = scratch(t), history = join(dir, "h.jsonl"), init = ["init", "--witness", w.url, "--verifier-key", w.verifierKey, "--no-require-on-open", "--reason", "test", "--history"];
  const made = await run(...init, history);
  assert.equal(made.code, 0, made.stdout + made.stderr);
  assert.deepEqual(readFileSync(history, "utf8").trimEnd().split("\n").map((line) => JSON.parse(line).event.type), ["DEPLOYMENT_INITIALIZED", "PRINCIPAL_CREATED", "WITNESSES_BOUND", "OVERRIDE_DISPOSITION_RECORDED"]);
  for (const [count, commands] of [
    [1, [["INVALID_HISTORY", "status"], ["INVALID_HISTORY", "agent", "create", "bea"]]],
    [2, [["ROLLBACK_DETECTED", "status"], ["ROLLBACK_DETECTED", "agent", "create", "bea"], ["REPIN_REFUSED", "repin"]]],
  ]) {
    const file = cut(dir, history, count);
    for (const [code, ...command] of commands) {
      const error = await refused(...command, "--history", file), what = `${command[0]} after ${count}`;
      assert.equal(error.code, code, what);
      assert.match(error.message, BEGINNING, what);
      assert.doesNotMatch(error.message + error.nextStep, ADVISES_ACCEPTING, what);
      assert.match(error.nextStep, /^Stop writers\..*If the history was ever used .*keep these files, verify your latest copy.*If its creation was cut off, preserve this history and its identified side files in a new private folder\. If you are unsure which files belong to it, leave the originals in place and choose a fresh path\./, what);
    }
    const verified = await run("verify", "--history", file);
    assert.match(verified.stdout, count === 1 ? /PIN_UNPINNED: genesis-only history without a pinned head: its creation was not finished/ : /PIN_MISSING: .*it holds only the first records of its creation/);
  }
  const file = join(dir, "cut2", "h.jsonl"), aside = join(dir, "cut2", "aside");
  mkdirSync(aside, { mode: 0o700 });
  for (const name of readdirSync(join(dir, "cut2")).filter((name) => name.startsWith("h.jsonl"))) renameSync(join(dir, "cut2", name), join(aside, name));
  const again = await run(...init, file);
  assert.equal(again.code, 0, again.stdout + again.stderr);
  assert.match(readFileSync(file, "utf8"), /"WITNESSES_BOUND"/);
});

test("every other history without its pin answers as before: the binding is there, the saved state is there, or an agent is", async (t) => {
  const w = await startFakeWitness({ name: "half-creation-2", seed: 96 });
  t.after(() => w.close());
  const dir = scratch(t), history = join(dir, "h.jsonl"), plain = join(dir, "plain.jsonl");
  assert.equal((await run("init", "--witness", w.url, "--verifier-key", w.verifierKey, "--history", history)).code, 0);
  assert.equal((await run("init", "--history", plain)).code, 0);
  rmSync(plain + ".head");
  for (const [what, file] of [["binding", cut(dir, history, 3)], ["saved state", plain]]) {
    const error = await refused("status", "--history", file);
    assert.deepEqual([error.code, error.context.reason, error.context.creationOnly], ["ROLLBACK_DETECTED", "PIN_MISSING", undefined], what);
    assert.match(error.message, /^The history has events after genesis but its pinned head file is missing/, what);
    assert.match(error.nextStep, /^Compare the history with your latest copy and with independent anchor or witness evidence\./, what);
  }
  const used = join(dir, "used.jsonl");
  assert.equal((await run("init", "--history", used)).code, 0);
  assert.equal((await run("agent", "create", "bea", "--history", used)).code, 0);
  const error = await refused("status", "--history", cut(dir, used, 3, "used"));
  assert.deepEqual([error.context.reason, error.context.creationOnly], ["PIN_MISSING", undefined], "an agent is in it");
});

test("an init whose own write is cut off says so and how to begin again", { skip: process.platform === "win32" && "the file-size limit of a POSIX shell cuts the write" }, async (t) => {
  const dir = scratch(t), history = join(dir, "h.jsonl");
  const r = await runBounded("/bin/sh", ["-c", 'ulimit -f 2; exec "$@"', "sh", process.execPath, BIN, "init", "--history", history], { env });
  const file = readFileSync(history, "utf8");
  assert.ok(file.length > 0 && !file.endsWith("\n"), "guard: the record is cut");
  assert.equal(r.code, 1, r.stdout + r.stderr);
  assert.match(r.stderr, /WRITE_UNCONFIRMED — The creation of this history did not finish\. No agent and no permission is in it\./);
  assert.match(r.stderr, /Next: Stop writers\. Free some space if the disk is full\. If the history file is there, preserve this history and its identified side files/);
  assert.ok(r.stderr.includes(`history: ${JSON.stringify(history)}`), r.stderr);
});
