// The record of a history's disposition log names the log by its full path. A history whose folder was moved, restored in another
// place or copied brings that record along. The next override must say so and name the way out; a copy must never write into the
// log of the original. Real command, plain file operations. Build first (pnpm build).
import "../../../scripts/test-runner-only.mjs";
import assert from "node:assert/strict";
import { cpSync, existsSync, mkdirSync, lstatSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { spawnSyncBounded } from "./support/bounded-child.mjs";
import { isolateHome } from "./support/home-env.mjs";
isolateHome();

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const run = (args) => {
  const r = spawnSyncBounded(process.execPath, [BIN, ...args, "--json"], { encoding: "utf8", input: "", env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" } }, 60_000);
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, value: JSON.parse(r.stdout) };
};
const relaxed = (history, extra = []) => run(["verify", "--allow-unpinned", "--reason", "a look at this file", "--history", history, ...extra]);
const LOG = ".dispositions.jsonl", lines = (log) => readFileSync(log, "utf8").trim().split("\n").length;
/** A history in its own folder with one override behind it, so that its log is recorded. */
function recorded(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-moved-"))), folder = join(root, "a"), history = join(folder, "h.jsonl");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(folder, { mode: 0o700 });
  assert.equal(run(["init", "--history", history]).code, 0);
  assert.equal(relaxed(history).code, 0);
  assert.equal(lines(history + LOG), 2, "guard: an intent and its outcome");
  return { root, folder, history };
}
function refused(r, history, why) {
  assert.deepEqual([r.code, r.value.error?.code], [1, "DISPOSITION_LOG_UNAVAILABLE"], r.stdout);
  const text = r.value.error.message + " " + (r.value.error.detail ?? "");
  assert.match(text, why);
  assert.ok(text.includes("--disposition-log ") && text.includes(history + LOG), text);
  assert.match(r.value.error.nextStep, /moved or copied, name its log with --disposition-log <file>/);
}

test("a moved history: the refusal names the old log and --disposition-log, which puts it right for good", (t) => {
  const h = recorded(t), folder = join(h.root, "b"), history = join(folder, "h.jsonl");
  renameSync(h.folder, folder);
  refused(relaxed(history), history, /names a log in another folder.*the history was moved here, or restored in another place/);
  assert.equal(lines(history + LOG), 2, "nothing was written");
  assert.equal(relaxed(history, ["--disposition-log", history + LOG]).code, 0);
  assert.equal(relaxed(history).code, 0, "the record names the log of this place now");
  assert.equal(lines(history + LOG), 6);
});

test("only the files were moved and the old folder is still there: no new log appears in the old folder", (t) => {
  const h = recorded(t), folder = join(h.root, "b"), history = join(folder, "h.jsonl");
  mkdirSync(folder, { mode: 0o700 });
  for (const name of readdirSync(h.folder)) renameSync(join(h.folder, name), join(folder, name));
  refused(relaxed(history), history, /the history was moved here/);
  assert.equal(existsSync(h.history + LOG), false);
});

test("a copy beside a living original never writes into the original's log; the original goes on", (t) => {
  const h = recorded(t), folder = join(h.root, "copy"), history = join(folder, "h.jsonl");
  cpSync(h.folder, folder, { recursive: true });
  refused(relaxed(history), history, /where a history with the same id still lies: this file is a copy/);
  assert.deepEqual([lines(h.history + LOG), lines(history + LOG)], [2, 2]);
  assert.equal(relaxed(history, ["--disposition-log", history + LOG]).code, 0);
  assert.equal(relaxed(h.history).code, 0);
  assert.deepEqual([lines(h.history + LOG), lines(history + LOG)], [4, 4]);
});

test("contrast: a log chosen on purpose in another folder is used as before, also under the default name", (t) => {
  const h = recorded(t), folder = join(h.root, "logs"), own = join(folder, "own.jsonl"), sameName = join(folder, "h.jsonl" + LOG);
  mkdirSync(folder, { mode: 0o700 });
  for (const log of [own, sameName]) {
    assert.equal(relaxed(h.history, ["--disposition-log", log]).code, 0);
    assert.equal(relaxed(h.history).code, 0);
    assert.equal(lines(log), 4, log);
  }
});

test("the temporary file a killed command left does not stop a later command with the same process number; a link at the name still does", async (t) => {
  const { chooseOverrideLog } = await import("../dist/overrides.js");
  const root = realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-moved-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const attempt = (name, leave) => {
    const historyPath = join(root, name), record = historyPath + ".dispositions-binding.json", left = `${record}.${process.pid}.tmp`;
    leave(left);
    chooseOverrideLog({ historyPath, history: { historyId: "0x" + "ab".repeat(32) }, env: { IRONTRELLIS_HOME: join(root, "home") } }, "write").record();
    return { record, left };
  };
  const { record, left } = attempt("h.jsonl", (at) => writeFileSync(at, "half a rec", { mode: 0o600 }));
  assert.equal(JSON.parse(readFileSync(record, "utf8")).log, join(root, "h.jsonl" + LOG));
  assert.equal(readFileSync(left, "utf8"), "half a rec", "what was left is kept");
  assert.deepEqual(readdirSync(root).filter((name) => name.endsWith(".tmp")), [`h.jsonl.dispositions-binding.json.${process.pid}.tmp`]);
  if (process.platform === "win32") return; // a link needs a privilege there; test/mr483-premise-cli.test.mjs has that case
  assert.throws(() => attempt("linked.jsonl", (at) => symlinkSync(join(root, "nowhere"), at)), { code: "DISPOSITION_LOG_UNAVAILABLE" });
  assert.equal(lstatSync(join(root, "linked.jsonl.dispositions-binding.json"), { throwIfNoEntry: false }), undefined);
});
