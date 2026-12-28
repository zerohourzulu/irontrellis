// The account records a project folder and Node.js as device number and file number. A restart can give the same disk another
// device number. Each row makes a project with an account of its own, writes other numbers into the account record as a
// restart would leave them, and sends one tool call through the installed hook.
import assert from "node:assert/strict";
import { chmodSync, copyFileSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { macProjectSet } from "./support/mac-account.mjs";
import { spawnSync } from "./support/spawn-guard.mjs";

const ACCOUNTS = macProjectSet(), ROW = { skip: ACCOUNTS ? false : "needs a test account of its own (support/mac-account.mjs)" };
const BIN = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url));
const UNVERIFIED = /could not verify this project's hook configuration/;
const ALLOWED = /^IronTrellis · ALLOW: claude-code write-file on /;
const DISK = /on a disk with another device number than at installation, as after a restart or a disk change\. The call is refused\. .*run irontrellis-hook install again/;
const FREE = "987654321"; // no disk here has this device number

function project(t, captured) {
  const dir = ACCOUNTS.create("it-disk-number-"), p = ACCOUNTS.of(dir);
  t.after(() => rmSync(p.root, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }));
  const run = (args, input = "") => {
    const r = spawnSync(process.execPath, [BIN, ...p.args(args)], { cwd: dir, input, encoding: "utf8", env: p.env(process.env, args), timeout: 60_000 });
    assert.ifError(r.error);
    return r;
  };
  assert.equal(run(["init", "--agent", "claude-code", "--allow", "write-file"]).status, 0);
  p.approve("claude-code", { captured });
  const event = (name, more) => run(["claude-code", name], JSON.stringify({ session_id: "disk-1", transcript_path: join(dir, "t.jsonl"), cwd: dir, permission_mode: "default", hook_event_name: name, ...more }));
  assert.equal(event("SessionStart", { source: "startup" }).status, 0);
  const call = () => event("PreToolUse", { tool_name: "Write", tool_input: { file_path: join(dir, "notes.txt"), content: "x" }, tool_use_id: "t1" });
  const before = call();
  passes(before); // before anything is changed
  const record = join(p.home, "guard", "account.json");
  return { dir, root: p.root, call, change(edit) {
    const account = JSON.parse(readFileSync(record, "utf8"));
    for (const row of account.entries) edit(row, (identity, device = FREE) => device + ":" + identity.split(":")[1]);
    writeFileSync(record, JSON.stringify(account) + "\n");
  } };
}
const passes = (r) => { assert.equal(r.status, 0, r.stderr); assert.match(r.stderr, ALLOWED); };
const refused = (r, reason) => { assert.equal(r.status, 2); assert.match(r.stderr, reason); };
const everything = (row, other) => { row.project.identity = other(row.project.identity); row.runtimeIdentity = other(row.runtimeIdentity); };

test("the disk of the home folder, the project and Node.js has another device number after a restart: calls go on", ROW, (t) => {
  const p = project(t);
  if (lstatSync(process.execPath).dev !== lstatSync(p.dir).dev) return t.skip("Node.js is on another disk than the temporary folder");
  p.change(everything);
  passes(p.call());
});

test("only the project has another device number, and Node.js on the same disk has not: refused, and the reply names the cause", ROW, (t) => {
  const p = project(t);
  if (lstatSync(process.execPath).dev !== lstatSync(p.dir).dev) return t.skip("Node.js is on another disk than the temporary folder");
  p.change((row, other) => { row.project.identity = other(row.project.identity); });
  refused(p.call(), DISK);
});

test("only Node.js has another device number, and the project on the same disk has not: refused, and the reply names the cause", ROW, (t) => {
  const p = project(t);
  p.change((row, other) => { row.runtimeIdentity = other(row.runtimeIdentity); });
  refused(p.call(), DISK);
});

test("the recorded device number is still in use by another recorded path: refused, and the reply names the cause", ROW, (t) => {
  // Exact numbers above 0: macOS gives /dev a negative one, which the account record doesn't take.
  const elsewhere = ["/usr", "/System/Volumes/VM", "/System/Volumes/Preboot", "/dev", "/proc"].find((path) => { const st = lstatSync(path, { bigint: true, throwIfNoEntry: false }); return st?.isDirectory() && st.dev > 0n && st.dev !== lstatSync(process.execPath, { bigint: true }).dev; });
  const p = project(t, { CODEX_HOME: elsewhere });
  p.change((row, other) => { row.project.identity = other(row.project.identity, String(lstatSync(elsewhere, { bigint: true }).dev)); row.runtimeIdentity = other(row.runtimeIdentity); });
  refused(p.call(), DISK);
});

for (const renumbered of [false, true]) test("the project folder is replaced by another folder with the same files" + (renumbered ? " and the disk has another device number" : "") + ": refused", ROW, (t) => {
  const p = project(t), aside = join(p.root, "aside"), config = "irontrellis-hook.json", settings = join(".claude", "settings.json");
  renameSync(p.dir, aside);
  mkdirSync(join(p.dir, ".claude"), { recursive: true, mode: 0o700 });
  chmodSync(p.dir, 0o700);
  for (const name of [config, settings]) copyFileSync(join(aside, name), join(p.dir, name));
  if (renumbered) p.change(everything);
  refused(p.call(), UNVERIFIED);
});

for (const renumbered of [false, true]) test("the recorded Node.js is another file" + (renumbered ? " and the disk has another device number" : "") + ": refused", ROW, (t) => {
  const p = project(t);
  p.change((row, other) => {
    if (renumbered) everything(row, other);
    const [device, file] = row.runtimeIdentity.split(":");
    row.runtimeIdentity = device + ":" + (BigInt(file) + 1n);
  });
  refused(p.call(), UNVERIFIED);
});
