// init --force puts the defaults in place of the owner's own rules: it says which, and keeps the old file beside the history.
// Every history here is made by init in a folder of its own; nothing is installed.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import fs, { chmodSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { Readable, Writable } from "node:stream";
import test from "node:test";
import { main } from "../dist/cli.js";
import { ADDED_READ_ONLY } from "../dist/protocols/claude-code.js";

const account = process.platform === "darwin" || process.platform === "linux";
const GENERAL = "If setup succeeds, --force will replace ";
const LOST = "Your own rules in this project were replaced by the defaults: ";

async function place(t, agent) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-own-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "app"), hist = join(root, "hist"), home = join(root, "home"), config = join(project, "irontrellis-hook.json");
  for (const dir of [project, hist, home]) mkdirSync(dir, { mode: 0o700 });
  const run = (...args) => command("init", "--agent", agent, "--dir", project, ...args);
  const command = async (...args) => {
    const out = [], err = [], stream = (chunks) => new Writable({ write(chunk, _encoding, done) { chunks.push(String(chunk)); done(); } });
    const code = await main(args, { stdin: Readable.from([]), stdout: stream(out), stderr: stream(err), cwd: root,
      env: { HOME: home, USERPROFILE: home, IRONTRELLIS_HOME: join(root, "state") } });
    return { code, stdout: out.join(""), stderr: err.join("") };
  };
  const old = join(hist, "old.jsonl"), first = await run("--history", old);
  assert.equal(first.code, 0, first.stderr);
  const change = (edit) => { const value = JSON.parse(readFileSync(config, "utf8")); edit(value); const text = JSON.stringify(value, null, 1) + "\n"; writeFileSync(config, text); return text; };
  return { project, command, config, hist, old, next: join(hist, "new.jsonl"), run, change, copies: () => readdirSync(hist).filter((name) => name.includes(".replaced-settings")).sort() };
}
const ownRules = (value) => {
  value.policy.unmapped = "deny";
  value.policy.readOnly = value.policy.readOnly.slice(1);
  Object.assign(value, { askFallback: "allow", failOpen: true, sessionTtlMs: 3_600_000, decisions: { ...value.decisions, onAllow: "allow" } });
};
const NAMES = "sessionTtlMs, askFallback, failOpen, decisions.onAllow, policy.readOnly, policy.unmapped";

for (const agent of ["claude-code", "codex", "cursor"]) test("init --force names the owner's own rules that it replaced and keeps the old file, private and byte for byte (" + agent + ")", async (t) => {
  const p = await place(t, agent), before = p.change(ownRules);
  const moved = await p.run("--history", p.next, "--force");
  assert.equal(moved.code, 0, moved.stderr);
  const copy = p.next + ".replaced-settings.json";
  assert.ok(moved.stderr.includes(LOST + NAMES + ". The old file is kept at " + copy + ". Copy only your rules from it, not the whole file: it names the old history."), moved.stderr);
  assert.ok(moved.stderr.indexOf(GENERAL) !== -1 && moved.stderr.indexOf(GENERAL) < moved.stderr.indexOf(LOST), "the general notice stays, before the write");
  assert.equal(moved.stderr.includes("refuses calls until you review and approve the new file"), account);
  assert.equal(readFileSync(copy, "utf8"), before);
  const read = await p.command("check", agent, "Read", "--input", JSON.stringify({ file_path: copy }), "--dir", p.project);
  assert.ok(read.code === 2 && read.stdout.includes("DENY"), "the agent may not touch the copy: " + read.stdout + read.stderr);
  if (process.platform !== "win32") assert.equal(statSync(copy).mode & 0o777, 0o600);
  assert.equal(JSON.parse(readFileSync(p.config, "utf8")).policy.unmapped, "ask", "--force still writes the defaults");
  // Again, in place, with --json: a new name; the first copy stays as it was.
  const second = p.change((value) => { value.policy.unmapped = "deny"; });
  const again = await p.run("--history", p.next, "--force", "--json");
  assert.equal(again.code, 0, again.stderr);
  assert.deepEqual(JSON.parse(again.stdout).replacedSettings, { settings: ["policy.unmapped"], copy: p.next + ".replaced-settings-2.json", otherHistory: false });
  assert.ok(again.stderr.includes(LOST + "policy.unmapped. "), again.stderr);
  assert.equal(again.stderr.includes("it names the old history"), false);
  assert.deepEqual([readFileSync(copy, "utf8"), readFileSync(p.next + ".replaced-settings-2.json", "utf8")], [before, second]);
});

test("init --force says nothing of own rules and keeps no copy where the file holds only defaults, of this release or of rc.4", async (t) => {
  const p = await place(t, "claude-code");
  for (const edit of [() => {}, (value) => {
    value.policy.readOnly = value.policy.readOnly.filter((tool) => !ADDED_READ_ONLY.includes(tool));
    value.policy.sideEffecting = value.policy.sideEffecting.filter((rule) => rule.tool !== "ReadMcpResourceTool");
  }]) {
    p.change(edit);
    const done = await p.run("--history", p.old, "--force");
    assert.equal(done.code, 0, done.stderr);
    assert.equal(done.stderr.includes(LOST), false, done.stderr);
    assert.ok(done.stderr.includes(GENERAL), done.stderr);
    assert.deepEqual(p.copies(), []);
  }
});

test("init --force over rc.4's tool lists with one own setting names that setting, and says that the lists change too", async (t) => {
  const p = await place(t, "claude-code");
  p.change((value) => {
    value.policy.readOnly = value.policy.readOnly.filter((tool) => !ADDED_READ_ONLY.includes(tool));
    value.policy.sideEffecting = value.policy.sideEffecting.filter((rule) => rule.tool !== "ReadMcpResourceTool");
    value.policy.unmapped = "deny";
  });
  const done = await p.run("--history", p.old, "--force");
  assert.equal(done.code, 0, done.stderr);
  assert.ok(done.stderr.includes(LOST + "policy.unmapped. "), done.stderr);
  assert.ok(done.stderr.includes("IronTrellis no longer asks before these tools and leaves them to Claude Code's own permissions: " + ADDED_READ_ONLY.join(", ") + "."), done.stderr);
});

test("init --force that fails after it replaced the settings says where the old file is", async (t) => {
  const p = await place(t, "claude-code"), before = p.change(ownRules), rename = fs.renameSync;
  // The new settings file is damaged as soon as it is in place, so init's own check of it fails.
  let damaged = 0;
  fs.renameSync = (from, to) => { rename(from, to); if (to === p.config) { damaged += 1; writeFileSync(to, "{"); } };
  syncBuiltinESMExports();
  const failed = await p.run("--history", p.old, "--force").finally(() => { fs.renameSync = rename; syncBuiltinESMExports(); });
  assert.equal(damaged, 1, "the settings file was replaced: " + failed.stderr);
  assert.notEqual(failed.code, 0);
  const copy = p.old + ".replaced-settings.json";
  assert.ok(failed.stderr.includes("init failed after it had replaced the settings file. The old file, with your own rules, is kept at " + copy + "."), failed.stderr);
  assert.equal(failed.stderr.includes(LOST), false);
  assert.equal(readFileSync(copy, "utf8"), before);
});

test("init --force keeps a file that is not valid JSON whole", async (t) => {
  const p = await place(t, "claude-code"), broken = readFileSync(p.config, "utf8").replace("{", "{,");
  writeFileSync(p.config, broken);
  const done = await p.run("--history", p.old, "--force");
  assert.equal(done.code, 0, done.stderr);
  assert.ok(done.stderr.includes(LOST + "the whole file (it is not valid JSON). "), done.stderr);
  assert.equal(readFileSync(p.old + ".replaced-settings.json", "utf8"), broken);
});

test("init --force changes nothing where the copy cannot be kept", { skip: process.platform === "win32" || process.getuid() === 0 ? "needs a folder that this account cannot write to" : false }, async (t) => {
  const p = await place(t, "claude-code"), before = p.change(ownRules), history = readFileSync(p.old, "utf8"), files = readdirSync(p.hist);
  chmodSync(p.hist, 0o500);
  const refused = await p.run("--history", p.old, "--force").finally(() => chmodSync(p.hist, 0o700));
  assert.notEqual(refused.code, 0);
  assert.ok(refused.stderr.includes("no copy of it could be kept in " + dirname(p.old) + " (permission was denied (EACCES)). The settings and the histories were not changed."), refused.stderr);
  assert.deepEqual([readFileSync(p.config, "utf8"), readFileSync(p.old, "utf8"), readdirSync(p.hist)], [before, history, files]);
});
