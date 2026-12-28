// One long command must not keep the check busy past the host's own limit: some hosts let a call through then. Nothing here
// measures time: the rows assert the refusal, or count the looks.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { protection, validateConfig } from "../dist/index.js";
import { newResolveCache, physicalPathChecked } from "../dist/paths.js";
import { packageManagerHit } from "../dist/writing-programs.js";
import { boundCheckoutAccount } from "./support/mac-account.mjs";
import { homeEnv } from "./support/home-env.mjs";
// On Linux the test account's place can be bound only where the test seam allows it: without it these rows are skipped, not passed.
const NO_ACCOUNT = boundCheckoutAccount() === undefined && process.platform === "linux" ? "needs the place of a test account (support/mac-account.mjs)" : false;
const ROW = { skip: NO_ACCOUNT };

const TOO_MANY = "protected: the tool input names too many files and folders to look up (use a shorter command, or split it in parts), so IronTrellis cannot check all of what the call touches";
const REFUSED = { code: "UNCHECKABLE_INPUT", reason: TOO_MANY };
const many = (n, name) => Array.from({ length: n }, (_, i) => name(String(i).padStart(4, "0"))).join(" ");

function world(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "it-long-"))), project = join(root, "app");
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(project);
  for (let i = 0; i < 62; i += 1) mkdirSync(join(project, "f" + i));
  mkdirSync(join(project, "a.sessions"));
  const config = { ...validateConfig({ history: join(root, "state", "h.jsonl"), owner: "o", agentId: "claude-code", policy: { sideEffecting: [], readOnly: [] } }, join(project, "irontrellis-hook.json")), otherProjects: [] };
  const env = { ...homeEnv(join(root, "home")), CODEX_HOME: join(root, "codex-home"), PATH: join(root, "bin") };
  return { project, call: (input, tool = "Bash", cwd = project) => protection(config, tool, typeof input === "string" ? { command: input } : input, cwd, env) };
}
const FOLDERS = "cat " + Array.from({ length: 62 }, (_, i) => "f" + i).join(" ") + "\n";

test("names like a key file's times the folders of the command: past the limit the call is refused, and the refusal says what helps", ROW, (t) => {
  const w = world(t);
  assert.deepEqual(w.call(FOLDERS + "cat " + many(70, (i) => i + ".connector.json")), REFUSED);
  assert.deepEqual(w.call(FOLDERS + "cat " + many(70, (i) => i + ".sessions")), REFUSED);
  assert.equal(w.call(FOLDERS + "cat " + many(60, (i) => i + ".connector.json")), undefined);
});

test("ordinary commands stay as they were: 60 files in one folder, and a long command without such a name", ROW, (t) => {
  const w = world(t);
  assert.equal(w.call("cat " + Array.from({ length: 60 }, (_, i) => "a.sessions/" + String(i).padStart(2, "0")).join(" ")), undefined);
  assert.equal(w.call("cat pg.connector.json"), undefined);
  assert.equal(w.call(FOLDERS + "echo " + many(5000, (i) => i)), undefined);
});

test("the limit holds for the whole call: other spellings of a name count, the same name in another spelling of the command does not", ROW, (t) => {
  const w = world(t);
  assert.deepEqual(w.call(FOLDERS + "cat " + many(25, (i) => i + "''^\\x.connector.json")), REFUSED);
  assert.equal(w.call(FOLDERS + "cat 'x^' " + many(40, (i) => i + ".connector.json")), undefined);
  const list = Array.from({ length: 5 }, (_, k) => FOLDERS + "cat " + many(20, (i) => k + i + ".connector.json"));
  assert.deepEqual(w.call({ list }, "mcp__files__read"), REFUSED);
  assert.equal(w.call({ list: list.slice(0, 2) }, "mcp__files__read"), undefined);
});

test("many words and folders beside one such name: refused past the limit", ROW, (t) => {
  const w = world(t);
  assert.deepEqual(w.call(FOLDERS + "cat a.connector.json " + many(5000, (i) => i)), REFUSED);
  assert.equal(w.call(FOLDERS + "cat a.connector.json " + many(500, (i) => i)), undefined);
});

test("a key file behind more than 64 folders is still found", ROW, (t) => {
  const w = world(t), place = join(w.project, "zz");
  for (const f of ["g0", "g1", "g2", "zz"]) mkdirSync(join(w.project, f));
  for (const f of ["ledger.jsonl", "ledger.jsonl.connector.json"]) writeFileSync(join(place, f), "{}\n");
  assert.equal(w.call(FOLDERS + "cd g0 g1 g2 zz\ncat ledger.jsonl.connector.json")?.code, "PROTECTED_PATH");
});

test("many words in a folder with a very long path: refused past the limit", { skip: process.platform === "win32" ? "POSIX paths" : NO_ACCOUNT }, (t) => {
  const w = world(t), deep = join(w.project, ..."abc".split("").map((c) => c.repeat(240)));
  mkdirSync(deep, { recursive: true });
  assert.deepEqual(w.call("echo " + many(10_500, (i) => i + "^"), "Bash", deep), REFUSED);
  assert.equal(w.call("echo " + many(5000, (i) => i), "Bash", deep), undefined);
  assert.equal(w.call("echo " + many(10_500, (i) => i + "^")), undefined);
});

test("a package manager's subcommand is looked for once, however many places it can have", () => {
  const args = [...Array.from({ length: 2000 }, () => ["-a", "b", "-a", "i"]).flat(), "left-pad"];
  let reads = 0;
  const counted = (list) => new Proxy(list, { get: (target, key, self) => { if (typeof key === "string" && /^\d+$/.test(key)) reads += 1; return Reflect.get(target, key, self); } });
  assert.equal(packageManagerHit("npm", counted(args)), false);
  assert.ok(reads < 20 * args.length, "reads of " + args.length + " words: " + reads);
  assert.equal(packageManagerHit("npm", [...args, "irontrellis"]), true);
  assert.equal(packageManagerHit("npm", [...args, "-g"]), true);
  assert.equal(packageManagerHit("npm", ["-a", "b", "irontrellis", "-a", "i"]), false);
});

test("the way through a deep folder is walked once per call, with the same answers", { skip: process.platform === "win32" ? "POSIX paths" : false }, (t) => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "it-deep-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const base = join(root, ...Array.from({ length: 100 }, () => "d"));
  mkdirSync(join(base, "in"), { recursive: true });
  symlinkSync(join(root, "d"), join(base, "up")); symlinkSync("gone/far", join(base, "dangling")); symlinkSync("loop", join(base, "loop"));
  let looks = 0;
  class Counted extends Map { get(key) { looks += 1; return super.get(key); } }
  const cache = { ...newResolveCache(), lstats: new Counted() };
  const names = [...Array.from({ length: 200 }, (_, i) => "w" + i), "in", "in/x/y", "up/../x", "up/d/in", "dangling", "dangling/../x", "loop", "..", "../../q", ".", root + "/d", root + "/none/x"];
  for (const name of names) assert.equal(physicalPathChecked(name, base, undefined, cache), physicalPathChecked(name, base), name);
  assert.ok(looks < 2000, "looks for " + names.length + " names below 100 folders: " + looks);
});
