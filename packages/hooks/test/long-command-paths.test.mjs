// A long command is also tried as one path. macOS calls a path of 1,024 bytes too long, Linux one of 4,096: below a name that is not
// there it is missing, as in a shorter command. Below a folder that is there it stays unknown, and the call is refused.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, rmdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { protection, validateConfig } from "../dist/index.js";
import { boundCheckoutAccount } from "./support/mac-account.mjs";
import { homeEnv } from "./support/home-env.mjs";
// On Linux the test account's place can be bound only where the test seam allows it: without it these rows are skipped, not passed.
const NO_ACCOUNT = boundCheckoutAccount() === undefined && process.platform === "linux" ? "needs the place of a test account (support/mac-account.mjs)" : false;

const POSIX = { skip: process.platform === "win32" ? "POSIX path limits" : NO_ACCOUNT }, LIMIT = process.platform === "darwin" ? 1024 : 4096;
const files = (n) => Array.from({ length: n }, (_, i) => "src/part" + i + "/index.ts");
// Commands of 60 and 300 files, and one just below 4,096 characters: the longest that is tried as one path. On Linux only this one,
// behind a project path of more than 100 characters, passes the limit.
const COUNTS = [10, 60, 195, 300];
function world(t) {
  const top = realpathSync(mkdtempSync(join(tmpdir(), "it-paths-"))), root = join(top, "p".repeat(100)), project = join(root, "app");
  t.after(() => rmSync(top, { recursive: true, force: true }));
  for (const d of ["src", ".claude"]) mkdirSync(join(project, d), { recursive: true });
  mkdirSync(join(root, "state")); writeFileSync(join(root, "state", "h.jsonl"), "{}\n");
  for (const d of ["keys", "own"]) mkdirSync(join(project, d));
  for (const f of ["keys/l.jsonl", "keys/l.jsonl.connector.json", "own/pg.connector.json"]) writeFileSync(join(project, f), "{}\n");
  const config = { ...validateConfig({ history: join(root, "state", "h.jsonl"), owner: "o", agentId: "claude-code", policy: { sideEffecting: [], readOnly: [] } }, join(project, "irontrellis-hook.json")), otherProjects: [] };
  const env = { ...homeEnv(join(root, "home")), CODEX_HOME: join(root, "codex-home"), PATH: join(root, "bin") };
  return { project, call: (command) => protection(config, "Bash", { command }, project, env) };
}

test("git add with many files is not refused for its length", POSIX, (t) => {
  const w = world(t);
  for (const n of COUNTS) assert.equal(w.call("git add " + files(n).join(" ")), undefined, n + " files");
  const long = "git add " + files(195).join(" ");
  assert.ok(long.length <= 4096 && (w.project + "/" + long).length > 4096);
});

test("one guarded file among many is refused wherever it stands", POSIX, (t) => {
  const w = world(t);
  for (const guarded of ["../state/h.jsonl", ".claude/settings.json", ".mcp.json", "keys/l.jsonl.connector.json"]) {
    const short = w.call("git add " + guarded);
    assert.equal(short?.code, "PROTECTED_PATH", guarded);
    for (const n of COUNTS) for (const at of [0, n >> 1, n]) assert.deepEqual(w.call("git add " + files(n).toSpliced(at, 0, guarded).join(" ")), short, guarded + " at " + at + " of " + n);
  }
});

test("a step back after a missing name, or after one that the command creates, leads to the same file", POSIX, (t) => {
  const w = world(t);
  for (const [command, expected] of [["mkdir x && cat x/../../state/h.jsonl", "PROTECTED_PATH"], ["mkdir x && echo y > x/../.mcp.json", "PROTECTED_PATH"], ["cat x/y/../../../state/h.jsonl", "PROTECTED_PATH"], ["cat x/../own/../src/a", undefined]]) {
    assert.equal(w.call(command)?.code, expected, command);
    for (const n of COUNTS) for (const long of ["ls " + files(n).join(" ") + " && " + command, command + " && ls " + files(n).join(" ")]) assert.equal(w.call(long)?.code, expected, n + ": " + command);
  }
});

test("a client's own connector file at the end of a long command stays free", POSIX, (t) => {
  const w = world(t);
  for (const n of COUNTS) assert.equal(w.call("git add " + files(n).join(" ") + " own/pg.connector.json"), undefined, n + " files");
});

// Sixty words without a slash are, as one path, one name that is too long for any system.
const WORDS = Array.from({ length: 60 }, (_, i) => "word" + i), OPTIONS = Array.from({ length: 30 }, () => "--opt value");

test("a client's own connector file or sessions folder stays free after many words", POSIX, (t) => {
  const w = world(t);
  mkdirSync(join(w.project, "web.sessions")); writeFileSync(join(w.project, "pg.connector.json"), "{}\n");
  for (const own of ["pg.connector.json", "own/pg.connector.json", "x/new.connector.json", "web.sessions", "web.sessions/today.json"])
    for (const command of ["cat " + own, "cat " + WORDS.join(" ") + " " + own, "docker run " + OPTIONS.join(" ") + " " + own]) assert.equal(w.call(command), undefined, command);
});

test("a real connector key or sessions file among many words is refused wherever it stands", POSIX, (t) => {
  const w = world(t), session = "a".repeat(63) + "0.json", at = (...parts) => join(w.project, ...parts);
  for (const history of ["m.jsonl", "keys/l.jsonl"]) {
    for (const file of [history, history + ".connector.json"]) writeFileSync(at(file), "{}\n");
    mkdirSync(at(history + ".sessions"), { recursive: true }); writeFileSync(at(history + ".sessions", session), "{}\n");
  }
  for (const moved of ["moved.connector.json", "keys/moved.connector.json"]) writeFileSync(at(moved), JSON.stringify({ version: "irontrellis-hook-connector-key/1" }));
  for (const key of ["m.jsonl.connector.json", "keys/l.jsonl.connector.json", "moved.connector.json", "keys/moved.connector.json", "m.jsonl.sessions/" + session, "keys/l.jsonl.sessions/" + session, "m.jsonl.sessions", "keys/l.jsonl.sessions"]) {
    const short = w.call("cat " + key);
    assert.match(short?.reason ?? "", /connector key or the session keys/, key);
    for (const words of [WORDS, OPTIONS]) for (const n of [0, words.length >> 1, words.length]) assert.deepEqual(w.call("cat " + words.toSpliced(n, 0, key).join(" ")), short, key + " at " + n);
  }
});

test("a folder that stands right before the separator is a folder that the command goes to", POSIX, (t) => {
  const w = world(t);
  mkdirSync(join(w.project, "my keys", "in"), { recursive: true });
  for (const f of ["my keys/l.jsonl", "my keys/l.jsonl.connector.json"]) writeFileSync(join(w.project, f), "{}\n");
  for (const go of ["cd keys ;", "cd keys;", "cd keys&&", "(cd keys;", "cd 'my keys';", "cd 'my keys'; cd in; cd ..;", "cd " + join(w.project, "keys") + ";"]) assert.equal(w.call(go + " cat l.jsonl.connector.json")?.code, "PROTECTED_PATH", go);
  for (const go of ["cd own;", "cd own&&", "(cd own;", "cd keys/../own;"]) assert.equal(w.call(go + " cat pg.connector.json"), undefined, go);
});

test("a name of over 255 bytes that macOS accepts is looked at, and stays unknown when the path is too long", { skip: process.platform === "darwin" ? false : "only macOS counts a name's length in characters" }, (t) => {
  const w = world(t), start = process.cwd(), part = "ü".repeat(200), parts = [part, part, part], made = [];
  try {
    process.chdir(w.project);
    for (const name of parts) { mkdirSync(name); process.chdir(name); made.push(name); }
    assert.equal(w.call("cat " + parts.join("/") + "/x")?.code, "UNCHECKABLE_INPUT");
    writeFileSync(join(w.project, part, "l.jsonl"), "{}\n");
    assert.equal(w.call("cat " + part + "/l.jsonl.connector.json")?.code, "PROTECTED_PATH");
    assert.equal(w.call("cat " + part + "/l.connector.json"), undefined);
  } finally {
    rmSync(join(w.project, part, "l.jsonl"), { force: true });
    for (const name of made.toReversed()) { process.chdir(".."); rmdirSync(name); }
    process.chdir(start);
  }
});

test("a path past the system's limit below folders that are there is refused as before", POSIX, (t) => {
  const w = world(t), start = process.cwd(), part = "d".repeat(200), parts = Array.from({ length: Math.ceil(LIMIT / 201) - 1 }, () => part);
  const last = "e".repeat(LIMIT - 10 - parts.join("/").length), made = [];
  const deep = [...parts, last].join("/");
  try {
    process.chdir(w.project);
    for (const name of [...parts, last]) { mkdirSync(name); process.chdir(name); made.push(name); }
    assert.ok(deep.length < LIMIT && (w.project + "/" + deep).length > LIMIT);
    for (const command of ["cat " + deep + "/x", "cat " + deep]) assert.equal(w.call(command)?.code, "UNCHECKABLE_INPUT", command.length + " characters");
    assert.equal(w.call("cat " + parts.slice(0, 2).join("/") + "/x"), undefined);
  } finally {
    for (const name of made.toReversed()) { process.chdir(".."); rmdirSync(name); }
    process.chdir(start);
  }
});
