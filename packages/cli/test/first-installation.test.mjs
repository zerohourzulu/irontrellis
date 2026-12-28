// What doctor and brief say to someone who has just installed IronTrellis: advice for a first installation, the history that their
// own init wrote, and a briefing without the release's list of defects. And what must hold beside it: any trace of an earlier
// installation keeps the advice to reinstall, a file that this account's init did not write names no history, and doctor's
// report on the project's own history holds every finding of the report without one. The doctor process gets a throwaway passwd
// home through a preload (support/doctor-record-home.mjs), so these are not unseamed rows. Build first (pnpm -r build).
import test from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSyncBounded } from "./support/bounded-child.mjs";
import { tracked } from "./support/tmp.mjs";

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)), HOOK = fileURLToPath(new URL("../../hooks/bin/irontrellis-hook.mjs", import.meta.url));
const PRELOAD = new URL("./support/doctor-record-home.mjs", import.meta.url).href;
const CHANGES = new URL("./support/file-changes-before-open.mjs", import.meta.url).href;
const only = { skip: process.platform === "win32" && "doctor reads no account record on this platform (accountPlatform)" };
const REINSTALL = "Upgrading means reinstalling. Preview irontrellis-hook install", FIRST = "Not installed yet. Preview irontrellis-hook install";

function place(t) {
  const root = tracked(realpathSync.native(mkdtempSync(join(tmpdir(), "it-first-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const home = join(root, "home"), project = join(root, "app");
  mkdirSync(home, { mode: 0o700 }); mkdirSync(project, { mode: 0o700 });
  let n = 0;
  const run = (program, args, { cwd = project, preload = [], ...extra } = {}) => {
    const env = { PATH: "/usr/bin:/bin", HOME: home, TMPDIR: root, NO_COLOR: "1", DOCTOR_RECORD_TEST_HOME: home, DOCTOR_RECORD_TEST_PROOF: join(root, "proof-" + ++n + ".json"), ...extra };
    return spawnSyncBounded(process.execPath, ["--import", PRELOAD, ...preload.flatMap((one) => ["--import", one]), program, ...args], { encoding: "utf8", cwd, env }, 60_000);
  };
  return { root, home, project, run,
    prepare: () => { const r = run(HOOK, ["init", "--agent", "claude-code", "--dir", project, "--allow", "write-file", "--expires", "+7d"]); assert.equal(r.status, 0, r.stdout + r.stderr); return JSON.parse(readFileSync(join(project, "irontrellis-hook.json"), "utf8")); },
    doctor: (args = [], extra) => { const r = run(BIN, ["doctor", "--offline", "--json", ...args], extra); return { ...r, ...JSON.parse(r.stdout) }; } };
}
const fixOf = (report, code) => report.findings.find((f) => f.code === code)?.fix;

test("nothing installed yet: doctor advises a first installation, with the same findings, levels and codes", only, (t) => {
  const f = place(t);
  const bare = f.doctor();
  assert.equal(bare.status, 3, bare.stdout); assert.ok(fixOf(bare, "HOOKS_ACCOUNT_MISSING").startsWith(FIRST), bare.stdout);
  assert.equal(bare.findings.find((x) => x.code === "HOOKS_ACCOUNT_MISSING").level, "WARN");
  const { history } = f.prepare();
  const prepared = f.doctor([history]);
  for (const code of ["HOOKS_ACCOUNT_MISSING", "HOOKS_CONFIG_UNBOUND", "HOOKS_NOT_INSTALLED"]) assert.ok(fixOf(prepared, code)?.startsWith(FIRST), code + ": " + fixOf(prepared, code));
  assert.doesNotMatch(prepared.stdout, /Upgrading means/);
});

test("any trace of an earlier installation, and settings that cannot be read, keep the advice to reinstall", only, (t) => {
  const traces = {
    "the guard folder": (f) => mkdirSync(join(f.home, ".irontrellis", "guard"), { recursive: true, mode: 0o700 }),
    "the plugin's pin": (f) => { mkdirSync(join(f.home, ".irontrellis"), { mode: 0o700 }); writeFileSync(join(f.home, ".irontrellis", "plugin-runtime"), "x\n"); },
    "an entry in the project's settings": (f) => { mkdirSync(join(f.project, ".claude")); writeFileSync(join(f.project, ".claude", "settings.json"), JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ type: "command", command: "irontrellis-hook claude-code PreToolUse" }] }] } })); },
    "an entry in the user's settings": (f) => { mkdirSync(join(f.home, ".cursor")); writeFileSync(join(f.home, ".cursor", "hooks.json"), JSON.stringify({ hooks: { preToolUse: [{ command: "/old/bin/irontrellis-hook.mjs cursor preToolUse" }] } })); },
    "the enabled plugin": (f) => { mkdirSync(join(f.home, ".claude")); writeFileSync(join(f.home, ".claude", "settings.json"), JSON.stringify({ enabledPlugins: { "irontrellis@irontrellis": true } })); },
    "settings that are no file": (f) => mkdirSync(join(f.home, ".codex", "hooks.json"), { recursive: true }),
  };
  for (const [name, leave] of Object.entries(traces)) {
    const f = place(t); leave(f);
    const report = f.doctor();
    assert.ok(fixOf(report, "HOOKS_ACCOUNT_MISSING").startsWith(REINSTALL), name + ": " + report.stdout);
    assert.doesNotMatch(report.stdout, /Not installed yet/, name);
  }
});

test("doctor in the project audits the history that this account's init wrote, says where it has it from, and leaves out no finding", only, (t) => {
  const f = place(t), { history } = f.prepare(), file = join(f.project, "irontrellis-hook.json");
  const own = f.doctor(), named = f.doctor([history]);
  assert.equal(own.status, 0, own.stdout); assert.equal(own.history, history); assert.equal(own.historyFrom, file); assert.equal(named.historyFrom, undefined);
  assert.deepEqual(own.findings, named.findings, "the same audit as with the history named");
  assert.ok(own.findings.some((x) => x.code === "HISTORY_VERIFIES" && x.level === "OK"));
  const text = f.run(BIN, ["doctor", "--offline"]);
  assert.ok(text.stdout.includes("No history was given: this is the one " + file + " names, and this account's init wrote that file."), text.stdout);
  // What is really wrong is still a FAIL, and now of the whole audit.
  const lines = readFileSync(history, "utf8"); writeFileSync(history, lines.slice(0, -20));
  const broken = f.doctor();
  assert.equal(broken.status, 1, broken.stdout); assert.ok(broken.findings.some((x) => x.level === "FAIL" && x.code === "HISTORY_UNREADABLE"), broken.stdout);
});

test("the project file changes while doctor works: the report speaks about one reading, whichever moment it is", only, (t) => {
  const f = place(t); f.prepare();
  const file = join(f.project, "irontrellis-hook.json"), text = readFileSync(file, "utf8"), other = JSON.stringify({ ...JSON.parse(text), history: join(f.root, "other.jsonl") }) + "\n";
  const against = ["HOOKS_PROJECT_ORIGIN_UNVERIFIED", "HOOKS_OTHER_HISTORY", "HOOKS_CONFIG_INVALID", "HOOKS_NOT_FOUND"];
  let at = 1, changed = true;
  for (; changed; at++) {
    assert.ok(at < 20, "doctor opens the file again and again");
    writeFileSync(file, text);
    const proof = join(f.root, "changed-" + at), report = f.doctor([], { preload: [CHANGES], FILE_CHANGES_NAME: file, FILE_CHANGES_AT: String(at), FILE_CHANGES_TEXT: other, FILE_CHANGES_PROOF: proof });
    changed = existsSync(proof);
    const codes = report.findings.map((x) => x.code), said = codes.filter((code) => against.includes(code));
    t.diagnostic(`changed before opening ${at}: ${changed}; history from the file: ${report.historyFrom !== undefined}; ${said.join(", ") || "nothing against the file"}`);
    if (report.historyFrom === undefined) { assert.equal(report.history, null, report.stdout); assert.ok(!codes.includes("HOOKS_INIT_RECEIPT_MATCH"), report.stdout); continue; }
    assert.ok(codes.includes("HOOKS_INIT_RECEIPT_MATCH"), report.stdout);
    assert.deepEqual(said, [], "opening " + at + ": the report says that this account's init wrote the file, and also something else about it");
  }
  assert.ok(at > 2, "SETUP: the file was opened at least once");
});

test("a project file that this account's init did not write, or that has changed since, names no history: doctor asks for it", only, (t) => {
  const f = place(t); f.prepare();
  const file = join(f.project, "irontrellis-hook.json"), text = readFileSync(file, "utf8");
  appendFileSync(file, "\n");
  const changed = f.doctor();
  assert.equal(changed.status, 3, changed.stdout); assert.equal(changed.history, null); assert.equal(changed.audit, "SKIPPED");
  assert.ok(changed.findings.some((x) => x.code === "HOOKS_PROJECT_ORIGIN_UNVERIFIED"));
  // The same bytes in another folder, as in a checkout.
  const other = join(f.root, "checkout"); mkdirSync(other, { mode: 0o700 }); writeFileSync(join(other, "irontrellis-hook.json"), text, { mode: 0o600 });
  const copied = f.doctor([], { cwd: other });
  assert.equal(copied.status, 3, copied.stdout); assert.equal(copied.history, null);
  assert.deepEqual(copied.findings.filter((x) => x.level === "FAIL").map((x) => x.code), ["HISTORY_REQUIRED"]);
});

test("the first briefing is about the history; --known-issues has the release's list, those to read first at its head", (t) => {
  const dir = tracked(mkdtempSync(join(tmpdir(), "it-first-brief-"))), history = join(dir, "h.jsonl");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: join(dir, "home"), IRONTRELLIS_HISTORY: history };
  const run = (...args) => { const r = spawnSyncBounded(process.execPath, [BIN, ...args], { encoding: "utf8", env }, 60_000); assert.equal(r.status, 0, r.stdout + r.stderr); return r.stdout; };
  run("init");
  const { release, entries } = JSON.parse(readFileSync(new URL("../known-issues.json", import.meta.url), "utf8"));
  const open = entries.filter((e) => e.status === "open" || e.status === "partly-resolved"), first = open.filter((e) => e.readFirst);
  assert.ok(first.length > 0 && first.length < open.length);
  const text = run("brief");
  assert.ok(text.includes("Known issues of IronTrellis " + release + ": irontrellis brief --known-issues"), text);
  assert.doesNotMatch(text, /to read first|as shipped/);
  assert.deepEqual(JSON.parse(run("brief", "--json")).knownIssues.readFirst.map((e) => e.id), entries.filter((e) => e.readFirst).map((e) => e.id), "--json keeps them");
  const list = run("brief", "--known-issues"), at = (e) => list.indexOf("  " + e.id + "  " + e.title);
  for (const e of open) assert.ok(at(e) > 0, "entry " + e.id);
  assert.ok(Math.max(...first.map(at)) < Math.min(...open.filter((e) => !e.readFirst).map(at)), "those to read first come first");
});
