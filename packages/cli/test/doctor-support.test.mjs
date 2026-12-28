import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { homeEnv } from "../../core/test/helpers/home-env.mjs";
import { runBounded } from "./support/bounded-child.mjs";
import { supportHelp, supportIntent, supportNote } from "../dist/doctor-support.js";
import { HOOK_REPLY_CODES } from "../../hooks/dist/failure-text.js";

const marker = "sampleUser /project/local fingerprint-1234 tool-command";
const versions = { cli: "1.0.0-rc.5", hooks: "1.0.0-rc.5", node: "22.18.0" };
const choice = { phase: "tool", code: "SESSION_NOT_FOUND" };
const row = (level, code) => ({ level, code, area: marker, message: marker, fix: marker });
const report = { user: marker, history: marker, platform: "darwin", readNotes: [marker], asAgent: false,
  ok: false, summary: { ok: 1, warn: 2, fail: 1, detail: marker },
  findings: [row("WARN", "HOOKS_INSTALL_BUSY"), row("FAIL", marker), row("OK", "SIGNER_NOT_CHECKED"), row("WARN", "HOOKS_INSTALL_BUSY")] };

test("the support note constructs every field and groups repeated findings", () => {
  const note = supportNote(report, { ...choice, detail: marker }, { ...versions, extra: marker });
  assert.deepEqual(note, { schema: 1, platform: "macos", ...versions, refusal: choice,
    doctor: { scope: "history", offline: true, ok: false, summary: { ok: 1, warn: 2, fail: 1 },
      findings: [{ code: "HOOKS_INSTALL_BUSY", level: "WARN", count: 2 }, { code: "SIGNER_NOT_CHECKED", level: "OK", count: 1 }], otherByLevel: { ok: 0, warn: 0, fail: 1 } } });
  assert.deepEqual(supportNote({ ...report, findings: [...report.findings].reverse() }, choice, versions), note);
  const unknown = supportNote({ ...report, platform: marker }, choice, { cli: marker, hooks: marker, node: marker });
  assert.deepEqual([unknown.platform, unknown.cli, unknown.hooks, unknown.node], ["unknown", null, null, null]);
  for (const word of marker.split(" ")) assert.ok(!JSON.stringify(unknown).includes(word));
  assert.throws(() => supportNote(report, { ...choice, phase: marker }, versions), { code: "USAGE", message: "Invalid support selection" });
  assert.throws(() => supportNote(report, { ...choice, code: marker }, versions), { code: "USAGE", message: "Invalid support selection" });
  for (const fail of [-1, 0, 1.5, Number.MAX_SAFE_INTEGER + 1])
    assert.throws(() => supportNote({ ...report, summary: { ...report.summary, fail } }, choice, versions), { code: "FAILED", message: "Inconsistent doctor summary" });
  assert.throws(() => supportNote({ ...report, findings: [row(marker, "HOOKS_INSTALL_BUSY")] }, choice, versions), { code: "FAILED", message: "Invalid finding level" });
});

test("support accepts every code of a hook reply, names it in the help, and repeats nothing beside it", () => {
  const codes = [...HOOK_REPLY_CODES, "SESSION_FENCED", "SESSION_EXPIRED", "UNKNOWN"];
  for (const code of ["ACTION_NOT_ALLOWED", "RESOURCE_NOT_ALLOWED", "PROHIBITED", "UNMAPPED"]) assert.ok(codes.includes(code), code);
  const offered = supportHelp.slice(supportHelp.indexOf("  Choose --refusal from:") + 1).join(" ").trim().replace(/\.$/, "").split(/,\s+/);
  assert.deepEqual([...offered].sort(), [...codes].sort(), "the help offers the hook's codes, the two session codes and UNKNOWN");
  for (const line of supportHelp) assert.ok(line.length <= 104, line);
  const plain = JSON.stringify(supportNote(report, choice, versions));
  for (const code of codes) {
    const note = supportNote(report, { ...choice, code, detail: marker }, versions);
    assert.deepEqual(note.refusal, { phase: "tool", code });
    assert.equal(JSON.stringify(note), plain.replace('"code":"' + choice.code + '"', '"code":"' + code + '"'), code + ": only the code differs");
    for (const near of [code.toLowerCase(), code + " ", code + "; " + marker, code + "\n"])
      assert.throws(() => supportNote(report, { ...choice, code: near }, versions), { code: "USAGE", message: "Invalid support selection" });
  }
});

test("support distinguishes an unreadable history from missing hooks and counts unnamed findings by level", () => {
  const project = code => supportNote({ ...report, findings: [row("OK", marker), row("WARN", marker),
    row("WARN", marker), row("FAIL", code)] }, choice, versions).doctor;
  const unreadable = project("HISTORY_UNREADABLE");
  assert.deepEqual(unreadable.findings, [{ code: "HISTORY_UNREADABLE", level: "FAIL", count: 1 }]);
  assert.deepEqual(unreadable.otherByLevel, { ok: 1, warn: 2, fail: 0 });
  assert.equal(Object.hasOwn(unreadable, "otherCount"), false);
  assert.notDeepEqual(unreadable, project("HOOKS_LOAD_FAILED"));
  assert.deepEqual(project("HISTORY_REQUIRED").findings, []);
  for (const [level, codes] of [
    ["WARN", ["HOOKS_NOT_FOUND", "HOOKS_NOT_INSTALLED", "HOOKS_OTHER_HISTORY", "HOOKS_CONFIG_INVALID"]],
    ["FAIL", ["HOOKS_LOAD_FAILED", "HOOKS_LAUNCHER_UNSUPPORTED", "WITNESS_POLICY_MISSING"]],
  ]) for (const code of codes) {
    const ok = level === "WARN";
    const note = supportNote({ ...report, findings: [row(level, code)], ok,
      summary: { ok: 0, warn: Number(ok), fail: Number(!ok) } }, choice, versions);
    assert.equal(note.doctor.ok, ok);
    assert.deepEqual(note.doctor.findings, [{ code, level, count: 1 }]);
    assert.deepEqual(note.doctor.otherByLevel, { ok: 0, warn: 0, fail: 0 });
    assert.notDeepEqual(note.doctor.findings, unreadable.findings);
    for (const word of marker.split(" ")) assert.ok(!JSON.stringify(note).includes(word));
  }
});

test("support names a stale configuration and counts the separate origin warning once", () => {
  const findings = [row("WARN", "HOOKS_CONFIG_STALE"), row("WARN", "HOOKS_PROJECT_ORIGIN_UNVERIFIED")];
  const summary = { ok: 0, warn: 2, fail: 0 };
  const note = supportNote({ ...report, ok: true, findings, summary }, choice, versions);
  assert.deepEqual(note.doctor, { scope: "history", offline: true, ok: true, summary,
    findings: [{ code: "HOOKS_CONFIG_STALE", level: "WARN", count: 1 }],
    otherByLevel: { ok: 0, warn: 1, fail: 0 } });
  for (const word of marker.split(" ")) assert.ok(!JSON.stringify(note).includes(word));
});

test("offline support preserves health even when no finding has level FAIL", () => {
  for (const ok of [true, false]) {
    const finding = row("WARN", ok ? "OTHER" : "HOOKS_FAIL_OPEN");
    const note = supportNote({ ...report, ok, findings: [finding], summary: { ok: 0, warn: 1, fail: 0 } }, choice, { ...versions, hooks: null });
    assert.equal(note.doctor.ok, ok);
    assert.equal(note.hooks, null);
    assert.deepEqual(note.doctor.otherByLevel, { ok: 0, warn: ok ? 1 : 0, fail: 0 });
  }
});

test("support intent respects option boundaries", () => {
  assert.equal(supportIntent(["--", "--support"]), false);
  assert.equal(supportIntent(["--history=--support"]), false);
  assert.equal(supportIntent(["--history", "--", "--support"]), true);
  assert.equal(supportIntent(["--offline", "--", "--support"]), false);
  for (const arg of ["--support", "--support=false", "--no-support", "--support=invalid"])
    assert.equal(supportIntent(["--offline", arg]), true);
});

test("the built command keeps support local and ordinary doctor separate", async t => {
  const cwd = mkdtempSync(join(tmpdir(), "support-note-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const history = join(cwd, "sampleUser fingerprint-1234 tool-command");
  const env = { ...homeEnv(cwd), PATH: process.env.PATH, SystemRoot: process.env.SystemRoot,
    IRONTRELLIS_HISTORY: history, IRONTRELLIS_HOME: join(cwd, "state"), NO_COLOR: "1" };
  const bin = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
  const run = (...args) => runBounded(process.execPath, [bin, "doctor", ...args], { cwd, env }, { signal: t.signal });
  const help = await run("--help");
  assert.equal(help.code, 0);
  assert.match(help.stdout, /--offline --support --phase PHASE --refusal CODE/);
  const flags = ["--offline", "--support", "--phase", "tool", "--refusal", choice.code];
  const result = await run(history, ...flags);
  assert.equal(result.code, 1);
  assert.equal(result.stderr, "");
  const note = JSON.parse(result.stdout);
  assert.deepEqual(note.refusal, choice);
  assert.ok(note.doctor.findings.some(r => r.code === "HISTORY_NOT_FOUND" && r.level === "FAIL"));
  for (const text of [cwd, "sampleUser", "fingerprint-1234", "tool-command"]) assert.ok(!result.stdout.includes(text));
  const denied = await run(history, ...flags.slice(0, -1), "ACTION_NOT_ALLOWED");
  assert.deepEqual([denied.code, denied.stderr], [1, ""]);
  assert.deepEqual(JSON.parse(denied.stdout), { ...note, refusal: { phase: "tool", code: "ACTION_NOT_ALLOWED" } });
  for (const args of [flags, ["", ...flags], [history, ...flags.slice(1)], [history, ...flags, "--json"],
    [history, ...flags.slice(0, -1), marker], [history, ...flags, "--unknown=" + marker], [history, ...flags, "--no-support"]]) {
    const bad = await run(...args);
    assert.equal(bad.code, 2);
    assert.equal(bad.stdout, "");
    assert.equal(bad.stderr, "Use doctor HISTORY --offline --support --phase PHASE --refusal CODE. See doctor --help.\n");
  }
  assert.deepEqual(readdirSync(cwd), []);
  const ordinary = await run(history, "--offline", "--json");
  assert.equal(ordinary.code, result.code);
  const full = JSON.parse(ordinary.stdout);
  assert.equal(full.history, history);
  assert.equal(full.ok, note.doctor.ok);
  assert.deepEqual(full.summary, note.doctor.summary);
  if (!full.findings.some(f => f.code === "HOOKS_LOAD_OK")) assert.equal(note.hooks, null);
  const initialized = await runBounded(process.execPath, [bin, "init", "--history", history], { cwd, env }, { signal: t.signal });
  assert.equal(initialized.code, 0);
  const completed = await run("--history", history, "--offline", "--support=true", "--phase=start", "--refusal=UNKNOWN");
  const original = await run(history, "--offline", "--json");
  assert.equal(completed.stderr, "");
  assert.equal(completed.code, original.code);
  const current = JSON.parse(completed.stdout), comparison = JSON.parse(original.stdout);
  assert.equal(current.doctor.ok, comparison.ok);
  assert.deepEqual(current.doctor.summary, comparison.summary);
  assert.deepEqual(current.refusal, { phase: "start", code: "UNKNOWN" });
  assert.ok(!completed.stdout.includes("sampleUser"));
  assert.ok(!completed.stdout.includes("fingerprint-1234"));
  assert.ok(!completed.stdout.includes("tool-command"));
});
