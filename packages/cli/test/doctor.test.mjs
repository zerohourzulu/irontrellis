// Block 4 phase B: `irontrellis doctor`, through the built CLI. Every finding code, each at the level the plan gives
// it, with the fix; read-only (no file changes, no signature asked of an agent, no command signer started); exit 0
// without a FAIL, 1 with one, 2 on a usage error; --as-agent (and a REAL second OS user when this runs as root).
// The Vault findings are in custody-vault.test.mjs. Build first (pnpm -r build).
import test from "node:test";
import assert from "node:assert/strict";
import { runBounded } from "./support/bounded-child.mjs";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { commandSignerScript, fakeKey, haveOpenSsh, scratchDir, sshKeygen, startFakeAgent, startSshAgent } from "../../core/test/helpers/ssh-agent.mjs";
import { outsideProfileScratch } from "../../core/test/helpers/outside-profile.mjs";
import { homeEnv } from "../../core/test/helpers/home-env.mjs";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/doctor.js")), "build the package first: pnpm build");
const core = await import("@ramex-labs/irontrellis");
const { LEGACY, olderHistory } = await import("./older-formats.mjs");
const { sizeFindings, platformFindings, witnessStateFindings, SUCCESSOR_EVENTS, codexPinFindings, CODEX_SYSTEM_REQUIREMENTS } = await import("../dist/doctor.js");
const skipNoSsh = haveOpenSsh ? {} : { skip: "OpenSSH is not installed" };
const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
// MR-418, MR-436 (W-CLI): doctor's own switch for POSIX modes is process.platform (doctor.ts platformFindings, looseMode,
// HISTORY_DIR_LOOSE, WITNESS_POLICY_WRITABLE). On Windows the mode arms below assert what doctor does there instead.
const WINDOWS = process.platform === "win32";
// As core does (core/test/custody.test.mjs): on Windows a #! script is not a program; the Windows arm names node.exe with the
// script as its argument, the documented Windows form.
const WIN_SKIP_SCRIPTPROG = process.platform === "win32" && "runs a #! script as the signer program; on Windows the program must be an executable";

/**
 * MR-457: a per-test folder outside every profile, removed afterwards: under C:\Users\Public (every account can write it there,
 * usually). MR-460 (itrunner): a standard user is refused there (EPERM) on the test machine, so the shared helper also tries
 * %ProgramData%\it-test-<user> and a harness-made folder, asserting the premise (outside the profile, no link).
 */
const publicScratch = (t) => outsideProfileScratch(t, "itdoc-mr457-");
/** The CLI in a child process (never blocking this one: fake agents and witnesses run here). */
// MR-475 item 3: bound to the test (killed with its process group past 120 s; the wait then rejects naming the command).
const cli = (args, env = {}, options = {}) => runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", ...env }, ...options })
  .then(({ code, stdout, stderr }) => {
    let value;
    try { value = JSON.parse(stdout); } catch { value = undefined; }
    return { code, stdout, stderr, value };
  });
const ok = (r, what = "expected exit 0") => { assert.equal(r.code, 0, `${what}\n${r.stdout}\n${r.stderr}`); return r; };
const doctor = async (history, extra = [], env = {}, options = {}) => {
  const r = await cli(["doctor", history, "--json", ...extra], env, options);
  assert.ok(r.value !== undefined, `doctor printed no JSON:\n${r.stdout}\n${r.stderr}`);
  return { ...r, findings: r.value.findings, codes: r.value.findings.map((f) => `${f.level} ${f.code}`), find: (code) => r.value.findings.find((f) => f.code === code) };
};
/** `level code` must be among the findings; returns the finding. */
const has = (d, level, code) => {
  const hit = d.findings.find((f) => f.code === code && f.level === level);
  assert.ok(hit !== undefined, `expected ${level} ${code}; got:\n${d.codes.join("\n")}`);
  if (level !== "OK") assert.ok(typeof hit.fix === "string" && hit.fix.length > 10, `${code} has a fix`);
  return hit;
};
/** Every file under `dir`: size and mtime (doctor must change none, and create none). */
const snapshot = (dir) => {
  const out = {};
  const walk = (d) => { for (const name of readdirSync(d)) { const p = join(d, name); const st = statSync(p); if (st.isDirectory()) walk(p); else if (!st.isSocket()) out[p] = `${st.size}:${st.mtimeMs}`; } };
  walk(dir);
  return out;
};

// ---------------------------------------------------------------- pure checks

test("doctor units: history size against the successor guideline and the hard limit; platform notes (win32 mode checks off, root); the witness state", () => {
  const f1 = core.TRELLIS_FORMAT, limit = core.HISTORY_FILE_LIMITS[f1];
  assert.deepEqual(sizeFindings(10_000, 12, f1).map((f) => `${f.level} ${f.code}`), ["OK HISTORY_SIZE"]);
  assert.deepEqual(sizeFindings(10_000, SUCCESSOR_EVENTS, f1).map((f) => `${f.level} ${f.code}`), ["WARN HISTORY_SUCCESSOR_ADVISED"]);
  assert.deepEqual(sizeFindings(501 * 1024 * 1024, 10, f1).map((f) => `${f.level} ${f.code}`), ["WARN HISTORY_SUCCESSOR_ADVISED"]);
  const near = sizeFindings(Math.ceil(limit * 0.95), 10, f1);
  assert.deepEqual(near.map((f) => `${f.level} ${f.code}`), ["FAIL HISTORY_NEAR_FILE_LIMIT"]);
  assert.match(near[0].fix, /successor/);
  assert.deepEqual(sizeFindings(40 * 1024 * 1024, 10, core.LEGACY_FORMAT).map((f) => f.code), ["HISTORY_SUCCESSOR_ADVISED"], "legacy: half of its 64 MiB limit");
  const win = platformFindings("win32", undefined);
  assert.deepEqual(win.map((f) => `${f.level} ${f.code}`), ["WARN PLATFORM_WIN32_MODES_OFF"]);
  assert.match(win[0].message, /0600 mode and owner-uid checks .* are off/);
  assert.match(win[0].fix, /icacls/);
  assert.deepEqual(platformFindings("linux", 1000).map((f) => f.code), ["PLATFORM_POSIX"]);
  assert.deepEqual(platformFindings("darwin", 0).map((f) => `${f.level} ${f.code}`), ["OK PLATFORM_POSIX", "WARN RUNNING_AS_ROOT"]);
  const quiet = { rotationIncomplete: false, unwitnessedEvents: 0, witnesses: [{ url: "https://w.example", bound: true, registered: true }] };
  assert.deepEqual(witnessStateFindings(quiet), []);
  const loud = witnessStateFindings({
    alarm: { code: "ROLLBACK_DETECTED", message: "the witness holds a later head" }, rejected: { url: "https://w.example", code: "UNAUTHORIZED", message: "bad token" },
    rotationPending: { position: 9 }, rotationIncomplete: true, unwitnessedEvents: 3,
    witnesses: [{ url: "http://w.example:8080", bound: true, registered: false }, { url: "http://127.0.0.1:9", bound: true, registered: true }, { url: "http://x.example", bound: false, registered: false }],
  });
  assert.deepEqual(loud.map((f) => `${f.level} ${f.code}`), ["FAIL WITNESS_ALARM", "FAIL WITNESS_REJECTED", "WARN ROTATION_PENDING", "WARN ROTATION_INCOMPLETE", "WARN UNWITNESSED_EVENTS", "WARN WITNESS_INSECURE_HTTP", "WARN WITNESS_UNREGISTERED"]);
  for (const f of loud) assert.ok(f.fix.length > 5, f.code);
});

// ---------------------------------------------------------------- key files on the host

test("doctor on a default history (key files): custody, readable key material, no witness, no hooks; read-only; --as-agent makes readable key material a FAIL (exit 1); usage errors exit 2", async (t) => {
  const dir = scratchDir(t, "itdoc-");
  const history = join(dir, "h.jsonl");
  ok(await cli(["init", "--history", history]));
  const init = await cli(["init", "--history", join(dir, "h2.jsonl")]);
  assert.match(init.stdout, /irontrellis doctor .*h2\.jsonl/, "init points at doctor");
  const before = snapshot(dir);
  const d = await doctor(history);
  assert.equal(d.code, 0, d.stdout);
  assert.deepEqual(snapshot(dir), before, "doctor wrote nothing");
  // Windows arm (MR-436): no POSIX modes there; doctor says so, and the ACL is the operator's (PLATFORMS.md section 3).
  if (WINDOWS) assert.match(has(d, "WARN", "PLATFORM_WIN32_MODES_OFF").fix, /icacls/); else has(d, "OK", "PLATFORM_POSIX");
  if (isRoot) has(d, "WARN", "RUNNING_AS_ROOT");
  has(d, "OK", "HISTORY_SIZE");
  has(d, "OK", "HISTORY_VERIFIES");
  has(d, "WARN", "OWNER_KEY_FILE_ON_HOST");
  has(d, "WARN", "NEXT_KEY_ON_HOST");
  assert.match(has(d, "WARN", "KEY_MATERIAL_READABLE").fix, /another OS user.*CUSTODY\.md §8/);
  has(d, "OK", "WITNESS_POLICY_NOT_SET");
  has(d, "WARN", "NO_WITNESS");
  has(d, "WARN", "HOOKS_NOT_FOUND");
  assert.equal(d.value.ok, true);
  assert.deepEqual(d.value.summary, { ok: d.findings.filter((f) => f.level === "OK").length, warn: d.findings.filter((f) => f.level === "WARN").length, fail: 0 });
  // Human output: levels, codes and fixes.
  const human = await cli(["doctor", "--history", history]);
  assert.equal(human.code, 0);
  assert.match(human.stdout, /WARN {2}OWNER_KEY_FILE_ON_HOST/);
  assert.match(human.stdout, /fix: /);
  assert.match(human.stdout, /\d+ OK · \d+ WARN · 0 FAIL/);
  assert.equal((await cli(["doctor"], { IRONTRELLIS_HISTORY: history })).code, 0, "IRONTRELLIS_HISTORY names it too");
  // As the agent's user: the same readable key material is a FAIL.
  const agentView = await doctor(history, ["--as-agent"]);
  assert.equal(agentView.code, 1);
  assert.equal(agentView.value.asAgent, true);
  has(agentView, "FAIL", "KEY_MATERIAL_READABLE");
  // A key file readable by others: a FAIL of its own (and the loader refuses it: custody says unreadable).
  chmodSync(`${history}.owner-key.json`, 0o644);
  const loose = await doctor(history);
  if (WINDOWS) {
    // Windows arm: the mode bits are not checked there, so a 0644 key file is neither a mode FAIL nor refused for it.
    assert.equal(loose.code, 0, loose.stdout); assert.equal(loose.find("KEY_FILE_MODE"), undefined); assert.equal(loose.find("KEY_FILE_UNREADABLE"), undefined);
  } else {
    assert.equal(loose.code, 1);
    has(loose, "FAIL", "KEY_FILE_MODE");
    has(loose, "WARN", "KEY_FILE_UNREADABLE");
  }
  chmodSync(`${history}.owner-key.json`, 0o600);
  // No commitment: commit-next-key was never run on this one.
  const bare = join(dir, "bare.jsonl");
  ok(await cli(["init", "--history", bare, "--no-next-key", "--reason", "test: bare history without a next key"]));
  has(await doctor(bare), "WARN", "NO_NEXT_KEY_COMMITMENT");
  // Usage errors: 2.
  assert.equal((await cli(["doctor", history, "extra"])).code, 2);
  assert.equal((await cli(["doctor", history, "--history", history])).code, 2);
  const unnamed = await cli(["doctor", ""], { IRONTRELLIS_HISTORY: "" }); assert.match(unnamed.stderr, /^error: HISTORY_REQUIRED /); assert.equal(unnamed.code, 2);
  assert.equal((await cli(["doctor", history, "--no-such-flag"])).code, 2);
  const help = await cli(["doctor", "--help"]);
  assert.match(help.stdout, /--as-agent/);
  assert.match((await cli(["--help"])).stdout, /doctor/);
});

test("doctor FAILs: no history, an unreadable history, a history that does not verify; legacy histories have no custody; after a rotation the retired key file is reported", async (t) => {
  const dir = scratchDir(t, "itdoc-");
  const missing = await doctor(join(dir, "none.jsonl"));
  assert.equal(missing.code, 1);
  has(missing, "FAIL", "HISTORY_NOT_FOUND");
  writeFileSync(join(dir, "garbage.jsonl"), "this is not a history\n");
  const garbage = await doctor(join(dir, "garbage.jsonl"));
  assert.equal(garbage.code, 1);
  has(garbage, "FAIL", "HISTORY_UNREADABLE");
  // A pin whose attestation was tampered with.
  const history = join(dir, "h.jsonl");
  ok(await cli(["init", "--history", history]));
  ok(await cli(["agent", "create", "bea", "--history", history]));
  const pin = JSON.parse(readFileSync(`${history}.head`, "utf8"));
  pin.attestation.signature = `0x${"00".repeat(64)}`;
  writeFileSync(`${history}.head`, JSON.stringify(pin), { mode: 0o600 });
  const bad = await doctor(history);
  assert.equal(bad.code, 1);
  assert.match(has(bad, "FAIL", "HISTORY_VERIFY_FAILED").message, /PIN_ATTESTATION/);
  // Legacy.
  const legacy = await olderHistory(join(dir, "legacy.jsonl"), LEGACY);
  const l = await doctor(legacy);
  has(l, "WARN", "LEGACY_FORMAT");
  assert.ok(!l.findings.some((f) => f.area === "custody" && f.code !== "LEGACY_FORMAT"));
  // A rotation with the next key file: the retired key's file stays on the host.
  const r = join(dir, "r.jsonl");
  ok(await cli(["init", "--history", r]));
  ok(await cli(["owner", "rotate-key", "--history", r]));
  const rotated = await doctor(r);
  has(rotated, "WARN", "RETIRED_KEY_FILE");
  assert.match(has(rotated, "WARN", "KEY_MATERIAL_READABLE").message, /retired/);
});

test("a history in a folder this user may not enter: doctor says it cannot be read and how to give access, status and verify say so too; a path without a history stays not found", { skip: isRoot || WINDOWS ? "folder modes do not stop root or Windows" : false }, async (t) => {
  const dir = scratchDir(t, "itdoc-"), closed = join(dir, "closed"), history = join(closed, "h.jsonl");
  mkdirSync(closed);
  ok(await cli(["init", "--history", history]));
  chmodSync(closed, 0o000);
  try {
    const d = await doctor(history, ["--as-agent"]);
    assert.equal(d.code, 1);
    const found = has(d, "FAIL", "HISTORY_UNREADABLE");
    assert.match(found.message, /EACCES/);
    assert.match(found.fix, /shared group/);
    assert.equal(d.find("HISTORY_NOT_FOUND"), undefined, "never the advice to create one");
    for (const command of ["status", "verify"]) {
      const r = await cli([command, "--history", history, "--json"]);
      assert.equal(r.code, 1, command);
      assert.equal(r.value.error.code, "READ_UNAVAILABLE", command);
      assert.match(r.value.error.outcome, /^Nothing /, command);
    }
  } finally { chmodSync(closed, 0o700); }
  assert.equal((await cli(["status", "--history", join(closed, "none.jsonl"), "--json"])).value.error.code, "HISTORY_NOT_FOUND");
});

test("doctor FAILs a history whose pinned head is missing or carries no owner attestation, as verify does", async (t) => {
  const dir = scratchDir(t, "itdoc-"), history = join(dir, "h.jsonl"), head = `${history}.head`;
  ok(await cli(["init", "--history", history]));
  ok(await cli(["agent", "create", "bea", "--history", history]));
  has(await doctor(history), "OK", "HISTORY_VERIFIES");
  const { attestation: _attestation, ...unattested } = JSON.parse(readFileSync(head, "utf8"));
  for (const [arrange, code] of [[() => rmSync(head), "PIN_MISSING"], [() => writeFileSync(head, JSON.stringify(unattested), { mode: 0o600 }), "PIN_ATTESTATION_MISSING"]]) {
    arrange();
    const d = await doctor(history);
    assert.equal(d.code, 1, code);
    assert.ok(has(d, "FAIL", "HISTORY_VERIFY_FAILED").message.startsWith(`${code}: `), d.codes.join("\n"));
    assert.equal(d.find("HISTORY_VERIFIES"), undefined);
    assert.equal((await cli(["verify", "--history", history])).code, 1, "verify fails the same file");
  }
});

// ---------------------------------------------------------------- hooks and the witness policy

test("doctor and the hooks: config not found, invalid, for another history, not installed, installed; the protect list covers the signer paths, and a retired reference's signer is a gap; the witness policy variable", async (t) => {
  const dir = scratchDir(t, "itdoc-");
  const project = join(dir, "project");
  mkdirSync(project);
  const history = join(dir, "h.jsonl");
  const pair = core.generateKeyPair("ed25519", "owner:1");
  const program = commandSignerScript(dir, pair.privateKey, "ok");
  ok(await cli(["init", "--history", history, "--signer", "command", "--public-key", pair.credential, "--signer-command", JSON.stringify([process.execPath, program]), "--no-next-key", "--reason", "test: command-signer history without a next key"]));
  const config = join(project, "irontrellis-hook.json");
  const hooks = (extra = {}) => doctor(history, ["--offline"], extra, { cwd: project });
  has(await hooks(), "WARN", "HOOKS_NOT_FOUND");
  writeFileSync(config, "{ not json");
  has(await hooks(), "WARN", "HOOKS_CONFIG_INVALID");
  writeFileSync(config, JSON.stringify({ version: "irontrellis-hook-config/1", history: join(dir, "other.jsonl") }));
  has(await hooks(), "WARN", "HOOKS_OTHER_HISTORY");
  writeFileSync(config, JSON.stringify({ version: "irontrellis-hook-config/1", history: "../h.jsonl" }));
  const notInstalled = await hooks();
  // The remedy names the command as it runs: the agent is a positional argument (there is no --protocol flag).
  const remedy = JSON.stringify(has(notInstalled, "WARN", "HOOKS_NOT_INSTALLED"));
  assert.match(remedy, WINDOWS ? /irontrellis-hook install <agent> --dir '<project>' --dry-run/ : /irontrellis-hook install <agent> --scope project --dir <project>/);
  assert.doesNotMatch(remedy, /--protocol/);
  assert.match(has(notInstalled, "OK", "HOOKS_PROTECT_COVERS").message, new RegExp(program.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  mkdirSync(join(project, ".claude"));
  writeFileSync(join(project, ".claude", "settings.json"), JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ type: "command", command: "irontrellis-hook pre-tool-use" }] }] } }));
  assert.match(has(await hooks(), "OK", WINDOWS ? "HOOKS_INSTALLED" : "HOOKS_SETTINGS_PRESENT").message, /Claude Code/);
  // askFallback "allow" is a WARN (where the host cannot ask, every referred call runs with no one asked); the default is silent.
  assert.equal((await hooks()).stdout.includes("HOOKS_ASK_FALLBACK_ALLOW"), false, "no askFallback: no warning");
  writeFileSync(config, JSON.stringify({ version: "irontrellis-hook-config/1", history: "../h.jsonl", askFallback: "allow" }));
  assert.match(has(await hooks(), "WARN", "HOOKS_ASK_FALLBACK_ALLOW").message, /askFallback "allow": where the host cannot ask .* runs with no one asked/);
  writeFileSync(config, JSON.stringify({ version: "irontrellis-hook-config/1", history: "../h.jsonl", askFallback: "deny" }));
  assert.equal((await hooks()).stdout.includes("HOOKS_ASK_FALLBACK_ALLOW"), false, "askFallback deny: no warning");
  // MR-478 (named for Astra): a policy an older init wrote leaves Claude Code's PowerShell and Monitor unmapped (referred to the
  // user, never checked): a WARN naming them. A policy that maps each, or a "*" rule, is silent; without a protocol, silent.
  const rule = (tool) => ({ tool, action: "run-shell", resource: "repo:${project}" });
  const withPolicy = (protocol, sideEffecting) => writeFileSync(config, JSON.stringify({ version: "irontrellis-hook-config/1", history: "../h.jsonl", ...(protocol ? { protocol } : {}), policy: { sideEffecting, readOnly: [], unmapped: "ask" } }));
  withPolicy("claude-code", [rule("Bash")]);
  assert.match(has(await hooks(), "WARN", "HOOKS_POLICY_SHELL_UNMAPPED").message, /its policy does not cover the shell tools PowerShell, Monitor \(an older irontrellis-hook init wrote it\): a command run through them is referred to you, never checked by IronTrellis$/);
  withPolicy("codex", [rule("Bash")]);
  assert.match(has(await hooks(), "WARN", "HOOKS_POLICY_SHELL_UNMAPPED").message, /does not cover the shell tools shell, local_shell, exec_command, container\.exec /);
  withPolicy("claude-code", [rule("Bash"), rule("PowerShell"), rule("Monitor")]);
  assert.equal((await hooks()).stdout.includes("HOOKS_POLICY_SHELL_UNMAPPED"), false, "every shell tool mapped: no warning");
  withPolicy("claude-code", [rule("*")]);
  assert.equal((await hooks()).stdout.includes("HOOKS_POLICY_SHELL_UNMAPPED"), false, "a * rule covers them: no warning");
  withPolicy(undefined, [rule("Bash")]);
  assert.equal((await hooks()).stdout.includes("HOOKS_POLICY_SHELL_UNMAPPED"), false, "no protocol: doctor cannot tell, so no warning");
  // MR-480 item 4: as the hook maps a tool: the FIRST matching rule's action must be run-shell, and a read-only match is not checked.
  withPolicy("claude-code", [rule("Bash"), { tool: "PowerShell", action: "write-file", resource: "repo:${project}" }, rule("PowerShell"), rule("Monitor")]);
  assert.match(has(await hooks(), "WARN", "HOOKS_POLICY_SHELL_UNMAPPED").message, /does not cover the shell tool PowerShell \(/, "a first matching rule with another action");
  writeFileSync(config, JSON.stringify({ version: "irontrellis-hook-config/1", history: "../h.jsonl", protocol: "claude-code", policy: { sideEffecting: [rule("Bash"), rule("PowerShell"), rule("Monitor")], readOnly: ["Monitor"], unmapped: "ask" } }));
  assert.match(has(await hooks(), "WARN", "HOOKS_POLICY_SHELL_UNMAPPED").message, /does not cover the shell tool Monitor \(/, "a read-only match is not checked");
  writeFileSync(config, JSON.stringify({ version: "irontrellis-hook-config/1", history: "../h.jsonl", askFallback: "deny" }));
  writeFileSync(config, JSON.stringify({ version: "irontrellis-hook-config/1", history: "../h.jsonl" }));
  // post5-13 (live check B of the Codex route): Codex hooks installed, but a Codex config turns hooks off; the project's wins.
  mkdirSync(join(project, ".codex"));
  writeFileSync(join(project, ".codex", "hooks.json"), JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ type: "command", command: "irontrellis-hook codex PreToolUse" }] }] } }));
  const codexHome = join(dir, "codex-home"); mkdirSync(codexHome);
  writeFileSync(join(codexHome, "config.toml"), "[features]\nhooks = false\n");
  assert.match(has(await hooks({ CODEX_HOME: codexHome }), "WARN", "HOOKS_DISABLED").message, /config\.toml sets \[features\] hooks = false: Codex runs no hooks/);
  writeFileSync(join(project, ".codex", "config.toml"), "[features]\nhooks = true\n");
  assert.equal((await hooks({ CODEX_HOME: codexHome })).stdout.includes("HOOKS_DISABLED"), false, "the project's config turns them back on");
  // MR-481 (the sweep, doctor.ts:357): a Codex config that cannot be read is not passed over (4206473b: skipped, so the user's
  // hooks = false was reported or the project's unknown state read as on): doctor cannot tell, a WARN naming the file.
  rmSync(join(project, ".codex", "config.toml")); mkdirSync(join(project, ".codex", "config.toml"));
  const unknownSwitch = await hooks({ CODEX_HOME: codexHome });
  assert.match(has(unknownSwitch, "WARN", "HOOKS_SWITCH_UNKNOWN").message, /config\.toml could not be loaded \([^)]+\): doctor cannot tell whether Codex runs hooks/);
  assert.equal(unknownSwitch.stdout.includes("HOOKS_DISABLED"), false, "the later file cannot be read: no claim either way");
  rmSync(join(project, ".codex"), { recursive: true });
  // The two Claude Code routes (hooks/src/route.ts): that entry is not the one install writes, so it is flagged; the plugin
  // route counts as installed; the plugin and the exact hook entries together are flagged as installed twice.
  has(await hooks(), "WARN", "HOOKS_ENTRY_UNRECOGNIZED");
  const userHome = join(dir, "home");
  mkdirSync(join(userHome, ".claude"), { recursive: true });
  writeFileSync(join(userHome, ".claude", "settings.json"), JSON.stringify({ enabledPlugins: { "irontrellis@irontrellis": true } }));
  // install's form: this node and the hooks package's launcher, by absolute path (the old bare command is not recognized).
  const launcher = realpathSync(fileURLToPath(new URL("../../hooks/bin/irontrellis-hook.mjs", import.meta.url)));
  const hooksPackage = await import(new URL("../../hooks/dist/index.js", import.meta.url).href);
  const doctorModule = await import(new URL("../dist/doctor.js", import.meta.url).href);
  assert.equal(doctorModule.HOOK_WRAPPER, hooksPackage.HOOK_WRAPPER, "doctor's copy of the hook wrapper is the hooks package's");
  // MR-440 item 3: the entries install writes, as install builds them (hooks claude-code.ts): the /bin/sh form on POSIX, the exec
  // form on Windows (MR-439 item 4), PreToolUse with "onFailure": "block" on both. doctor counts all four, so it says installed twice.
  const installed = WINDOWS ? hooksPackage.claudeCode.install("", [process.execPath, launcher]) : hooksPackage.claudeCode.install(hooksPackage.hookEntryProgram(process.execPath, launcher));
  assert.equal(installed.content.hooks.PreToolUse[0].hooks[0].onFailure, "block", "install's PreToolUse entry blocks on failure");
  const settingsPath = join(project, ".claude", "settings.json"), original = readFileSync(settingsPath, "utf8");
  // On macOS and Linux this release's install writes account entries; the /bin/sh form above is what earlier releases wrote.
  const { plannedClaudeSettings } = await import("./support/account-entry.mjs");
  writeFileSync(settingsPath, WINDOWS ? JSON.stringify({ hooks: installed.content.hooks }) : plannedClaudeSettings({ home: doctorModule.accountProfile(), project, history, node: process.execPath, launcher }));
  const twice = await hooks(homeEnv(userHome));
  // MR-436 (W-CLI) Windows arm, replaced by F-C (MR-439 item 4): on Windows install writes the exec form, and doctor takes it
  // only for a .exe node and a launcher inside the account's own profile, with no link or UNC path (doctor.ts hookPathRefusal,
  // the product's own switch); a checkout outside the profile is flagged with its code instead.
  const refused = WINDOWS ? doctorModule.hookInterpreterRefusal(process.execPath) ?? doctorModule.hookPathRefusal(launcher) : undefined;
  if (refused !== undefined) {
    assert.match(has(twice, "WARN", "HOOKS_ENTRY_UNRECOGNIZED").message, new RegExp(`\\(${refused.code}: `), "win32: flagged with the path's own code");
    assert.equal(twice.stdout.includes("HOOKS_INSTALLED_TWICE"), false, "win32: an entry doctor refuses is not counted as the hook route");
  } else {
    has(twice, "WARN", "HOOKS_INSTALLED_TWICE");
    assert.equal(twice.stdout.includes("HOOKS_ENTRY_UNRECOGNIZED"), false, "install's exact entries are recognized, PreToolUse's onFailure included");
  }
  const bare = (event, timeout) => [{ hooks: [{ type: "command", command: `irontrellis-hook claude-code ${event}`, timeout }] }];
  writeFileSync(settingsPath, JSON.stringify({ hooks: { SessionStart: bare("SessionStart", 30), PreToolUse: bare("PreToolUse", 30), Stop: bare("Stop", 30), SessionEnd: bare("SessionEnd", 10) } }));
  assert.equal((await hooks(homeEnv(userHome))).stdout.includes("HOOKS_INSTALLED_TWICE"), false, "the old bare command is not the hook route");
  has(await hooks(homeEnv(userHome)), "WARN", "HOOKS_ENTRY_UNRECOGNIZED");
  const configHome = join(dir, "claude-config"); mkdirSync(configHome);
  writeFileSync(join(configHome, "settings.json"), JSON.stringify({ enabledPlugins: { "irontrellis@irontrellis": true } }));
  writeFileSync(settingsPath, "{}");
  // The plugin alone is no installation on Windows (known issue 63): doctor says so and points to the direct hook. Elsewhere it counts as present.
  const pluginAlone = (out, message) => {
    if (!WINDOWS) return assert.match(has(out, "OK", "HOOKS_SETTINGS_PRESENT").message, /the IronTrellis plugin/, message);
    assert.match(has(out, "WARN", "HOOKS_NOT_INSTALLED").message, /^The Claude Code plugin is unsupported on Windows\./, message);
    assert.equal(out.stdout.includes("HOOKS_INSTALLED"), false, "win32: the plugin alone is never reported as installed");
  };
  pluginAlone(await hooks({ CLAUDE_CONFIG_DIR: configHome }), "CLAUDE_CONFIG_DIR holds the user's settings");
  writeFileSync(settingsPath, "{}");
  pluginAlone(await hooks(homeEnv(userHome)), "the user's own settings");
  writeFileSync(settingsPath, original);
  // --hook-config and IRONTRELLIS_HOOK_CONFIG name it from anywhere.
  has(await doctor(history, ["--offline", "--hook-config", config]), "OK", WINDOWS ? "HOOKS_INSTALLED" : "HOOKS_SETTINGS_PRESENT");
  has(await doctor(history, ["--offline"], { IRONTRELLIS_HOOK_CONFIG: config }), "OK", WINDOWS ? "HOOKS_INSTALLED" : "HOOKS_SETTINGS_PRESENT");
  // A retired key reference: the hooks derive its signer too (a retired key still signs head statements a witness accepts).
  const oldProgram = join(dir, "old-kms-sign.mjs");
  writeFileSync(`${history}.owner-key.owner-0.retired.json`, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: "owner:0", scheme: "ed25519", publicKey: core.generateKeyPair("ed25519", "x").credential, signer: { kind: "command", argv: [oldProgram] } }), { mode: 0o600 });
  const gap = await hooks();
  assert.match(has(gap, "OK", "HOOKS_PROTECT_COVERS").message, /old-kms-sign/);
  // The out-of-band witness policy: not set (above), relative, missing (FAIL), writable by others, fine.
  has(await hooks({ IRONTRELLIS_WITNESS_POLICY: "policy.json" }), "WARN", "WITNESS_POLICY_RELATIVE");
  const missingPolicy = await hooks({ IRONTRELLIS_WITNESS_POLICY: join(dir, "missing-policy.json") });
  assert.equal(missingPolicy.code, 1);
  has(missingPolicy, "FAIL", "WITNESS_POLICY_MISSING");
  const policy = join(dir, "irontrellis-witness-policy.json");
  writeFileSync(policy, JSON.stringify({ quorum: 1 }), { mode: 0o666 });
  chmodSync(policy, 0o666);
  const writable = await hooks({ IRONTRELLIS_WITNESS_POLICY: policy });
  // Windows arm (doctor.ts: the group/other mode check is off on win32; the ACL decides): the policy is not flagged for its mode.
  if (WINDOWS) { has(writable, "OK", "WITNESS_POLICY"); assert.equal(writable.find("WITNESS_POLICY_WRITABLE"), undefined); } else has(writable, "WARN", "WITNESS_POLICY_WRITABLE");
  chmodSync(policy, 0o644);
  has(await hooks({ IRONTRELLIS_WITNESS_POLICY: policy }), "OK", "WITNESS_POLICY");
  has(await doctor(history, ["--offline", "--as-agent"], { IRONTRELLIS_WITNESS_POLICY: policy }, { cwd: project }), "FAIL", "WITNESS_POLICY_WRITABLE");
});

// ---------------------------------------------------------------- signers: never asked to sign

test("doctor with the owner key in an ssh-agent only LISTS identities: reachable, key not listed, unreachable, no socket, --offline, --as-agent; a loose reference is refused", skipNoSsh, async (t) => {
  const dir = scratchDir(t, "itdoc-");
  const one = fakeKey(core.generateKeyPair, "owner:1"), two = fakeKey(core.generateKeyPair, "owner:2");
  const agent = await startFakeAgent(t, dir, { keys: [one, two] });
  const history = join(dir, "h.jsonl");
  const env = { SSH_AUTH_SOCK: agent.socket };
  ok(await cli(["init", "--history", history, "--signer", "ssh-agent", "--public-key", one.pair.credential, "--next-public-key", two.pair.credential], env));
  const signed = agent.requests.length;
  assert.ok(signed > 0, "init signed through the agent");
  const before = snapshot(dir);
  const d = await doctor(history, [], env);
  assert.equal(d.code, 0, d.stdout);
  assert.equal(agent.requests.length, signed, "doctor asked the agent for no signature");
  assert.deepEqual(snapshot(dir), before);
  has(d, "OK", "OWNER_KEY_REFERENCE");
  has(d, "OK", "NEXT_KEY_OFF_HOST");
  has(d, "OK", "NO_KEY_MATERIAL_ON_HOST");
  assert.match(has(d, "OK", "SIGNER_REACHABLE").message, /lists the key \(only listed; nothing was signed\)/);
  // As the agent's user with the owner's agent socket (review block 4, H2): a FAIL, from the reference and from the environment.
  const agentView = await doctor(history, ["--as-agent"], env);
  assert.equal(agentView.code, 1);
  has(agentView, "FAIL", "SIGNER_USABLE_BY_THIS_USER");
  has(agentView, "FAIL", "SSH_AGENT_HOLDS_OWNER_KEY");
  assert.equal(agent.requests.length, signed, "still no sign request: identities are only listed");
  has(await doctor(history, ["--offline"], env), "WARN", "SIGNER_NOT_CHECKED");
  has(await doctor(history, [], { SSH_AUTH_SOCK: "" }), "WARN", "SIGNER_UNREACHABLE");
  has(await doctor(history, ["--as-agent"], { SSH_AUTH_SOCK: "" }), "OK", "SIGNER_NOT_REACHABLE");
  const other = await startFakeAgent(t, dir, { keys: [two], name: "other.sock" });
  has(await doctor(history, [], { SSH_AUTH_SOCK: other.socket }), "WARN", "SIGNER_KEY_NOT_LISTED");
  has(await doctor(history, ["--as-agent"], { SSH_AUTH_SOCK: other.socket }), "OK", "SIGNER_KEY_NOT_LISTED");
  assert.equal(other.requests.length, 0);
  has(await doctor(history, [], { SSH_AUTH_SOCK: join(dir, "no-agent.sock") }), "WARN", "SIGNER_UNREACHABLE");
  chmodSync(`${history}.owner-key.json`, 0o644);
  // A reference the loaders refuse (review block 4, H1 and M3): a FAIL, and its signer is never contacted.
  const connections = { count: 0 };
  const watched = await startFakeAgent(t, dir, { keys: [one, two], name: "watched.sock" });
  watched.server.on("connection", () => { connections.count += 1; });
  const loose = JSON.parse(readFileSync(`${history}.owner-key.json`, "utf8"));
  loose.signer = { kind: "ssh-agent", socket: watched.socket };
  writeFileSync(`${history}.owner-key.json`, JSON.stringify(loose), { mode: 0o644 });
  chmodSync(`${history}.owner-key.json`, 0o644);
  const refused = await doctor(history, [], env);
  assert.equal(refused.code, 1);
  assert.match(has(refused, "FAIL", "REFERENCE_REFUSED").message, /its signer was not contacted/);
  assert.equal(connections.count, 0, "the socket named by the refused reference received no connection");
  assert.ok(!refused.findings.some((f) => f.area === "signer"), "no signer finding for a refused reference");
  chmodSync(`${history}.owner-key.json`, 0o600);
});

test("doctor with a real ssh-agent holding both keys: NEXT_KEY_SAME_SIGNER and the next key's signer checked by listing", skipNoSsh, async (t) => {
  const dir = scratchDir(t, "itdoc-");
  const agent = await startSshAgent(t, dir);
  const k1 = sshKeygen(dir, "o1"), k2 = sshKeygen(dir, "o2");
  agent.add(k1.file);
  agent.add(k2.file);
  const history = join(dir, "h.jsonl");
  const env = { SSH_AUTH_SOCK: agent.socket };
  ok(await cli(["signer", "ref", "--out", join(dir, "next.ref"), "--next", "--key-id", "owner:2", "--signer", "ssh-agent", "--public-key", k2.pub], env));
  ok(await cli(["init", "--history", history, "--signer", "ssh-agent", "--public-key", k1.pub, "--next-key-ref", join(dir, "next.ref")], env));
  const d = await doctor(history, [], env);
  has(d, "WARN", "NEXT_KEY_SAME_SIGNER");
  assert.equal(d.findings.filter((f) => f.code === "SIGNER_REACHABLE").length, 2, "current and next key listed");
});

test("doctor with a command signer never starts it (not checked); a missing program; --as-agent", async (t) => {
  const dir = scratchDir(t, "itdoc-");
  const pair = core.generateKeyPair("ed25519", "owner:1");
  const log = join(dir, "purposes.log");
  const program = commandSignerScript(dir, pair.privateKey, "ok", "logging.mjs", { logFile: log });
  const history = join(dir, "h.jsonl");
  const initWith = (argv) => cli(["init", "--history", history, "--signer", "command", "--public-key", pair.credential, "--signer-command", JSON.stringify(argv), "--no-next-key", "--reason", "test: command-signer history without a next key"]);
  if (WIN_SKIP_SCRIPTPROG) {
    // The premise (WIN_SKIP_SCRIPTPROG): the script alone is not a program on Windows; init refuses it and writes no history.
    const refused = await initWith([program]);
    assert.equal(refused.code, 1, refused.stdout + refused.stderr); assert.match(refused.stderr, /SIGNER_FAILED/); assert.equal(existsSync(history), false);
    // The Windows arm: node.exe with the script as its argument (the documented Windows form); the rest of the test runs as is.
    ok(await initWith([process.execPath, program]));
  } else ok(await initWith([program]));
  writeFileSync(log, "");
  const d = await doctor(history);
  assert.match(has(d, "NOT_CHECKED", "SIGNER_NOT_CHECKED").message, /only started to sign/);
  assert.equal(readFileSync(log, "utf8"), "", "the signing program was never started");
  has(await doctor(history, ["--as-agent"]), "WARN", "SIGNER_USABLE_BY_THIS_USER");
  const ref = JSON.parse(readFileSync(`${history}.owner-key.json`, "utf8"));
  ref.signer.argv = [join(dir, WIN_SKIP_SCRIPTPROG ? "gone.exe" : "gone.mjs")];
  writeFileSync(`${history}.owner-key.json`, JSON.stringify(ref), { mode: 0o600 });
  has(await doctor(history), "WARN", "SIGNER_PROGRAM_MISSING");
  assert.equal(readFileSync(log, "utf8"), "");
});

// ---------------------------------------------------------------- witnesses

test("doctor and a bound witness: reachable (two read-only GETs: /v1/witness and the history's head), down, --offline, and a URL now serving another witness key (FAIL)", async (t) => {
  const dir = scratchDir(t, "itdoc-");
  const w = await startFakeWitness({ name: "doctor-witness" });
  let wOpen = true;
  t.after(() => (wOpen ? w.close() : undefined));
  const history = join(dir, "h.jsonl");
  ok(await cli(["init", "--history", history, "--witness", w.url, "--verifier-key", w.verifierKey, "--mode", "sync"]));
  const before = snapshot(dir);
  const asked = w.state.requests.length;
  const d = await doctor(history);
  assert.equal(d.code, 0, d.stdout);
  assert.deepEqual(snapshot(dir), before, "doctor wrote nothing (witness side file included)");
  assert.deepEqual(w.state.requests.slice(asked).map((r) => r.replace(/0x[0-9a-f]{64}/, "<history>")), ["GET /v1/witness", "GET /v1/histories/<history>"], "two read-only requests: who the witness is, and the head it holds");
  has(d, "OK", "WITNESS_REACHABLE");
  assert.match(has(d, "OK", "WITNESS_BOUND").message, /1 bound witness/);
  has(await doctor(history, ["--offline"]), "WARN", "WITNESS_NOT_CHECKED");
  w.down = true;
  has(await doctor(history), "WARN", "WITNESS_UNREACHABLE");
  w.down = false;
  // Another witness answering at the bound URL.
  const port = Number(new URL(w.url).port);
  await w.close();
  wOpen = false;
  const impostor = createServer((req, res) => { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ version: "irontrellis-witness/1", origin: "impostor", verifierKey: "impostor+00000000+AAAA" })); });
  await new Promise((done) => impostor.listen(port, "127.0.0.1", done));
  t.after(() => new Promise((done) => impostor.close(done)));
  const mismatch = await doctor(history);
  assert.equal(mismatch.code, 1);
  has(mismatch, "FAIL", "WITNESS_KEY_MISMATCH");
});

// ---------------------------------------------------------------- a real second OS user

test("doctor run as another OS user (the agent's), with --as-agent: it cannot read the owner key material (OK); without read access to the history the hooks could not work (FAIL, with the fix)", { skip: isRoot ? false : "needs root to run a child as another OS user; docs/TESTING.md says when it last ran" }, async (t) => {
  const dir = scratchDir(t, "itdoc-");
  chmodSync(dir, 0o755);
  const history = join(dir, "h.jsonl");
  ok(await cli(["init", "--history", history]));
  const asNobody = (extra = []) => doctor(history, ["--as-agent", "--offline", ...extra], { PATH: process.env.PATH, ...homeEnv("/nonexistent") }, { uid: 65534, gid: 65534, cwd: dir });
  const denied = await asNobody();
  assert.equal(denied.code, 1);
  assert.match(has(denied, "FAIL", "HISTORY_UNREADABLE").fix, /hooks run as the agent's OS user/);
  // The recipe: the history and its pin readable by the agent's user, the key files 0600 and the owner's.
  for (const name of readdirSync(dir)) if (!name.includes(".owner-")) chmodSync(join(dir, name), 0o644);
  const d = await asNobody();
  assert.equal(d.code, 0, d.stdout);
  assert.match(d.value.user, /uid 65534/);
  assert.match(has(d, "OK", "KEY_FILES_NOT_READABLE").message, /key files or key references/);
  has(d, "OK", "HISTORY_NOT_WRITABLE");
  assert.ok(!d.findings.some((f) => f.code === "KEY_FILE_UNREADABLE"), "judged as the agent, an unreadable key file is the point");
});

test("review block 4: a world-readable Vault reference naming a loopback listener gets ZERO requests (H1, same user); a loose directory; the agent's environment (H2)", async (t) => {
  // MR-457: on Windows the planted reference lies where another account can put it, outside this account's profile folder
  // (C:\Users\Public, writable by every account; TEMP, where scratchDir puts it, is inside the profile).
  const dir = WINDOWS ? publicScratch(t) : scratchDir(t, "itdoc-");
  const history = join(dir, "h.jsonl");
  ok(await cli(["init", "--history", history, "--no-next-key", "--reason", "test: history without a next key"]));
  let requests = 0;
  const listener = createServer((req, res) => { requests += 1; res.writeHead(404); res.end("{}"); });
  await new Promise((done) => listener.listen(0, "127.0.0.1", done));
  t.after(() => new Promise((done) => listener.close(done)));
  const tokenFile = join(dir, "git-credentials");
  writeFileSync(tokenFile, "https://owner:ghp_SECRET@github.com\n", { mode: 0o600 });
  writeFileSync(`${history}.owner-key.json`, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: "owner:1", scheme: "ed25519", publicKey: `0x${"11".repeat(32)}`,
    signer: { kind: "vault-transit", address: `http://127.0.0.1:${listener.address().port}`, key: "owner", keyVersion: 1, tokenFile } }), { mode: 0o644 });
  chmodSync(`${history}.owner-key.json`, 0o644);
  const d = await doctor(history, [], { VAULT_TOKEN: "hvs.owner" });
  assert.equal(d.code, 1);
  // Windows arm (MR-457): no mode refusal there (MR-436), but the reference lies outside this account's profile folder, so the
  // profile rule refuses it; POSIX: its mode.
  const refused = has(d, "FAIL", "REFERENCE_REFUSED");
  if (WINDOWS) assert.match(refused.message, /is outside your profile folder/);
  assert.equal(requests, 0, "nothing was sent to the address the refused reference names");
  assert.ok(!d.stdout.includes("ghp_SECRET"));
  // M1 as the owner: a group-writable directory without the sticky bit (Windows arm: no mode check there, doctor.ts).
  chmodSync(dir, 0o775);
  const looseDir = await doctor(history, ["--offline"]);
  if (WINDOWS) assert.equal(looseDir.find("HISTORY_DIR_LOOSE"), undefined); else has(looseDir, "WARN", "HISTORY_DIR_LOOSE");
  chmodSync(dir, 0o700);
  // H2 as the agent's user (same user here): a readable ~/.vault-token, VAULT_TOKEN, a clean environment.
  const home = join(dir, "home");
  mkdirSync(home);
  writeFileSync(join(home, ".vault-token"), "hvs.agent", { mode: 0o600 });
  const agentView = await doctor(history, ["--as-agent", "--offline"], { ...homeEnv(home), VAULT_TOKEN: "hvs.x" });
  has(agentView, "FAIL", "VAULT_TOKEN_FILE_READABLE");
  has(agentView, "FAIL", "VAULT_TOKEN_IN_ENVIRONMENT");
  has(agentView, "FAIL", "HISTORY_DIR_WRITABLE");
  has(await doctor(history, ["--as-agent", "--offline"], { ...homeEnv(join(dir, "nohome")), VAULT_TOKEN: "", SSH_AUTH_SOCK: "" }), "OK", "NO_SIGNER_CREDENTIALS");
  assert.equal(requests, 0);
});

/**
 * MR-457 arms: a history whose owner key file is a 0600 vault-transit reference naming a counting loopback listener and a
 * tokenFile holding a credential line. Returns the doctor run and the requests the listener got.
 */
async function plantedVault(t, historyDir, tokenDir, env = {}, writeDir = tokenDir) {
  const history = join(historyDir, "h.jsonl");
  ok(await cli(["init", "--history", history, "--no-next-key", "--reason", "test: history without a next key"]));
  let requests = 0;
  const listener = createServer((req, res) => { requests += 1; res.writeHead(404); res.end("{}"); });
  await new Promise((done) => listener.listen(0, "127.0.0.1", done));
  t.after(() => new Promise((done) => listener.close(done)));
  // MR-460 (itrunner): `writeDir` is where the token file is written when `tokenDir` is a junction (a Windows standard user cannot
  // follow a junction it made itself); the reference still names it through `tokenDir`.
  const tokenFile = join(tokenDir, "git-credentials");
  writeFileSync(join(writeDir, "git-credentials"), "https://owner:ghp_SECRET@github.com\n", { mode: 0o600 });
  rmSync(`${history}.owner-key.json`, { force: true });
  writeFileSync(`${history}.owner-key.json`, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: "owner:1", scheme: "ed25519", publicKey: `0x${"11".repeat(32)}`,
    signer: { kind: "vault-transit", address: `http://127.0.0.1:${listener.address().port}`, key: "owner", keyVersion: 1, tokenFile } }), { mode: 0o600 });
  const d = await doctor(history, [], { VAULT_TOKEN: "", ...env });
  assert.ok(!d.stdout.includes("ghp_SECRET"));
  return { d, requests: () => requests };
}
// MR-476 B: on Windows a junction a standard user made is not followed for that user (Redirection Guard), so the walk cannot examine
// past it and refuses as UNKNOWN ("could not be checked for links or junctions"), which is as safe as LINK. The premise decides which.
const ownJunctionTraversable = (dir) => { try { readdirSync(dir); return true; } catch (error) { return error?.code ?? "error"; } };
function assertLinkOrUnknown(message, linked, label) {
  const through = ownJunctionTraversable(linked);
  if (through === true) { assert.match(message, /symbolic link or junction/, label); return; }
  assert.equal(process.platform, "win32", label + ": premise: only Windows refuses to follow this account's own junction (" + through + ")");
  assert.match(message, /symbolic link or junction|could not be checked for links or junctions on its path/, label + " (this account cannot follow its own junction: " + through + "): LINK or UNKNOWN");
}
const RULE = (profile) => ({ IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM: "win32", IRONTRELLIS_TEST_PROFILE_RULE_HOME: profile });

test("MR-457 (the profile rule, through the live seams on any host): doctor refuses a reference outside the profile folder, or naming a tokenFile outside it or through a link, with ZERO requests; one fully inside is contacted", async (t) => {
  const profile = realpathSync(scratchDir(t, "itdoc-profile-")), outside = realpathSync(scratchDir(t, "itdoc-outside-"));
  const refOutside = await plantedVault(t, outside, profile, RULE(profile));
  assert.match(has(refOutside.d, "FAIL", "REFERENCE_REFUSED").message, /is outside your profile folder/);
  assert.equal(refOutside.requests(), 0, "the reference outside the profile: nothing sent");
  const inProfile = join(profile, "h1"), tokenOutside = join(outside, "t1");
  mkdirSync(inProfile); mkdirSync(tokenOutside);
  const tokOutside = await plantedVault(t, inProfile, tokenOutside, RULE(profile));
  assert.match(has(tokOutside.d, "FAIL", "REFERENCE_REFUSED").message, /names a token file that is outside your profile folder/);
  assert.equal(tokOutside.requests(), 0, "a tokenFile outside the profile: nothing read, nothing sent");
  const viaLink = join(profile, "h2"), linked = join(profile, "linked"), target = join(outside, "t2");
  mkdirSync(viaLink); mkdirSync(target);
  symlinkSync(target, linked, "junction"); // Windows: a junction; elsewhere a folder symbolic link
  const tokLinked = await plantedVault(t, viaLink, linked, RULE(profile), target);
  assertLinkOrUnknown(has(tokLinked.d, "FAIL", "REFERENCE_REFUSED").message, linked, "doctor: a tokenFile through this account's own junction");
  assert.equal(tokLinked.requests(), 0, "a tokenFile through a link: nothing read, nothing sent");
  const inside = join(profile, "h3");
  mkdirSync(inside);
  const contacted = await plantedVault(t, inside, inside, RULE(profile));
  assert.equal(contacted.d.find("REFERENCE_REFUSED"), undefined, "a reference fully inside the profile is used");
  assert.ok(contacted.requests() >= 1, "and its signer is contacted, as today");
});

test("MR-457 (real Windows): a reference in C:\\Users\\Public, and separately a tokenFile there, are refused with ZERO requests; the profile (TEMP) control is contacted", { skip: WINDOWS ? false : "Windows only: the real profile rule (the forced arm above covers the logic on every host)" }, async (t) => {
  const pub = publicScratch(t), inProfile = scratchDir(t, "itdoc-mr457-");
  const refThere = await plantedVault(t, pub, inProfile);
  assert.match(has(refThere.d, "FAIL", "REFERENCE_REFUSED").message, /is outside your profile folder/);
  assert.equal(refThere.requests(), 0, "a reference under C:\\Users\\Public: nothing sent");
  const historyDir = join(inProfile, "h1"), tokenDir = join(pub, "t1");
  mkdirSync(historyDir); mkdirSync(tokenDir);
  const tokThere = await plantedVault(t, historyDir, tokenDir);
  assert.match(has(tokThere.d, "FAIL", "REFERENCE_REFUSED").message, /names a token file that is outside your profile folder/);
  assert.equal(tokThere.requests(), 0, "a tokenFile under C:\\Users\\Public: nothing read, nothing sent");
  const control = join(inProfile, "h2");
  mkdirSync(control);
  const contacted = await plantedVault(t, control, control);
  assert.equal(contacted.d.find("REFERENCE_REFUSED"), undefined, `a reference fully inside the profile (TEMP) is used: ${contacted.d.codes.join(", ")}`);
  assert.ok(contacted.requests() >= 1, "and its signer is contacted, as today");
});

test("doctor WARNs about refusals waiting in the spool (not yet in the history), and is silent when there are none", async (t) => {
  const dir = scratchDir(t, "itdoc-");
  const history = join(dir, "h.jsonl");
  ok(await cli(["init", "--history", history]));
  assert.equal((await doctor(history, ["--offline"])).find("REFUSALS_SPOOLED"), undefined);
  const entry = { version: "irontrellis-refusal-spool/1", refusalId: "refusal:1", attemptedAt: 1, request: { actorId: "bea", action: "write-file", resource: "repo:x" } };
  writeFileSync(`${history}.refusals.spool`, `${JSON.stringify(entry)}\n${JSON.stringify({ ...entry, refusalId: "refusal:2" })}\n`, { mode: 0o600 });
  const warned = has(await doctor(history, ["--offline"]), "WARN", "REFUSALS_SPOOLED");
  assert.match(warned.message, /2 refusals wait in .*refusals\.spool, not yet in the history/);
});

test("Doctor WARNs about rate-limited refusals waiting as unsigned local counts, and status lists signed counts by window and the waiting ones", async (t) => {
  const dir = scratchDir(t, "itdoc-");
  const history = join(dir, "h.jsonl");
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now() });
  await owner.createAgent({ id: "bea" });
  const pair = core.generateKeyPair("ed25519", "key:bea");
  await owner.admitRuntime({ session: "session:bea", agent: "bea", epoch: 1, key: "key:bea", credential: pair.credential, expiresAt: Date.now() + 3_600_000 });
  const domain = core.openHistoryStore(history, { inspect: true, witness: false }).state().genesis.domain;
  const runtime = core.openLocalRuntime({ historyFile: history, domain, owner: "operations", controller: "operator", now: () => Date.now(), session: "session:bea", signHash: core.signHashWith(pair), witness: false });
  const at = Date.parse("2026-11-04T10:00:00Z");
  await runtime.recordRateCount({ actorId: "bea", batches: [
    { batchId: "ratelimit:a95dcb8aebb202efeedb10d5538edeb9", count: 7, firstAttemptAt: at, lastAttemptAt: at + 60_000, merged: false, saturated: false },
    { batchId: "ratelimit:62d7d5184b7a313dc64255bdb8187847", count: 5, firstAttemptAt: at + 3_600_000, lastAttemptAt: at + 3_660_000, merged: true, saturated: false },
  ] });
  owner.close();
  assert.equal((await doctor(history, ["--offline"])).find("RATE_COUNTS_PENDING"), undefined);
  const line = { version: "irontrellis-rate-count-pending/1", actorId: "bea", batchId: "ratelimit:ec6ef230f1828039ee794566b9c58adc", count: 4, firstAttemptAt: at, lastAttemptAt: at, merged: false, saturated: false };
  writeFileSync(`${history}.refusals.ratelimited`, `${JSON.stringify(line)}\n`, { mode: 0o600 });
  const warned = has(await doctor(history, ["--offline"]), "WARN", "RATE_COUNTS_PENDING");
  assert.match(warned.message, /4 rate-limited refusals wait as unsigned local counts in .*refusals\.ratelimited, not yet in the history: they are signed/);
  const status = await cli(["status", "--json"], { IRONTRELLIS_HISTORY: history });
  ok(status);
  const view = status.value.rateLimitedRefusals;
  assert.deepEqual(view.signed.map((a) => [a.actorId, a.total, a.atLeast, a.batches]), [["bea", 12, false, 2]]);
  assert.deepEqual(view.pendingLocal, [{ actorId: "bea", count: 4, batches: 1, atLeast: false }]);
  const human = await cli(["status"], { IRONTRELLIS_HISTORY: history });
  ok(human);
  assert.match(human.stdout, /rate-limited refusals of bea: 12, counted, not recorded one by one \(signed counts, 2 batches\)/);
  assert.match(human.stdout, /    7 between 2026-11-04T10:00:00\.000Z and 2026-11-04T10:01:00\.000Z\n/);
  assert.match(human.stdout, /    5 between 2026-11-04T11:00:00\.000Z and 2026-11-04T11:01:00\.000Z \(several batches merged: their windows joined\)/);
  assert.match(human.stdout, /rate-limited refusals of bea not yet signed: 4 \(unsigned local counts in .*refusals\.ratelimited; signed when the same agent is refused again\)/);
});

// rc.3 item 5 (KNOWN-ISSUES 77): an administrator can pin Codex's hooks on for every user in the system requirements file
// (codex-rs config/src/loader/mod.rs:730-731 and core/src/config/managed_features.rs, Codex 0.163.0); doctor says whether that
// pin is in place, the only setting that no user or project config can override.
test("doctor: Codex hooks pinned on by the administrator's requirements file, pinned off, or not pinned", () => {
  const codes = (text) => codexPinFindings("hooks", text).map((f) => `${f.level} ${f.code}`);
  assert.equal(CODEX_SYSTEM_REQUIREMENTS, "/etc/codex/requirements.toml");
  assert.deepEqual(codes("[features]\nhooks = true\n"), ["OK CODEX_HOOKS_PINNED"]);
  assert.deepEqual(codes("[features]\ncodex_hooks = true\n"), ["OK CODEX_HOOKS_PINNED"], "the older key");
  assert.deepEqual(codes("[features]\nhooks = false\n"), ["WARN CODEX_HOOKS_PINNED_OFF"]);
  assert.deepEqual(codes("[features]\nother = true\n[apps]\nhooks = true\n"), ["WARN CODEX_HOOKS_NOT_PINNED"], "only the features table counts");
  const absent = codexPinFindings("hooks", undefined);
  assert.deepEqual(absent.map((f) => `${f.level} ${f.code}`), ["WARN CODEX_HOOKS_NOT_PINNED"]);
  assert.match(absent[0].message, /does not exist: a Codex config with hooks = false can still turn the Codex hooks off/);
  assert.match(absent[0].fix, /\/etc\/codex\/requirements\.toml, a \[features\] table with hooks = true/);
});

// ---------------------------------------------------------------- MR-351 row 72 (MR-389): each Windows suppression, with its POSIX finding
// On Windows this runs natively. On a POSIX host the Windows half also runs, as a stand-in: the CLI with process.platform reporting
// win32 (support/as-win32.mjs), so a mutant that drops one of doctor's Windows guards goes red on any host.
const AS_WIN32 = resolve(here, "support/as-win32.mjs");
const ON_WINDOWS = process.platform === "win32";
// MR-475 item 3: bound to the test (killed with its process group past 120 s; the wait then rejects naming the command).
const doctorAsWindows = (history, extra, env, options) => runBounded(process.execPath, [...(ON_WINDOWS ? [] : ["--import", pathToFileURL(AS_WIN32).href]), BIN, "doctor", history, "--json", ...extra], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", ...env }, ...options })
  .then(({ code, stdout, stderr }) => {
    let value;
    try { value = JSON.parse(stdout); } catch { value = undefined; }
    assert.ok(value !== undefined, `doctor printed no JSON:\n${stdout}\n${stderr}`);
    return { code, stdout, stderr, value, findings: value.findings, codes: value.findings.map((f) => `${f.level} ${f.code}`) };
  });
test("doctor warns about a session key, a connector key and a witness token that others can read; it never refuses for them", async (t) => {
  const history = join(scratchDir(t, "itdoc-"), "h.jsonl");
  ok(await cli(["init", "--history", history]));
  const sessions = `${history}.sessions`, live = join(sessions, `${"a".repeat(64)}.json`), released = join(sessions, `${"b".repeat(64)}.json`);
  const connector = `${history}.connector.json`, side = `${history}.witness.json`;
  mkdirSync(sessions, { mode: 0o700 });
  const put = (path, doc, mode) => { writeFileSync(path, JSON.stringify(doc)); chmodSync(path, mode); };
  const secret = { privateKey: `0x${"11".repeat(32)}` };
  put(live, secret, 0o600); put(released, { releasedAt: 1 }, 0o644); put(connector, secret, 0o600);
  assert.equal((await doctor(history, ["--offline"])).find("SECRET_FILE_MODE"), undefined, "0600, and a released session without a key");
  chmodSync(live, 0o644); chmodSync(connector, 0o640);
  const d = await doctor(history, ["--offline"]);
  assert.equal(d.code, 0, "a warning, no FAIL");
  if (WINDOWS) return assert.equal(d.find("SECRET_FILE_MODE"), undefined, "modes are not judged there");
  const hit = has(d, "WARN", "SECRET_FILE_MODE");
  assert.ok(hit.message.includes(live) && hit.message.includes(connector) && !hit.message.includes(released), hit.message);
  assert.ok(!d.stdout.includes(secret.privateKey), "no key is printed");
  chmodSync(live, 0o600); chmodSync(connector, 0o600);
  const { looseSecretFindings } = await import("../dist/doctor.js");
  put(side, { policy: { witnesses: [{ url: "https://w.example" }] } }, 0o644);
  assert.deepEqual(looseSecretFindings(history), [], "a side file without a token holds no secret");
  put(side, { policy: { witnesses: [{ url: "https://w.example", token: "synthetic" }] } }, 0o644);
  assert.ok(looseSecretFindings(history)[0].message.startsWith(side));
});
test("MR-351 row 72: on Windows doctor reports no POSIX mode finding (refused key file, witness policy, history folder) and reads no /etc Codex pin; on POSIX each is reported", async (t) => {
  const dir = scratchDir(t, "itdoc-w-");
  const project = join(dir, "project");
  mkdirSync(project);
  const history = join(dir, "h.jsonl");
  ok(await cli(["init", "--history", history]));
  writeFileSync(join(project, "irontrellis-hook.json"), JSON.stringify({ version: "irontrellis-hook-config/1", history: "../h.jsonl" }));
  mkdirSync(join(project, ".codex"));
  writeFileSync(join(project, ".codex", "hooks.json"), JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ type: "command", command: "irontrellis-hook codex PreToolUse" }] }] } }));
  // A next-key file the loader refuses (an unknown version) that still holds key material: KEY_FILE_MODE judges it by its mode.
  const nextKey = `${history}.owner-next-key.json`;
  writeFileSync(nextKey, JSON.stringify({ ...JSON.parse(readFileSync(nextKey, "utf8")), version: "irontrellis-unknown/9" }));
  const policy = join(dir, "witness-policy.json");
  writeFileSync(policy, "{}\n");
  if (!ON_WINDOWS) { chmodSync(nextKey, 0o644); chmodSync(policy, 0o666); chmodSync(dir, 0o777); }
  // Setup: each one really shows the group/other bits its check looks at (Windows's synthetic modes always do), so each guard is exercised.
  for (const [p, bits] of [[nextKey, 0o077], [policy, 0o022], [dir, 0o022]]) assert.notEqual(statSync(p).mode & bits, 0, `setup: ${p} has mode ${(statSync(p).mode & 0o777).toString(8)}`);
  const absent = (d, codes, why) => { for (const code of codes) assert.equal(d.findings.some((f) => f.code === code), false, `${why}: no ${code}:\n${d.codes.join("\n")}`); };
  // Windows (native, or the stand-in): no mode finding, no Codex pin read; the platform note says why.
  const win = await doctorAsWindows(history, ["--offline"], {}, { cwd: project });
  has(win, "WARN", "PLATFORM_WIN32_MODES_OFF");
  has(win, "OK", "HISTORY_VERIFIES"); // setup: the history was opened and checked
  has(win, "WARN", "NEXT_KEY_UNREADABLE"); // setup: the refused next-key file was seen
  assert.match(has(win, "OK", "HOOKS_INSTALLED").message, /Codex/, "setup: the Codex hooks were found");
  absent(win, ["KEY_FILE_MODE", "HISTORY_DIR_LOOSE", "CODEX_HOOKS_NOT_PINNED", "CODEX_HOOKS_PINNED", "CODEX_HOOKS_PINNED_OFF"], "win32");
  const winPolicy = await doctorAsWindows(history, ["--offline"], { IRONTRELLIS_WITNESS_POLICY: policy }, { cwd: project });
  has(winPolicy, "OK", "WITNESS_POLICY");
  absent(winPolicy, ["WITNESS_POLICY_WRITABLE"], "win32");
  if (ON_WINDOWS) return;
  // POSIX: each of the same files gives its finding.
  const posix = await doctor(history, ["--offline"], {}, { cwd: project });
  has(posix, "OK", "PLATFORM_POSIX");
  has(posix, "FAIL", "KEY_FILE_MODE");
  has(posix, "WARN", "HISTORY_DIR_LOOSE");
  assert.ok(posix.findings.some((f) => /^CODEX_HOOKS_(NOT_PINNED|PINNED|PINNED_OFF)$/.test(f.code)), `POSIX: the Codex pin (${CODEX_SYSTEM_REQUIREMENTS}) is read:\n${posix.codes.join("\n")}`);
  has(await doctor(history, ["--offline"], { IRONTRELLIS_WITNESS_POLICY: policy }, { cwd: project }), "WARN", "WITNESS_POLICY_WRITABLE");
});

test("doctor: a format-2 history near its state-record limit is advised at half and a FAIL in the last tenth, before writes are refused", async (t) => {
  const f2 = core.TRELLIS2_FORMAT, MiB = 1024 * 1024, limits = { reserve: core.RESERVE_THRESHOLD_RECORDS, limit: core.MAX_STATE_RECORDS };
  const at = (count, events = 350_000, bytes = 100 * MiB) => sizeFindings(bytes, events, f2, { count, ...limits });
  const codes = (list) => list.map((f) => `${f.level} ${f.code}`);
  assert.deepEqual(codes(at(500_000)), ["OK HISTORY_SIZE"]);
  assert.deepEqual(codes(at(600_000)), ["WARN HISTORY_SUCCESSOR_ADVISED"]);
  assert.deepEqual(codes(at(1_000_000)), ["FAIL HISTORY_NEAR_RECORD_LIMIT"]);
  assert.match(at(1_000_000)[0].message, /1000000 of at most 1048576 state records.*CAPACITY_RESERVED after 1044480.*CAPACITY_EXCEEDED/);
  assert.deepEqual(codes(at(1_000_000, 350_000, 1000 * MiB)), ["FAIL HISTORY_NEAR_FILE_LIMIT"], "the file limit is still reported first");
  // A real history under test-only lowered limits: doctor says it while the owner's next write is refused.
  const { setCapacityLimitsForTests } = await import("../../core/test/support/seams-live.mjs");
  const { doctor: inProcess } = await import("../dist/doctor.js");
  t.after(() => setCapacityLimitsForTests());
  const historyFile = join(scratchDir(t, "itdoc-"), "h.jsonl");
  const owner = await core.createLocalOwner({ historyFile, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: Date.now });
  for (const id of ["ann", "bea", "cal"]) await owner.createAgent({ id });
  setCapacityLimitsForTests({ maxStateRecords: owner.capacity().stateRecords, reservedStateRecords: 2 });
  await assert.rejects(owner.createAgent({ id: "dan" }), (e) => e.code === "CAPACITY_EXCEEDED");
  const report = await inProcess(historyFile, { offline: true, env: {} });
  assert.deepEqual(codes(report.findings.filter((f) => /^HISTORY_(SIZE|NEAR|SUCC)/.test(f.code))), ["FAIL HISTORY_NEAR_RECORD_LIMIT"]);
});

test("doctor: near the state-record limit that the owner declared (init --max-state-records) it advises at half and FAILs in the last tenth, and names that limit; no test seam", async (t) => {
  const LIMIT = 40, historyFile = join(scratchDir(t, "itdoc-"), "h.jsonl"), domain = core.createLocalDomain();
  const local = { historyFile, domain, owner: "operations", controller: "operator", now: Date.now };
  const owner = await core.createLocalOwner({ ...local, maxStateRecords: LIMIT });
  t.after(() => owner.close());
  await owner.createAgent({ id: "bea" });
  const pair = core.generateKeyPair("ed25519", "key:bea");
  await owner.admitRuntime({ session: "session:bea", agent: "bea", epoch: 1, key: "key:bea", credential: pair.credential, expiresAt: Date.now() + 3_600_000 });
  const count = () => owner.capacity().stateRecords;
  const grow = async (to) => { for (let i = count(); count() < to; i += 1) await owner.createAgent({ id: `agent-${i}` }); };
  const size = async () => { const d = await doctor(historyFile, ["--offline"]); return { code: d.code, list: d.findings.filter((f) => /^HISTORY_(SIZE|NEAR|SUCC)/.test(f.code)) }; };
  const codes = (r) => r.list.map((f) => `${f.level} ${f.code}`);
  assert.ok(count() < LIMIT / 2);
  assert.deepEqual(codes(await size()), ["OK HISTORY_SIZE"]);
  await grow(LIMIT / 2);
  const half = await size();
  assert.deepEqual(codes(half), ["WARN HISTORY_SUCCESSOR_ADVISED"]);
  assert.match(half.list[0].message, new RegExp(`^${count()} state records in \\d+ events: past half of the limit of 40 state records declared when this history was created$`));
  await grow(LIMIT * 0.9);
  assert.ok(count() < LIMIT, "close to the limit, not at it");
  assert.deepEqual(codes(await size()), ["FAIL HISTORY_NEAR_RECORD_LIMIT"]);
  // At the limit: the agent's next record is refused, the owner's next change is not.
  await grow(LIMIT);
  const runtime = core.openLocalRuntime({ ...local, session: "session:bea", signHash: core.signHashWith(pair), witness: false });
  await assert.rejects(runtime.recordRefusal({ request: { actorId: "bea", action: "read", resource: "nowhere", claimedAt: Date.now() } }), (e) => e.code === "CAPACITY_EXCEEDED");
  await owner.createAgent({ id: "one-more" });
  await owner.admitRuntime({ session: "session:late", agent: "one-more", epoch: 1, key: "key:late", credential: core.generateKeyPair("ed25519", "key:late").credential, expiresAt: Date.now() + 3_600_000 });
  const at = await size();
  assert.deepEqual([at.code, codes(at)], [1, ["FAIL HISTORY_NEAR_RECORD_LIMIT"]]);
  assert.match(at.list[0].message, new RegExp(`^${count()} of at most 40 state records, the limit declared when this history was created .*CAPACITY_EXCEEDED.*a revocation too, still pass$`));
  // What stops, in both texts: also the outcome of a job already under way; a new session passes (above).
  const stops = /new jobs, refusal records and the outcome of a job already under way stop with CAPACITY_/;
  assert.match(at.list[0].message, stops);
  assert.match(sizeFindings(100 * 1024 * 1024, 350_000, core.TRELLIS2_FORMAT, { count: 1_000_000, reserve: core.RESERVE_THRESHOLD_RECORDS, limit: core.MAX_STATE_RECORDS })[0].message, stops);
  // A declared limit that lies behind the fixed reserve changes nothing: new work stops at the reserve first.
  const late = (count, declared) => sizeFindings(100 * 1024 * 1024, 350_000, core.TRELLIS2_FORMAT, { count, reserve: core.RESERVE_THRESHOLD_RECORDS, limit: core.MAX_STATE_RECORDS, declared })[0].message;
  assert.equal(late(1_000_000, 1_046_000), late(1_000_000, null));
  assert.equal(late(600_000, 1_046_000), late(600_000, undefined));
});
