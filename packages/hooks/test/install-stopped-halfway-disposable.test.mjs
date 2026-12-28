// An installation writes the account record first and the host settings last. Here Node moved to another path, as an update
// does it, and the reinstall is killed just before the settings file is replaced. Then the operator's way out is walked with the real
// commands: calls are refused, removal refuses and names the way, the stale lock is cleared, the same install finishes, removal works.
//
// The product writes the account record in the OS account's own home whatever HOME says, so these rows run only on a DISPOSABLE
// Linux account. Elsewhere each one is a named skip: skipped, not passed.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { DISPOSABLE_SELECTION, disposableAccount, spawnSync } from "./support/spawn-guard.mjs";
import { realInstall } from "./support/step1-real-install.mjs";

const SKIP = disposableAccount() ? false
  : "types into a real install on a real account record: only on a disposable Linux account, selected by " + DISPOSABLE_SELECTION + ". Skipped, not passed";
const DRIVER = fileURLToPath(new URL("./support/install-dialogue.py", import.meta.url));
const STOPPER = new URL("./support/stop-at-write.mjs", import.meta.url).href;
const real = SKIP ? undefined : realInstall();
const base = SKIP ? undefined : mkdtempSync(join(real.home, "install-halfway-"));
const lock = SKIP ? undefined : join(real.guard, "install.lock");
const entriesBefore = SKIP ? 0 : real.entries().length;
const made = [];
after(() => {
  if (base === undefined) return;
  try { if (existsSync(lock)) made[0]?.clearLock(); for (const p of made) if (p.recorded().length > 0) p.type(real.node, [p.removal], [...p.words, "--remove"]); }
  finally { rmSync(base, { recursive: true, force: true }); }
});

function project(agent, file) {
  const root = join(base, agent), dir = join(root, "app"), stateHome = join(root, "ith"), settings = join(dir, file), log = join(root, "stop.log");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const env = real.operatorEnv(stateHome), words = ["install", agent, "--scope", "project", "--dir", dir];
  const run = (args, node = real.node) => spawnSync(node, [real.launcher, ...args], { cwd: dir, env, encoding: "utf8", timeout: 120_000 });
  const type = (node, steps, args, stopped = false) => {
    const r = spawnSync("python3", [DRIVER, JSON.stringify(steps), "90", node, ...(stopped ? ["--import", STOPPER] : []), real.launcher, ...args, "--write"],
      { cwd: dir, env: stopped ? { ...env, STOP_ROOTS: JSON.stringify([settings]), STOP_LOG: log, STOP_AT: "1" } : env, encoding: "utf8", timeout: 120_000 });
    assert.equal(r.status, 0, String(r.error ?? r.stderr));
    const report = JSON.parse(r.stdout);
    assert.deepEqual([report.timedOut, report.answered], [false, steps.length], report.stderr);
    return report;
  };
  const phrase = (node) => {
    const r = run([...words, "--json"], node); assert.equal(r.status, 0, r.stderr);
    return ["Type (install [0-9a-f]{12}) to confirm this change[.] ", "install " + JSON.parse(r.stdout).review.slice(0, 12) + "\r"];
  };
  const removal = ["Type (remove " + agent + " project) to confirm this change[.] ", "remove " + agent + " project\r"];
  const recorded = () => real.entries().filter((e) => e.host === agent && e.project?.path === dir);
  /** What the operator reads and types to clear a lock whose process is gone. */
  const clearLock = () => {
    const [name] = readdirSync(lock), look = run(["install", "--break-stale-lock"]);
    assert.match(look.stdout, /That process is gone[.]/, look.stderr);
    const expected = "clear " + /held by PID ([0-9]+),/.exec(look.stdout)[1] + " " + createHash("sha256").update(name).digest("hex").slice(0, 12);
    const r = type(real.node, [["Type clear [0-9]+ [0-9a-f]{12} to clear only this lock[.] ", expected + "\r"]], ["install", "--break-stale-lock"]);
    assert.equal(r.code, 0, r.stderr); assert.equal(existsSync(lock), false);
  };
  /** One event (a tool call unless said otherwise), started the way the host starts the handler that stands in its settings file. */
  const call = (event = "PreToolUse") => {
    const [group] = JSON.parse(readFileSync(settings, "utf8")).hooks[event], handler = group.hooks[0];
    const more = event === "SessionStart" ? { source: "startup" } : { tool_name: "Bash", tool_input: { command: "true" }, tool_use_id: "t-1", turn_id: "u-1" };
    const input = JSON.stringify({ session_id: "s-1", hook_event_name: event, cwd: dir, ...more });
    const [program, args] = Array.isArray(handler.args) ? [handler.command, handler.args] : ["/bin/sh", ["-c", handler.command]];
    return spawnSync(program, args, { cwd: dir, env, input, encoding: "utf8", timeout: 60_000 });
  };
  const init = run(["init", "--agent", agent, "--allow", "run-shell", "--expires", "+1d", "--i-understand-same-user-risk"]);
  assert.equal(init.status, 0, init.stderr);
  const p = { settings, log, words, run, type, phrase, removal, recorded, clearLock, call };
  made.push(p);
  return p;
}

for (const [agent, file] of [["claude-code", ".claude/settings.json"], ["codex", ".codex/hooks.json"]])
  test(agent + ": a reinstall after a Node update, killed between the account record and the host settings, is finished by the same command, and can then be removed", { skip: SKIP, timeout: 600_000 }, () => {
    const p = project(agent, file), old = join(base, agent, "old-node", "bin", "node"), text = () => readFileSync(p.settings, "utf8");
    mkdirSync(join(old, ".."), { recursive: true, mode: 0o755 }); copyFileSync(real.node, old);
    const first = p.type(old, [p.phrase(old)], p.words); assert.equal(first.code, 0, first.stderr);
    assert.deepEqual(p.recorded().map((e) => e.runtime), [old]); assert.ok(text().includes(old));
    rmSync(join(base, agent, "old-node"), { recursive: true }); // the update deletes the earlier Node

    const before = text(), killed = p.type(real.node, [p.phrase(real.node)], p.words, true);
    assert.equal(killed.code, -9, "SETUP: killed: " + killed.stderr); assert.equal(readFileSync(p.log, "utf8"), "1 rename " + p.settings + "\n", "SETUP: just before the settings file is replaced");
    assert.deepEqual(p.recorded().map((e) => e.runtime), [real.node], "SETUP: the account record has the new path"); assert.equal(text(), before, "SETUP: the settings file has the old one");
    assert.equal(existsSync(lock), true, "SETUP: the lock of the killed command is left");
    const refused = p.call(); assert.equal(refused.status, 2, "a call is refused in the half state"); assert.match(refused.stderr, /The call is refused[.]/);
    p.clearLock();

    const half = real.entries(), removing = p.type(real.node, [], [...p.words, "--remove"]);
    assert.equal(removing.code, 1); assert.match(removing.stderr, /If an installation was interrupted, run the same install command again before removing it[.]/);
    assert.deepEqual(real.entries(), half); assert.equal(text(), before, "the refused removal changed nothing");

    const again = p.type(real.node, [p.phrase(real.node)], p.words); assert.equal(again.code, 0, again.stderr);
    assert.deepEqual(p.recorded().map((e) => e.runtime), [real.node]); assert.ok(text().includes(real.node)); assert.equal(text().includes(old), false, "no handler with the old path is left");
    const opened = p.call("SessionStart"); assert.equal(opened.status, 0, "a session is admitted again: " + opened.stderr);
    const answered = p.call(); assert.equal(answered.status, 0, "a call is answered again: " + answered.stderr); assert.doesNotMatch(answered.stdout + answered.stderr, /deny|refused/i, "and allowed");

    const gone = p.type(real.node, [p.removal], [...p.words, "--remove"]); assert.equal(gone.code, 0, gone.stderr);
    assert.equal(p.recorded().length, 0); assert.equal(existsSync(p.settings) && text().includes("irontrellis"), false);
  });

test("the account record holds as many entries as before these rows, and no lock is left", { skip: SKIP }, () => {
  assert.equal(real.entries().length, entriesBefore); assert.equal(existsSync(lock), false);
});
