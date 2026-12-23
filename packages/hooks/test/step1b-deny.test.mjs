/**
 * PART B of item 17, step 1 (STEP-1-DESIGN-04.md section 3: the deny path). Part of 1.0.0-rc.4. Each test names its
 * design id. RED on 1.0.0-rc.3.1: S12 (a recorded deny still replays the history in full), S37 (the inspection open still runs).
 * CONTROL: S13. The counts come from Core's test seams in one process (support/step1-counts-driver.mjs).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "./support/spawn-guard.mjs";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { envOf, events, eventsOf, newProject, startSession } from "./support/step1-harness.mjs"; import { withLinuxAccountSkip } from "./support/linux-account-skip.mjs";

const DRIVER = fileURLToPath(new URL("./support/step1-counts-driver.mjs", import.meta.url));
const write = (p, s = "s1") => events["claude-code"].tool(p, "Write", { file_path: `${p.dir}/a.txt`, content: "x" }, s);
/** A denied MCP call on its own server: its own coalescing key (actor, action, resource), so it is never coalesced with another. */
const mcp = (p, server) => events["claude-code"].tool(p, `mcp__${server}__create_issue`, { title: "x" });
const refusals = (p) => eventsOf(p.history).filter((e) => e.type === "REQUEST_REFUSED");

// ---------------------------------------------------------------- S12, S13
function driven(p, payload, scenario) {
  const r = spawnSync(process.execPath, [DRIVER, JSON.stringify({ agent: "claude-code", event: "PreToolUse", payload, cwd: p.dir, ...(scenario === undefined ? {} : { scenario }) })], { cwd: p.dir, env: envOf(p), encoding: "utf8", timeout: 120_000 });
  assert.equal(r.status, 0, `the driver: ${r.stdout}${r.stderr}`);
  return JSON.parse(r.stdout);
}

test("S12 (Part B): the denied call through the agent's session, per call (-04 section 3): where the remaining opens can resume, without a spool full replays 0 and resumes 2, with a spool full replays 1 and resumes 2; where they cannot resume (no snapshot), one full replay less than today in each case; the record is today's record", withLinuxAccountSkip({ timeout: 120_000 }), () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  // Without a spool.
  const plain = driven(p, write(p));
  assert.equal(plain.reply.exitCode, 2, `S12: the deny: ${plain.reply.stderr}`);
  assert.match(plain.reply.stderr, /^\nIronTrellis · DENY: /, "S12: the deny is what stderr carries");
  const record = refusals(p).at(-1);
  assert.deepEqual([record.data.request.actorId, record.data.request.action, record.data.request.resource], [p.config.agentId, "write-file", `repo:${p.dir}`], "S12: today's record");
  // With a spool: one refusal spooled (its signature held past the 250 ms budget), then a deny that drains it.
  const spooled = driven(p, mcp(p, "s12a"), "spool");
  assert.equal(spooled.reply.exitCode, 2);
  assert.match(spooled.reply.stderr, /^\nIronTrellis · DENY: /, spooled.reply.stderr);
  assert.ok(existsSync(`${p.history}.refusals.spool`), "S12: the first refusal is spooled");
  const drained = driven(p, mcp(p, "s12b"));
  assert.equal(drained.reply.exitCode, 2);
  assert.match(drained.reply.stderr, /^\nIronTrellis · DENY: /, drained.reply.stderr);
  // Both counts at once, so a failure shows today's numbers for both (design section 3: refusals.ts:120-124's inspection open and,
  // with a spool, refusals.ts:192's read from the decision's handle; the signing handle stays).
  // Without resumes that can be used: the snapshot and the reader pins removed before each call. Measured on 1.0.0-rc.3.1 at
  // c62cbf32: without a spool full replays 2 and resumes 1; with a spool full replays 3 and resumes 1.
  const noState = () => { for (const s of [".state", ".state.journal", ".reader-pins"]) rmSync(p.history + s, { force: true }); };
  noState();
  const cold = driven(p, mcp(p, "s12c"));
  driven(p, mcp(p, "s12d"), "spool");
  noState();
  const coldDrained = driven(p, mcp(p, "s12e"));
  assert.deepEqual({ withoutSpool: plain.counters, withSpool: drained.counters, noResumeWithoutSpool: cold.counters, noResumeWithSpool: coldDrained.counters },
    { withoutSpool: { fullReplays: 0, resumes: 2 }, withSpool: { fullReplays: 1, resumes: 2 }, noResumeWithoutSpool: { fullReplays: 1, resumes: 1 }, noResumeWithSpool: { fullReplays: 2, resumes: 1 } },
    "S12: a recorded deny: with resumes, no full replay without a spool and one with a spool; without resumes, one full replay less than today (-04 section 3)");
});

test("S13 (Part B, control): with a spool, the recorded refusals read from the decision's handle equal those a fresh inspection open gives: a spooled refusal is recorded once, and an entry already recorded is never recorded again", withLinuxAccountSkip({ timeout: 120_000 }), () => {
  const p = newProject({ allow: "run-shell" });
  startSession(p);
  const before = refusals(p).length;
  driven(p, mcp(p, "s13a"), "spool");
  const spool = `${p.history}.refusals.spool`;
  assert.ok(existsSync(spool), "S13: the first refusal is spooled");
  const entry = readFileSync(spool);
  driven(p, mcp(p, "s13b"));
  assert.equal(existsSync(spool), false, "S13: the spool is drained");
  const ids = refusals(p).slice(before).map((e) => e.data.refusalId);
  assert.equal(ids.length, 2, "S13: the spooled refusal and the new one are both recorded");
  // The same entry spooled again (already in the history): the next deny's drain finds it recorded and appends no copy.
  writeFileSync(spool, entry, { mode: 0o600 });
  driven(p, mcp(p, "s13c"));
  const after = refusals(p).slice(before).map((e) => e.data.refusalId);
  assert.equal(after.length, 3, "S13: only the new refusal is recorded");
  assert.equal(new Set(after).size, 3, "S13: no refusal id is recorded twice (the recorded set read for the drain is the history's)");
  assert.equal(existsSync(spool), false, "S13: the spool is drained");
});

// ---------------------------------------------------------------- S37
const opens = (c) => ({ opens: c.fullReplays + c.resumes, fullReplays: c.fullReplays });

test("S37 (Part B): the deny path, path by path (-04 section 3, the Builder's numbers for today): opens of the whole history and full replays per denied call, with nothing to sign with (no session and no connector key), through the connector's own session, and with a configuration that does not name the domain (whose inspection open stays)", withLinuxAccountSkip({ timeout: 180_000 }), () => {
  // Nothing to sign with: no session of the agent, and the hook's connector key file removed (refusals.ts:50-54 finds none).
  // (Removing only the session key file does not reach refusals.ts:176-177: the decision then has no current session and takes
  // the connector's path, measured at 3 opens on 1.0.0-rc.3.1.)
  const k = newProject({ allow: "run-shell" });
  rmSync(`${k.history}.connector.json`, { force: true });
  const nothingToSign = driven(k, write(k, "s37-nothing"));
  // The connector: no session of the agent at all (A-38.4): recorded through the hook's own connector session.
  const c = newProject({ allow: "run-shell" });
  const connector = driven(c, write(c, "s37-no-session"));
  // A configuration that does not name the domain: the inspection open at refusals.ts:120-124 stays.
  // The project file is written without its domain before the account approves it (support/step1-harness.mjs newProject).
  const d = newProject({ allow: "run-shell", configure: (x) => { const { domain, ...rest } = x; return rest; } });
  startSession(d);
  const noDomain = driven(d, write(d));
  for (const [what, r] of [["nothing to sign with", nothingToSign], ["connector", connector], ["no domain", noDomain]]) { assert.equal(r.reply.exitCode, 2, `S37 (${what}): the deny: ${r.reply.stderr}`); assert.match(r.reply.stderr, /^\nIronTrellis · DENY: /, `S37 (${what}): the deny is what stderr carries`); }
  assert.deepEqual({ nothingToSign: opens(nothingToSign.counters), connector: opens(connector.counters), noDomain: opens(noDomain.counters) },
    { nothingToSign: { opens: 1, fullReplays: 0 }, connector: { opens: 2, fullReplays: 0 }, noDomain: { opens: 3, fullReplays: 1 } },
    "S37: per path, the opens after the change (-04 section 3's table: the inspection open goes when the configuration names the domain)");
});
