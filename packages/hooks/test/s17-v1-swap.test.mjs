/**
 * S17, the version 1 swap row (MR-577 addendum 2). The version 1 measurement entry (src/daemon.ts answerRequest with an
 * OwnerCache) serves an event from a kept owner handle. On a cache hit the reuse check compares the content digest of the
 * history's trusted files, taken before the decision (OwnerCache.prepare). The re-check after the decision
 * (OwnerCache.confirmServed) compares the identity fingerprint only. So a history replaced after the reuse check's digest was
 * taken, by content the fingerprint cannot tell apart, can be answered from the handle kept for the content that is gone.
 *
 * Three rows, one flow, driven in this process with temporary files (never a socket, never the real account folder):
 *   - contrast: at the swap point the same files are written again, byte for byte. The event is served from the kept handle.
 *   - swap: at the swap point the history is replaced by one of the same size that a verifying open refuses
 *     (one byte of an earlier record changed). The answer must NOT come from the kept handle: the fixed hand-back
 *     { fallback: "CHANGED_DURING_DECISION" }, the entry dropped, and the next event refused as a fresh hook refuses it.
 *   - swap to a whole other history (F0): passes today. The kept handle reads the shorter valid history itself and refuses
 *     the call F0 does not grant; a refusal is sent as decided. Kept so the red row is not read wider than it is.
 *
 * The histories: F0 is the fixture's history (one grant: run-shell). F1 is F0 plus one owner event, a grant of write-file on
 * the project. The cache is warmed on F1 and every event is a Write, which F1 allows. The fingerprint seam (the OwnerCache
 * constructor option) is a coarse file clock: the names and sizes of the history's files, which is what identity amounts to
 * within one clock tick (as daemon.test.mjs "a same-size history edit"). The seam is also the swap point: the reuse check
 * calls it once, after the event's digest was taken and before the decision.
 *
 * History of the row: at ab0ccc9 the swap row failed (the Write was allowed, exit code 0, from the handle kept for F1 while
 * the history in place was one a fresh hook refuses, INVALID_HISTORY) and it was marked todo. Production now compares the
 * content digest in the re-check after the decision (MR-577 addendum 2, both.diff 8c65c1ff), the row passes, and the todo
 * mark is removed. No assertion changed.
 *
 * macOS only at this checkpoint, as the daemon.test.mjs rows that need a served answer (MR-572): on Linux no checkout
 * account home can be bound in a test process, so the protective rules refuse the call before the cache is asked for an owner.
 * Build first (pnpm run build): the rows import dist/.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync, withTestCondition } from "./support/spawn-guard.mjs";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { openLocalOwner } from "@ramex-labs/irontrellis";
import { OwnerCache, answerRequest, historyContentDigest } from "../dist/daemon.js";
import { PROTOCOLS, runHook } from "../dist/index.js";
import { accountLocation } from "../dist/guard-account-reader.js";
import * as seams from "#test-seams";
import { tracked } from "./support/tmp.mjs";
import { homeEnv } from "./support/home-env.mjs";

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)));
const RISK = "--i-understand-same-user-risk";
const HANG_MS = 60_000;

const MR572_LINUX_SKIP = "MR-572: macOS-only at this checkpoint. On Linux no checkout account home can be bound in a test process, so this row cannot reach the cache operation it measures. Skipped, not passed: Linux does not cover this row.";
const SKIP = process.platform === "win32" ? "Unix only: the version 1 measurement entry is not on Windows" : process.platform === "linux" ? MR572_LINUX_SKIP : false;
/** The refusal of a Write that no grant covers, as the hook words it (the reply's stderr; the entry adds the final newline). */
const NOT_GRANTED = /^\nIronTrellis · DENY: claude-code may not write files in app \(ACTION_NOT_ALLOWED; ACTION_NOT_ALLOWED at grant:claude-code:\d+; write-file on repo:[^;\n]+; head \d+\)\n?$/;
/** As src/daemon.ts emitted: a non-empty stderr ends with a newline. */
const emittedErr = (stderr) => stderr === "" || stderr.endsWith("\n") ? stderr : stderr + "\n";

/** One private checkout account home for this process (macOS), as daemon.test.mjs boundCheckoutAccount: under the test's own temporary directory. */
let checkoutAccount;
const boundCheckoutAccount = () => {
  if (process.platform !== "darwin" || seams.SEAMS_LIVE !== true) return undefined;
  if (checkoutAccount === undefined) checkoutAccount = seams.createAccountHomeForTests(tracked(mkdtempSync(join(realpathSync.native(tmpdir()), "itd-account-"))));
  assert.equal(accountLocation().home, checkoutAccount.home, "the fixture's checkout account home is the one the account reader gives");
  return checkoutAccount;
};

/** A project with a started session, as daemon.test.mjs startedProject. */
const startedProject = async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "it-s17-v1-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "app"), state = join(root, "state");
  mkdirSync(project); mkdirSync(state);
  const env = withTestCondition({ PATH: process.env.PATH ?? "/usr/bin:/bin", ...homeEnv(process.env.HOME ?? root), NO_COLOR: "1", IRONTRELLIS_HOME: state, CLAUDE_PROJECT_DIR: project });
  const init = spawnSync(process.execPath, [BIN, "init", "--allow", "run-shell", "--expires", "+1d", RISK], { cwd: project, env, encoding: "utf8", timeout: HANG_MS });
  assert.notEqual(init.error?.code, "ETIMEDOUT", "init hung past " + HANG_MS / 1000 + " s");
  assert.equal(init.status, 0, "init: " + init.stderr);
  const base = { session_id: "cc-1", transcript_path: project + "/.claude/t.jsonl", cwd: project, permission_mode: "default" };
  boundCheckoutAccount();
  const started = await runHook(PROTOCOLS["claude-code"], "SessionStart", { ...base, hook_event_name: "SessionStart", source: "startup" }, { env, cwd: project, now: () => Date.now(), protectEnv: env });
  assert.equal(started.exitCode, 0, "the session start of the fixture: " + started.stdout + started.stderr);
  const config = JSON.parse(readFileSync(join(project, "irontrellis-hook.json"), "utf8"));
  let n = 0;
  const request = (tool_name, tool_input) => ({ v: 1, protocol: "claude-code", event: "PreToolUse", cwd: project, env,
    stdin: JSON.stringify({ ...base, hook_event_name: "PreToolUse", tool_name, tool_input, tool_use_id: "toolu_" + (n += 1) }) });
  return { project, env, config, history: resolve(project, config.history), request };
};

/**
 * The flow both rows share. Returns what the armed event gave and what the cache counted, for the row's own assertions.
 * atSwapPoint(put, { f0, f1, edited }) runs once, inside the reuse check of the armed event.
 */
const flow = async (t, atSwapPoint) => {
  const p = await startedProject(t);
  const dir = dirname(p.history), name = basename(p.history);
  // The files a fresh open trusts (the history and its side files), as step1b-guard.test.mjs S17 takes and puts them.
  const names = () => readdirSync(dir).filter((n) => n === name || n.startsWith(name + ".")).filter((n) => statSync(join(dir, n)).isFile());
  const take = () => Object.fromEntries(names().map((n) => [n, readFileSync(join(dir, n))]));
  const put = (files) => { for (const n of names()) if (!(n in files)) rmSync(join(dir, n), { force: true }); for (const [n, b] of Object.entries(files)) writeFileSync(join(dir, n), b, { mode: 0o600 }); };
  const write = () => p.request("Write", { file_path: p.project + "/a.txt", content: "x" });
  const freshHook = (request) => runHook(PROTOCOLS["claude-code"], "PreToolUse", JSON.parse(request.stdin), { env: p.env, cwd: p.project, now: () => Date.now(), protectEnv: p.env });

  // F0 as the fixture left it; F1 one owner event later: the grant the Write below needs.
  const f0 = take();
  const owner = openLocalOwner({ historyFile: p.history, domain: p.config.domain, owner: p.config.owner, controller: p.config.controller, now: () => Date.now() });
  await owner.grant({ id: "grant:s17-v1", to: p.config.agentId, actions: ["write-file"], resources: ["repo:" + p.project], expiresAt: Date.now() + 86_400_000 });
  owner.close?.();
  assert.ok(!take()[name].equals(f0[name]), "fixture: F1 is the history one owner event past F0");

  // The fixture's premise, by fresh opens with no cache: F1 allows the Write and F0 refuses it. F1 is taken after its fresh open
  // (an open may settle the side files), and is the content the cache is warmed on.
  const allowedOnF1 = await freshHook(write());
  assert.equal(allowedOnF1.exitCode, 0, "fixture: a fresh hook on F1 allows the Write: " + allowedOnF1.stderr);
  const f1 = take();
  put(f0);
  const refusedOnF0 = await freshHook(write());
  assert.equal(refusedOnF0.exitCode, 2, "fixture: a fresh hook on F0 refuses the Write: " + JSON.stringify(refusedOnF0));
  assert.match(refusedOnF0.stderr, NOT_GRANTED, "fixture: and names the action F0 does not grant");
  put(f1);
  const digestF1 = historyContentDigest(p.history, {});
  put(f0);
  const digestF0 = historyContentDigest(p.history, {});
  assert.ok(typeof digestF0 === "string" && typeof digestF1 === "string" && digestF0 !== digestF1, "fixture: F0 and F1 are both hashable and their content digests differ");
  // F1 with one byte of an earlier record changed ("type" to "tzpe", as daemon.test.mjs sameSizeEdit): the same names and sizes,
  // another digest, and a history a verifying open refuses.
  const at = f1[name].indexOf(Buffer.from('"type"'));
  assert.ok(at > 0 && at < f1[name].lastIndexOf(10, f1[name].length - 2), "fixture: the edited byte is in a record before the last one");
  const editedHistory = Buffer.from(f1[name]); editedHistory[at + 2] = editedHistory[at + 2] === 0x79 ? 0x7a : 0x79;
  const edited = { ...f1, [name]: editedHistory };
  put(edited);
  const digestEdited = historyContentDigest(p.history, {});
  assert.ok(typeof digestEdited === "string" && digestEdited !== digestF1, "fixture: the edited history is hashable and its content digest differs from F1's");
  const refusedOnEdited = await freshHook(write());
  assert.equal(refusedOnEdited.exitCode, 2, "fixture: a fresh hook on the edited history refuses: " + JSON.stringify(refusedOnEdited));
  assert.match(refusedOnEdited.stderr, /\[INVALID_HISTORY RECORD_INTEGRITY\]/, "fixture: and names the damaged history");
  put(f1);
  assert.equal(historyContentDigest(p.history, {}), digestF1, "fixture: F1 is back in place");

  // The seam: a coarse file clock (names and sizes), and one call, when armed, is the swap point. The sample is taken first.
  const coarse = () => names().sort().map((n) => n + ":" + statSync(join(dir, n)).size).join("|");
  let armed = false, fired = 0;
  const prints = [];
  const fingerprint = () => { const value = coarse(); prints.push(value); if (armed) { armed = false; fired += 1; atSwapPoint(put, { f0, f1, edited }); } return value; };
  const cache = new OwnerCache({ fingerprint });
  t.after(() => cache.close());

  // Warm on F1: the Write is served, and then served from the kept handle (an open that settles a side file is not kept, so up to three).
  for (let i = 0; i < 3 && cache.stats.hits === 0; i += 1) {
    const warm = await answerRequest(cache, write(), {});
    assert.equal(warm.exitCode, 0, "warming on F1, event " + (i + 1) + ": the Write is allowed: " + JSON.stringify(warm));
  }
  assert.ok(cache.stats.hits >= 1, "warm: a Write on F1 was served from the kept handle (" + cache.stats.opens + " opens, " + cache.stats.hits + " hits)");
  assert.equal(historyContentDigest(p.history, {}), digestF1, "warm: F1 is in place, unchanged by the served events");

  // The armed event. Its digest is taken (prepare), then the reuse check calls the seam: there the files are replaced.
  const before = { opens: cache.stats.opens, hits: cache.stats.hits, prints: prints.length };
  const request = write();
  armed = true;
  const reply = await answerRequest(cache, request, {});
  assert.equal(fired, 1, "the swap point was reached once");
  assert.deepEqual([cache.stats.opens - before.opens, cache.stats.hits - before.hits], [0, 1], "the reuse check passed on the kept handle: no open, one hit");
  const during = prints.slice(before.prints);
  assert.ok(during.length >= 2, "the seam was asked by the reuse check and by the re-check after the decision (" + during.length + " calls)");
  return { p, cache, reply, write, freshHook, during, digestF0, digestF1, digestEdited, allowedOnF1, refusedOnF0, refusedOnEdited };
};

test("S17 version 1 contrast: the same flow with no swap (the same F1 files written again at the swap point, byte for byte) is served from the kept handle", { skip: SKIP }, async (t) => {
  const r = await flow(t, (put, { f1 }) => put(f1));
  assert.equal(historyContentDigest(r.p.history, {}), r.digestF1, "F1 is still in place");
  assert.equal(new Set(r.during).size, 1, "the fingerprint did not change during the event");
  assert.deepEqual(r.reply, { stdout: r.allowedOnF1.stdout, stderr: emittedErr(r.allowedOnF1.stderr), exitCode: 0 }, "the allow, whole, byte for byte as a fresh hook on F1 gave it");
  // And it stays kept: the next event is a hit too.
  const opens = r.cache.stats.opens, hits = r.cache.stats.hits;
  assert.equal((await answerRequest(r.cache, r.write(), {})).exitCode, 0);
  assert.deepEqual([r.cache.stats.opens - opens, r.cache.stats.hits - hits], [0, 1], "the entry was kept: the next event is served from it");
});

test("S17 version 1 swap (MR-577 addendum 2): F1 replaced, between the reuse check and the re-check after the decision, by same-size content the fingerprint cannot tell apart and a verifying open refuses: not answered from the handle kept for F1", { skip: SKIP }, async (t) => {
  const r = await flow(t, (put, { edited }) => put(edited));
  assert.equal(historyContentDigest(r.p.history, {}), r.digestEdited, "the edited history is in place after the armed event (the swap happened and the event wrote nothing)");
  assert.equal(new Set(r.during).size, 1, "the fingerprint did not change across the swap: the reuse check and the re-check saw the same identity");
  // The answer. A fresh hook refuses this history; the kept handle (F1) allows the Write. The entry must hand the event back, with its fixed line.
  assert.notEqual(r.reply.exitCode, 0, "the Write was ALLOWED from the handle kept for F1 while a history a fresh hook refuses (INVALID_HISTORY) was in place: the re-check after the decision compared the fingerprint only. Reply: " + JSON.stringify(r.reply));
  assert.deepEqual(r.reply, { fallback: "CHANGED_DURING_DECISION" }, "the fixed hand-back, whole and alone");
  // The entry was dropped, and the next event is refused, whole, byte for byte as a fresh hook refuses this history.
  const hits = r.cache.stats.hits;
  const next = await answerRequest(r.cache, r.write(), {});
  assert.equal(r.cache.stats.hits, hits, "the kept handle is gone: no hit");
  assert.deepEqual(next, { stdout: r.refusedOnEdited.stdout, stderr: emittedErr(r.refusedOnEdited.stderr), exitCode: 2 }, "the refusal of the edited history, as a fresh hook gave it");
});

test("S17 version 1 swap to a whole other history: F1 replaced by F0 (valid, one owner event shorter) at the same point: the Write F0 does not grant is refused, not allowed from the handle kept for F1", { skip: SKIP }, async (t) => {
  const r = await flow(t, (put, { f0 }) => put(f0));
  assert.notEqual(r.during[0], r.during.at(-1), "F0 is shorter: here the fingerprint changed too");
  // The kept handle reads the history in place and refuses; a refusal is sent as decided (the re-check never changes one).
  assert.equal(r.reply.exitCode, 2, "refused: " + JSON.stringify(r.reply));
  assert.equal(r.reply.stdout, r.refusedOnF0.stdout, "the refusal's standard output, as a fresh hook on F0 gave it");
  assert.match(r.reply.stderr, NOT_GRANTED, "the refusal names the action F0 does not grant");
});
