// Trial walk W4-1 (26 December 2026): a prohibition was recorded, refused calls as it should, and no reading command named it;
// the briefing called it "Authority granted". Whoever re-created the history from what the commands show lost it.
// Build first (pnpm build).
import test from "node:test";
import assert from "node:assert/strict";
import { runBounded } from "./support/bounded-child.mjs";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs";
import { nextPrepared, start, twoOfTwo } from "./support/cosign-fixture.mjs";
isolateHome();

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(existsSync(resolve(here, "../dist/cli.js")), "build the package first: pnpm build");

const run = (args, env = {}) => runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", ...env } })
  .then(({ code, stdout, stderr }) => ({ code, stdout, stderr }));
const ok = async (args, env) => { const r = await run(args, env); assert.equal(r.code, 0, args.join(" ") + "\n" + r.stdout + "\n" + r.stderr); return r.stdout; };
const json = async (args, env) => JSON.parse(await ok([...args, "--json"], env));
/** ann holds desk-all, bob holds other; a history of its own. */
async function desk(t) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-prohibitions-")));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const env = { IRONTRELLIS_HISTORY: join(dir, "h.jsonl"), IRONTRELLIS_HOME: join(dir, "home") };
  await ok(["init", "--owner", "operations"], env);
  for (const a of ["ann", "bob"]) await ok(["agent", "create", a], env);
  await ok(["grant", "desk-all", "--to", "ann", "--actions", "read_note,delete_note", "--resources", "desk", "--expires", "2099-06-01T00:00:00Z", "--delegable", "1"], env);
  await ok(["grant", "other", "--to", "bob", "--actions", "read_note", "--resources", "desk", "--expires", "+20d"], env);
  return env;
}
const prohibit = (id, ...more) => ["prohibit", id, "--actions", "delete_note", "--resources", "desk", ...more];
const flat = (text) => text.replace(/\s+/g, " ");

test("brief: a recorded and a withdrawn prohibition are named as what they are, not as a grant; permissions keep their words", async (t) => {
  const env = await desk(t);
  await ok(prohibit("no-delete", "--root", "desk-all", "--expires", "+2d"), env);
  const base = (await json(["brief"], env)).through.position;
  const recorded = flat(await ok(["brief", "--from", String(base - 1)], env));
  assert.match(recorded, /A prohibition was recorded \(position \d+\)\./);
  assert.doesNotMatch(recorded, /Authority granted/);
  await ok(["revoke", "no-delete"], env);
  await ok(["revoke", "other"], env);
  const withdrawn = flat(await ok(["brief", "--from", String(base)], env));
  assert.match(withdrawn, /A prohibition was withdrawn \(position \d+\)\./);
  assert.equal(withdrawn.match(/Authority revoked \(position \d+\)\./g)?.length, 1, "the permission's withdrawal keeps its words");
  const items = (await json(["brief", "--from", String(base - 1)], env)).decisions;
  assert.deepEqual(items.map((i) => [i.kind, i.prohibition]), [["authority-granted", true], ["authority-revoked", true], ["authority-revoked", undefined]]);
});

test("brief: many grants and many prohibitions are two lines with a count each", async (t) => {
  const env = await desk(t);
  const base = (await json(["brief"], env)).through.position;
  for (let i = 0; i < 6; i += 1) { await ok(prohibit("no-" + i, "--global"), env); await ok(["grant", "g-" + i, "--to", "ann", "--actions", "read_note", "--resources", "desk", "--expires", "+1d"], env); }
  const text = flat(await ok(["brief", "--from", String(base)], env));
  assert.match(text, /A prohibition was recorded: 6 times \(positions /);
  assert.match(text, /Authority granted: 6 times \(positions /);
});

test("cosign: the other owner reads that the event records a prohibition; for a permission nothing is added", async (t) => {
  const h = await twoOfTwo(t);
  const seen = new Set();
  const shown = async (args) => {
    const job = start([...args, "--history", h.history, "--cosign-dir", h.cosignDir]);
    const prepared = await nextPrepared(h.cosignDir, seen, job);
    const r = await run(["cosign", prepared, "--key", h.o2File, "--yes"]);
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.equal((await job.done).code, 0, job.stderr());
    return r.stdout + r.stderr;
  };
  await shown(["agent", "create", "ann"]);
  assert.match(await shown(["prohibit", "no-delete", "--actions", "delete_note", "--resources", "desk", "--global"]), /^ {2}records {4}a prohibition, not a permission$/m);
  assert.doesNotMatch(await shown(["grant", "g", "--to", "ann", "--actions", "read_note", "--resources", "desk", "--expires", "+1d"]), /a prohibition, not a permission/);
});

test("status lists the prohibitions in force: id, what, where, whom, under which root or global, until when; the count stays", async (t) => {
  const env = await desk(t);
  await ok(["prohibit", "no-delete", "--actions", "delete_note", "--resources", "desk", "--global"], env);
  await ok(prohibit("ann-not", "--root", "desk-all", "--subject", "ann", "--expires", "2099-01-01T00:00:00Z"), env);
  await ok(prohibit("later", "--global", "--not-before", "2098-01-01T00:00:00Z"), env);
  await ok(prohibit("short", "--global", "--expires", "2098-06-01T00:00:00Z"), env);
  await ok(prohibit("dropped", "--root", "desk-all", "--expires", "+2d"), env);
  await ok(["revoke", "dropped"], env);
  const text = await ok(["status"], env);
  assert.match(text, /^Prohibitions in force \(4\)$/m);
  assert.match(text, /^ {2}no-delete — delete_note on desk · every agent · global · no end$/m);
  assert.match(text, /^ {2}ann-not — delete_note on desk · only ann · under desk-all · until 2099-01-01T00:00:00\.000Z$/m);
  assert.match(text, /^ {2}later — .* · global · starts 2098-01-01T00:00:00\.000Z · no end$/m);
  assert.match(text, /^ {2}prohibitions counts every prohibition ever recorded: 1 of them ended or was revoked/m);
  assert.doesNotMatch(text, /dropped/);
  const value = await json(["status"], env);
  assert.equal(value.counts.prohibitions, 5, "the present field stays as it is");
  assert.deepEqual(value.prohibitionsInForce.map((p) => p.authorityId), ["no-delete", "ann-not", "later", "short"]);
  assert.deepEqual([value.prohibitionsInForce[1].scope, value.prohibitionsInForce[1].rootAuthorityId, value.prohibitionsInForce[1].subjectActorId], ["ROOT", "desk-all", "ann"]);
  assert.deepEqual((await json(["status", "--at", String(Date.parse("2098-07-01"))], env)).prohibitionsInForce.map((p) => p.authorityId), ["no-delete", "ann-not", "later"], "an ended one is not in force");
});

test("status: at most 20 prohibitions, then how many more and the command that lists them all; none says nothing", async (t) => {
  const env = await desk(t);
  const none = await ok(["status"], env);
  assert.doesNotMatch(none, /Prohibitions in force/);
  assert.deepEqual((await json(["status"], env)).prohibitionsInForce, []);
  for (let i = 0; i < 22; i += 1) await ok(prohibit("no-" + i, "--global"), env);
  const text = await ok(["status"], env);
  assert.equal(text.match(/^ {2}no-\d+ — /gm).length, 20);
  assert.match(text, /^ {2}and 2 more \(irontrellis status --json lists them all\)$/m);
  assert.equal((await json(["status"], env)).prohibitionsInForce.length, 22);
});

test("handover names the prohibitions that apply to this agent, and what it names is what refuses the call", async (t) => {
  const env = await desk(t);
  const now = Date.now(), hour = 3_600_000, at = (h) => String(now + h * hour);
  await ok(prohibit("all", "--global", "--expires", at(2)), env);
  await ok(prohibit("only-bob", "--global", "--subject", "bob", "--expires", at(4)), env);
  await ok(prohibit("desk-root", "--root", "desk-all", "--expires", "+2d"), env);
  const named = async (agent, ...more) => ((await json(["handover", agent, ...more], env)).prohibitions ?? []).map((p) => p.authorityId);
  assert.deepEqual(await named("ann"), ["all", "desk-root"]);
  assert.deepEqual(await named("bob"), ["all", "only-bob"], "bob holds nothing under desk-all");
  const text = await ok(["handover", "ann"], env);
  assert.match(text, /^Prohibitions that apply to ann \(2\)\n {2}all — delete_note on desk · every agent · global · until \S+Z\n {2}desk-root — .* · under desk-all · until \S+Z$/m);
  // One an agent issued under its own permission ends with that permission (authority.ts prohibitionIsActive).
  await ok(["delegate", "to-bob", "--parent", "desk-all", "--from", "ann", "--to", "bob", "--actions", "delete_note", "--resources", "desk", "--expires", "+1d"], env);
  await ok(prohibit("from-ann", "--root", "desk-all", "--from", "ann", "--anchor", "desk-all", "--expires", "+1d"), env);
  assert.deepEqual(await named("bob"), ["all", "only-bob", "desk-root", "from-ann"]);
  const code = async (h) => JSON.parse((await run(["authorize", "--actor", "bob", "--action", "delete_note", "--resource", "desk", "--at", at(h), "--json"], env)).stdout).evidence.code;
  // The global ones end by themselves here: each step leaves one name fewer, and the call stays refused.
  for (const [h, left] of [[1, ["all", "only-bob", "desk-root", "from-ann"]], [3, ["only-bob", "desk-root", "from-ann"]], [5, ["desk-root", "from-ann"]]]) {
    assert.deepEqual(await named("bob", "--at", at(h)), left);
    assert.equal(await code(h), "PROHIBITED", left.join());
  }
  await ok(["revoke", "desk-root"], env);
  assert.equal(await code(5), "PROHIBITED", "from-ann alone refuses");
  await ok(["revoke", "desk-all"], env);
  assert.deepEqual(await named("bob", "--at", at(5)), []);
  assert.match(await ok(["handover", "bob", "--at", at(5)], env), /^Prohibitions that apply to bob \(0\)\n {2}none$/m);
});

test("handover shows a permission's own limits, so that it can be recorded anew as it was", async (t) => {
  const env = await desk(t);
  await ok(["grant", "pay", "--to", "ann", "--actions", "pay", "--resources", "vendor", "--expires", "2099-01-01T00:00:00Z", "--max-amount", "50", "--max-cumulative", "200", "--max-transactions", "9", "--delegable", "2"], env);
  await ok(["grant", "both", "--to", "ann", "--actions", "pay", "--resources", "vendor", "--expires", "2099-01-01T00:00:00Z", "--requires", "other", "--no-independent"], env);
  const text = await ok(["handover", "ann"], env);
  assert.match(text, /^ {2}pay — pay on vendor · from operations · expires 2099-01-01T00:00:00\.000Z · max amount 50 · max cumulative 200, 0 used · max transactions 9, 0 used · delegable 2 deep · a successor needs a fresh grant$/m);
  assert.match(text, /^ {2}both — .* · requires other · intersection partner only · a successor needs a fresh grant$/m);
});

test("prohibit refuses a name with * or ?: names are literal, so it would stop nothing; --literal records it, and status says what it stops", async (t) => {
  const env = await desk(t);
  for (const args of [["--actions", "*", "--resources", "*"], ["--actions", "delete_note", "--resources", "des?"]]) {
    const r = await run(["prohibit", "stop", ...args, "--global"], env);
    assert.equal(r.code, 1, r.stdout + r.stderr); // a usage error; 2 means DENY
    assert.match(flat(r.stderr), /looks like a pattern, but names are taken literally: this prohibition would stop only what is called exactly that\. Name each action and each resource\. To stop an agent at once, end its sessions: irontrellis epoch advance <agent> --from <current> --to <next>\. Then read irontrellis handover <agent> before you revoke anything/);
  }
  assert.equal((await json(["status"], env)).counts.prohibitions, 0, "nothing was recorded");
  await ok(["prohibit", "odd", "--actions", "delete_note,*", "--resources", "*", "--global", "--literal"], env);
  await ok(["authorize", "--actor", "ann", "--action", "delete_note", "--resource", "desk"], env); // exit 0: allowed all the same
  assert.match(await ok(["status"], env), /^ {2}odd — .*\n {4}\* stops only the action called \*\n {4}\* stops only calls on the resource called \*$/m);
});

test("grant with * is recorded, and says that the name is taken literally", async (t) => {
  const env = await desk(t);
  const r = await run(["grant", "star", "--to", "ann", "--actions", "read_note", "--resources", "doc:*", "--expires", "+1d"], env);
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stderr, /^NOTICE: names are taken literally: "doc:\*" covers only what has exactly that name\.$/m);
  const plain = await run(["grant", "plain", "--to", "ann", "--actions", "read_note", "--resources", "doc", "--expires", "+1d"], env);
  assert.doesNotMatch(plain.stderr, /literally/);
});

test("prohibit refuses an end that has already passed, with the time as read and the present time; nothing is recorded", async (t) => {
  const env = await desk(t);
  const r = await run(prohibit("stop", "--global", "--expires", "2025-01-31"), env);
  assert.equal(r.code, 1, r.stdout + r.stderr); // a usage error; 2 means DENY
  assert.match(flat(r.stderr), /--expires was read as 2025-01-31T00:00:00\.000Z, and now is 20\d\d-\d\d-\d\dT[\d:.]+Z: that end has already passed, so this prohibition would stop nothing\./);
  assert.equal((await json(["status"], env)).counts.prohibitions, 0, "nothing was recorded");
  await ok(prohibit("stop", "--global", "--expires", "+1d"), env);
  assert.equal((await json(["status"], env)).prohibitionsInForce.length, 1);
});

test("prohibit: a relative --expires is read only once, so the end that was checked is the end that is recorded", async (t) => {
  const env = await desk(t);
  // The clock steps back two hours between two readings of the same option; with a second reading a past end would be recorded.
  const clock = join(tracked(mkdtempSync(join(tmpdir(), "irontrellis-clock-"))), "clock.mjs");
  writeFileSync(clock, 'const real = Date.now; let read = 0; Date.now = () => (/\\bparseTime\\b/.test(new Error().stack) && (read += 1) > 1 ? real() - 7_200_000 : real());\n');
  t.after(() => rmSync(dirname(clock), { recursive: true, force: true, maxRetries: 10 }));
  const r = await runBounded(process.execPath, ["--import", pathToFileURL(clock).href, BIN, ...prohibit("stop", "--global", "--expires", "+1h")], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", ...env } });
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.deepEqual((await json(["status"], env)).prohibitionsInForce.map((p) => p.authorityId), ["stop"]);
});

test("handover names the permissions that start later: revoking only the live ones leaves them, and they become ALLOW", async (t) => {
  const env = await desk(t);
  assert.equal((await json(["handover", "ann"], env)).permissionsStartingLater, undefined);
  assert.doesNotMatch(await ok(["handover", "ann"], env), /start later/);
  await ok(["grant", "next-year", "--to", "ann", "--actions", "pay", "--resources", "vendor", "--not-before", "2098-01-01T00:00:00Z", "--expires", "2099-01-01T00:00:00Z", "--max-amount", "50"], env);
  assert.match(await ok(["handover", "ann"], env), /^Permissions of ann that start later \(1\)\n {2}next-year — pay on vendor · from operations · starts 2098-01-01T00:00:00\.000Z · expires 2099-01-01T00:00:00\.000Z · max amount 50$/m);
  const later = async (...more) => (await json(["handover", "ann", ...more], env)).permissionsStartingLater?.map((g) => [g.authorityId, g.startsAt]);
  assert.deepEqual(await later(), [["next-year", Date.parse("2098-01-01")]]);
  assert.equal(await later("--at", "2098-02-01T00:00:00Z"), undefined, "once it has started, it stands among the live ones");
  await ok(["revoke", "next-year"], env);
  assert.equal(await later(), undefined);
});
