// MR-480 (the sweep's found site, cli/src/briefing-commands.ts:391-392): brief --ack's daily cap counts today's marks from the
// operator state. An operator state that cannot be loaded (MR-479: the cache carries why; writeCache never replaces it)
// read as zero marks, so the cap never held. Now the mark is refused, named (BRIEFING_NOT_ACKNOWLEDGED, reason
// STATE_UNREADABLE), before anything is recorded. Red first: on ee58edb3 the mark past the cap is recorded.
// The harness is f25-briefing.test.mjs's (its helpers live in that test file, so the few used here are repeated).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir, userInfo } from "node:os";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs";

// MR-464 (the suite guard): this file's CLIs run with their own home, never the real profile.
isolateHome();
const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
assert.ok(fs.existsSync(resolve(here, "../dist/cli.js")), "build the packages first: pnpm -r build");
const UID = process.getuid?.() ?? -1;
const ME = userInfo().username;
const T0 = Date.parse("2026-11-30T12:00:00Z");
const HOUR = 3_600_000;

function world() {
  const dir = tracked(fs.mkdtempSync(join(tmpdir(), "mr480-ack-")));
  const root = join(dir, "root");
  for (const d of ["proc/self", "proc/sys/kernel/random", "run/systemd/sessions", "etc"]) fs.mkdirSync(join(root, d), { recursive: true });
  fs.writeFileSync(join(root, "proc/sys/kernel/random/boot_id"), "boot-1\n");
  fs.writeFileSync(join(root, "proc/self/sessionid"), "7\n");
  fs.writeFileSync(join(root, "proc/self/loginuid"), String(UID) + "\n");
  fs.writeFileSync(join(root, "run/systemd/sessions", "7"), "UID=" + UID + "\nUSER=" + ME + "\nACTIVE=1\nREMOTE=1\nTYPE=tty\nCLASS=user\nSERVICE=sshd\n");
  return { dir, root, home: join(dir, "home"), history: join(dir, "h.jsonl"), seams: { platform: "linux", root, now: T0 } };
}
function run(w, args, { tty = false } = {}) {
  const r = spawnSync(process.execPath, [BIN, ...args], { encoding: "utf8", timeout: 120_000,
    env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOME: w.home, IRONTRELLIS_HISTORY: w.history, IRONTRELLIS_TEST_F25: JSON.stringify({ ...w.seams, tty }) } });
  return { code: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}
const rewrite = (path, change) => { const c = JSON.parse(fs.readFileSync(path, "utf8")); change(c); fs.writeFileSync(path, JSON.stringify(c), { mode: 0o600 }); };
const json = (r) => { try { return JSON.parse(r.stdout); } catch { assert.fail("not JSON:\n" + r.stdout + "\n" + r.stderr); } };
const storeFile = (w) => join(w.home, "operator-records", "uid-" + UID + ".jsonl");
const acks = (w) => fs.existsSync(storeFile(w)) ? fs.readFileSync(storeFile(w), "utf8").split("\n").filter((l) => l.trim() !== "").map((l) => JSON.parse(l)).filter((l) => l.kind === "briefing-acknowledged").length : 0;
/** As f25-briefing's setup and helperRefused: a history with a decision, then an empty home holding one record of this account. */
function setup() {
  const w = world();
  for (const args of [["init"], ["agent", "create", "a1"]]) { const r = run(w, args); assert.equal(r.code, 0, args.join(" ") + ": " + r.stderr + r.stdout); }
  fs.rmSync(w.home, { recursive: true, force: true });
  fs.mkdirSync(join(w.home, "operator-records"), { recursive: true, mode: 0o700 });
  fs.chmodSync(w.home, 0o700);
  fs.appendFileSync(storeFile(w), JSON.stringify({ version: "irontrellis-operator-record/1", id: "p" + "0".repeat(31), at: new Date(T0 - HOUR).toISOString(), zone: { offset: "+00:00", name: "UTC" },
    machine: {}, account: { id: "uid:" + UID, name: ME }, scope: { history: fs.realpathSync(w.history) }, surface: "irontrellis", kind: "refused", body: {} }) + "\n", { mode: 0o600 });
  return w;
}

for (const [variant, spoil] of [
  ["not private to this account (mode 0644)", (path) => fs.chmodSync(path, 0o644)],
  ["not valid JSON", (path) => { const text = fs.readFileSync(path, "utf8"); fs.writeFileSync(path, text.slice(0, -2), { mode: 0o600 }); }],
  // MR-481 item 4: private, valid JSON, of this version, but its daily counts are not counts: the state is not loaded either.
  ["holding acks that are not a plain object (an array)", (path) => rewrite(path, (c) => { c.acks = []; })],
  ["holding a negative count", (path) => rewrite(path, (c) => { for (const day of Object.values(c.acks)) for (const id of Object.keys(day)) day[id] = -1; })],
  ["holding a count that is not an integer", (path) => rewrite(path, (c) => { for (const day of Object.values(c.acks)) for (const id of Object.keys(day)) day[id] = 99.5; })],
]) {
  test(`MR-480 brief --ack daily cap, operator state ${variant}: the count is unknown, so the mark is refused, nothing recorded`, { skip: process.platform === "win32" && "the POSIX mode case and the linux seams (f25-briefing's harness)" }, () => {
    const w = setup();
    run(w, ["status"], { tty: true });
    const state = join(w.home, "operator-state.json");
    assert.ok(fs.existsSync(state), "the status run made the operator state");
    const id = json(run({ ...w, home: join(w.dir, "probe-home") }, ["brief", "--json"])).history.historyId;
    const cache = JSON.parse(fs.readFileSync(state, "utf8"));
    cache.acks = { [new Date(T0).toISOString().slice(0, 10)]: { [id]: 100 } };
    fs.writeFileSync(state, JSON.stringify(cache), { mode: 0o600 });
    // The premise: with the state loaded, today's 100 marks hold the cap.
    const capped = json(run(w, ["brief", "--ack", "--json"]));
    assert.equal(capped.error?.context?.reason, "DAILY_LIMIT", JSON.stringify(capped).slice(0, 400));
    const before = acks(w);
    spoil(state);
    const bytes = fs.readFileSync(state);
    const r = run(w, ["brief", "--ack", "--json"]);
    assert.equal(acks(w), before, "nothing was recorded (ee58edb3: the mark past the cap was recorded)");
    assert.deepEqual(fs.readFileSync(state), bytes, "the operator state is left as it is");
    const refused = json(r);
    assert.equal(refused.error?.code, "BRIEFING_NOT_ACKNOWLEDGED", JSON.stringify(refused).slice(0, 400));
    assert.equal(refused.error.context.reason, "STATE_UNREADABLE");
    assert.equal(refused.error.outcome, "Nothing was recorded.");
    assert.notEqual(r.code, 0);
  });
}

test("MR-481 item 4 control: an operator state with NO acks field reads as no marks yet: the mark is recorded", { skip: process.platform === "win32" && "the linux seams (f25-briefing's harness)" }, () => {
  const w = setup();
  run(w, ["status"], { tty: true });
  const state = join(w.home, "operator-state.json");
  rewrite(state, (c) => { delete c.acks; });
  const before = acks(w);
  const r = json(run(w, ["brief", "--ack", "--json"]));
  assert.equal(r.error, undefined, JSON.stringify(r).slice(0, 400));
  assert.equal(acks(w), before + 1, "the mark was recorded");
});
