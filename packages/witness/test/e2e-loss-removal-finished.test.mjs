// End to end with the REAL witness and CLI: `irontrellis witness remove W --accept-loss` that is cut off after its signed unbinding was
// appended and before <history>.witness.json followed it. The same command run again does only that clean-up of W's own entry, says
// so, and records nothing. A copy without the unbinding, a witness bound again and any other witness's finding are judged as before.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { CLI_BIN, cliFor, diskState, restoreFiles, scratch, snapshotFiles, startProxy, startWitnessServer } from "./e2e-harness.mjs";

const T = { timeout: 240_000 };
const types = (h) => diskState(h.history).events.map((event) => event.type);
const side = (h) => JSON.parse(readFileSync(h.history + ".witness.json", "utf8"));
const entryOf = (h, witness) => Object.values(side(h).witnesses).find((entry) => entry.verifierKey === witness.verifierKey);
const remove = (h) => ["witness", "remove", h.proxy.url, "--accept-loss", "--reason", "disk lost"];

/** Loaded before the program: at its first file call after the history grew that matches CUT_AT, the program is killed (or the call fails). */
const CUT = `import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
const { CUT_HISTORY: history, CUT_AT: at } = process.env, stat = fs.statSync, before = stat(history).size;
const meets = { append: () => true, pin: (_, args) => args.some((a) => a.startsWith(history + ".head")), side: (_, args) => args.some((a) => a.startsWith(history + ".witness.json")),
  "side write fails": (name, args) => name === "renameSync" && args[1] === history + ".witness.json" }[at];
for (const name of ["openSync", "renameSync", "linkSync", "unlinkSync"]) {
  const real = fs[name];
  fs[name] = (...args) => {
    if (stat(history).size > before && meets(name, args.map(String))) {
      if (at !== "side write fails") process.kill(process.pid, "SIGKILL");
      throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC", errno: -28, syscall: "rename" });
    }
    return real(...args);
  };
}
syncBuiltinESMExports();
`;
const cutOff = (h, at) => new Promise((done) => {
  const child = spawn(process.execPath, ["--import", pathToFileURL(h.cut).href, CLI_BIN, ...remove(h), "--json"],
    { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HISTORY: h.history, CUT_HISTORY: h.history, CUT_AT: at } });
  let stdout = "", stderr = "";
  child.stdout.on("data", (chunk) => { stdout += chunk; });
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  child.on("close", (code, signal) => { let json; try { json = JSON.parse(stdout); } catch { json = undefined; } done({ code, signal, stdout, stderr, json }); });
  child.stdin.end();
});

/** A history whose witness W holds a head that the restored copy lacks (no remembered answers: every command asks). With `second`: W2, quorum 2, which missed that head. */
async function lost(t, second = false) {
  const space = scratch("itw-loss-");
  t.after(() => space.cleanup());
  const one = await startWitnessServer(space, { name: "one.witness" }), proxy = await startProxy(space, one);
  const history = space.path("history.jsonl"), cli = cliFor(history);
  const h = { space, one, proxy, history, cli, cut: space.path("cut.mjs") };
  writeFileSync(h.cut, CUT);
  await cli.ok(["init", "--owner", "ops", "--witness", proxy.url, "--verifier-key", one.verifierKey, "--token", one.token]);
  await cli.ok(["witness", "add", proxy.url, "--verifier-key", one.verifierKey, "--token", one.token, "--cache-ms", "0"]);
  if (second) {
    h.two = await startWitnessServer(space, { name: "two.witness" });
    h.proxy2 = await startProxy(space, h.two);
    await cli.ok(["witness", "add", h.proxy2.url, "--verifier-key", h.two.verifierKey, "--token", h.two.token, "--quorum", "2"]);
  }
  await cli.ok(["agent", "create", "agent:1"]);
  await cli.ok(["witness", "sync"]);
  h.backup = snapshotFiles(history);
  if (second) h.proxy2.down = true;
  await cli.ok(["agent", "create", "agent:lost"]);
  await cli(["witness", "sync"]);
  if (second) h.proxy2.down = false;
  restoreFiles(history, h.backup);
  await stopped(h, "ROLLBACK_DETECTED");
  return h;
}
async function stopped(h, code, args = ["status"], reason) {
  const said = await h.cli(args, { json: true });
  assert.equal(said.json?.error?.code, code, said.stdout + said.stderr);
  if (reason !== undefined) assert.equal(said.json.error.context?.reason, reason, said.stdout);
  return said;
}
/** The same command again: it finishes, says so, and changes no byte of the history. */
async function finishes(h) {
  const before = readFileSync(h.history);
  const done = await h.cli.ok(remove(h), { json: true });
  assert.equal(done.json.finishedEarlierRemoval, true, done.stdout);
  assert.equal(done.json.eventId, undefined);
  assert.equal(done.json.acceptedLoss.reason, "disk lost");
  assert.ok(readFileSync(h.history).equals(before), "nothing new is recorded");
  assert.ok(!existsSync(h.history + ".witness.json") || !readFileSync(h.history + ".witness.json", "utf8").includes(h.one.verifierKey), "the side file no longer names the witness");
}

for (const at of ["append", "pin", "side"]) test("killed after the append (" + at + "): the same command finishes the removal, and a third run is refused as before", T, async (t) => {
  const h = await lost(t);
  const cut = await cutOff(h, at);
  assert.equal(cut.signal, "SIGKILL", cut.stdout + cut.stderr);
  assert.deepEqual(types(h).slice(-2), ["WITNESSES_UNBOUND", "OVERRIDE_DISPOSITION_RECORDED"]);
  await stopped(h, "ROLLBACK_DETECTED");
  await finishes(h);
  await h.cli.ok(["status"]);
  await h.cli.ok(["agent", "create", "agent:2"]);
  await h.cli.ok(["verify"]);
  const history = readFileSync(h.history);
  await stopped(h, "INVALID_INPUT", remove(h), "NO_BOUND_WITNESS_SELECTED");
  assert.ok(readFileSync(h.history).equals(history));
});

test("the side file could not be written after the append: the finding is reported, and the same command finishes the removal in words too", T, async (t) => {
  const h = await lost(t);
  const cut = await cutOff(h, "side write fails");
  assert.equal(cut.json?.error?.code, "COMMITTED_WITH_FINDING", cut.stdout + cut.stderr);
  await stopped(h, "ROLLBACK_DETECTED");
  const done = await h.cli.ok(remove(h));
  assert.match(done.stdout, /The removal of an earlier run has been finished/);
  await h.cli.ok(["status"]);
});

test("a copy from before the unbinding stays refused, with and without the side file of the cut-off run, and nothing is finished in it", T, async (t) => {
  const h = await lost(t);
  assert.equal((await cutOff(h, "side")).signal, "SIGKILL");
  const cutSide = readFileSync(h.history + ".witness.json");
  await finishes(h);
  for (const kept of [cutSide, h.backup[".witness.json"]]) {
    restoreFiles(h.history, h.backup);
    writeFileSync(h.history + ".witness.json", kept, { mode: 0o600 });
    await stopped(h, "ROLLBACK_DETECTED");
    await stopped(h, "ROLLBACK_DETECTED", ["witness", "remove", h.proxy.url]);
    // The command is the ordinary one here: without the witness's own answer it records and removes nothing.
    h.proxy.down = true;
    await stopped(h, "INVALID_INPUT", remove(h), "NO_LOSS");
    h.proxy.down = false;
    assert.ok(readFileSync(h.history).equals(h.backup[""]));
  }
});

test("without --reason: a recorded removal is finished and no comment is asked for; a copy without it stops before anything is done", T, async (t) => {
  const h = await lost(t), plain = ["witness", "remove", h.proxy.url, "--accept-loss"];
  assert.equal((await cutOff(h, "side")).signal, "SIGKILL");
  const before = readFileSync(h.history);
  const done = await h.cli.ok(plain, { json: true });
  assert.deepEqual([done.json.finishedEarlierRemoval, done.json.eventId, done.json.acceptedLoss.reason], [true, undefined, "disk lost"], done.stdout);
  assert.ok(readFileSync(h.history).equals(before), "nothing new is recorded");
  await h.cli.ok(["status"]);
  // The older copy, the witness answering: with a reason this would be the ordinary removal, which accepts the loss.
  restoreFiles(h.history, h.backup);
  await stopped(h, "OVERRIDE_REASON_REQUIRED", plain);
  assert.ok(readFileSync(h.history).equals(h.backup[""]), "nothing is recorded");
  await stopped(h, "ROLLBACK_DETECTED");
});
test("the witness was bound again after the cut-off run: the command is the ordinary removal with a new unbinding", T, async (t) => {
  const h = await lost(t);
  assert.equal((await cutOff(h, "side")).signal, "SIGKILL");
  await finishes(h);
  h.proxy.down = true;
  await h.cli.ok(["witness", "add", h.proxy.url, "--verifier-key", h.one.verifierKey, "--token", h.one.token, "--allow-offline", "--reason", "bound again"]);
  h.proxy.down = false;
  await stopped(h, "ROLLBACK_DETECTED");
  const count = types(h).filter((type) => type === "WITNESSES_UNBOUND").length;
  const done = await h.cli.ok(remove(h), { json: true });
  assert.equal(done.json.finishedEarlierRemoval, undefined);
  assert.equal(types(h).filter((type) => type === "WITNESSES_UNBOUND").length, count + 1);
});

test("a second witness that holds a later head keeps its entry and its refusal", T, async (t) => {
  const h = await lost(t, true);
  assert.equal((await cutOff(h, "side")).signal, "SIGKILL");
  const cut = snapshotFiles(h.history);
  await finishes(h);
  await h.cli.ok(["agent", "create", "agent:later"]);
  await h.cli.ok(["witness", "sync"]);
  restoreFiles(h.history, cut);
  await stopped(h, "ROLLBACK_DETECTED");
  const before = entryOf(h, h.two);
  await finishes(h);
  assert.deepEqual(entryOf(h, h.two), before, "the other witness's entry is as it was");
  const refused = await stopped(h, "ROLLBACK_DETECTED");
  assert.equal(refused.json.error.context.witness, h.proxy2.url, refused.stdout);
  await stopped(h, "ROLLBACK_DETECTED", ["agent", "create", "agent:x"]);
});
