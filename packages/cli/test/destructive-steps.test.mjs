// A step that a refusal or a warning prints is followed as it stands. These rows follow the printed steps in the states where an
// earlier text said "remove" or "restore" on a wrong guess, and check that the key, the history and its side files stay whole.
import test from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, existsSync, readFileSync, readdirSync, renameSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as core from "@ramex-labs/irontrellis";
import { runBounded } from "./support/bounded-child.mjs";
import { isolateHome } from "./support/home-env.mjs";
import { runPrinted } from "./support/printed-command.mjs";
import { helperApprovedEnv } from "./support/windows-helper.mjs";
import { haveOpenSsh, scratchDir, startSshAgent } from "../../core/test/helpers/ssh-agent.mjs";
isolateHome();

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)));

/** A folder with a history path in it (a ' in the name: the quoting counts), and the command line on that history. */
function place(t, extraEnv = {}) {
  const dir = scratchDir(t, "itds-"), history = join(dir, "h's.jsonl");
  const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", IRONTRELLIS_HISTORY: history, ...helperApprovedEnv(), ...extraEnv, IT_NODE: process.execPath, IT_BIN: BIN };
  const cli = async (...args) => { const r = await runBounded(process.execPath, [BIN, ...args], { env, stdio: ["ignore", "pipe", "pipe"] }); return { ...r, text: r.stdout + r.stderr }; };
  const ok = async (...args) => { const r = await cli(...args); assert.equal(r.code, 0, args.join(" ") + "\n" + r.text); return r; };
  const files = () => Object.fromEntries(readdirSync(dir).filter((name) => name.startsWith("h's")).sort().map((name) => [name, readFileSync(join(dir, name)).toString("base64")]));
  return { dir, history, env, cli, ok, files };
}
/** No instruction to remove, delete, replace or restore a file ("do not remove" is none). */
const noRemoval = (text) => assert.doesNotMatch(text.replace(/\b(?:[Dd]o not|[Nn]ever) (?:remove|delete|replace|restore)\b/g, ""), /\b(?:remove (?:it|the (?:stale|existing|key|next-key|file|plan))|delete it|restore (?:it|the history|the latest copy))\b/i);

test("owner recover with the default next-key file: owner status and doctor say to keep it, and after every printed step the owner can write", haveOpenSsh ? {} : { skip: "OpenSSH is not installed" }, async (t) => {
  const agent = await startSshAgent(t, scratchDir(t, "itra-")), h = place(t, { SSH_AUTH_SOCK: agent.socket });
  const keyPath = core.ownerKeyPathFor(h.history), nextPath = core.nextOwnerKeyPathFor(h.history), policy = join(h.dir, "policy.json");
  await h.ok("init", "--no-next-key", "--reason", "test: the next key comes with the rotation");
  writeFileSync(policy, JSON.stringify({ threshold: 1, recovery: "COMMITTED_NEXT_KEYS", acknowledged: "SINGLE_SIGNER" }));
  await h.ok("owner", "rotate-key", "--owner-policy", policy);
  renameSync(keyPath, join(h.dir, "lost.json"));
  await h.ok("owner", "recover", "--next-key", nextPath, "--new-next-public-key", core.generateKeyPair("ed25519", "x").credential, "--yes", "--reason", "test: the owner key is lost");
  assert.ok(existsSync(nextPath) && !existsSync(keyPath), "the setup: the next-key file is the only file here with the key in force");
  const held = JSON.parse(readFileSync(nextPath, "utf8")).credential;

  const status = (await h.ok("owner", "status")).stdout;
  assert.match(status, /WARNING {2}It may be your only way to sign: .*owner-next-key\.json names an owner key in force, and .*owner-key\.json is missing\. Keep every key file in place\./);
  noRemoval(status);
  const doctor = JSON.parse((await h.cli("doctor", "--offline", "--json")).stdout).findings.find((f) => f.code === "NEXT_KEY_STALE");
  assert.match(doctor.fix, /^keep the key files in place; check irontrellis owner status/);
  noRemoval(doctor.message + " " + doctor.fix);

  const lines = status.split("\n").filter((line) => /^(?:irontrellis|ssh-add) /.test(line));
  assert.equal(lines.length, 3, "signer to-ssh, ssh-add, signer ref: " + status);
  for (const line of lines) {
    const r = runPrinted(line, { cwd: h.dir, env: { ...h.env, ...agent.env }, define: line.startsWith("irontrellis ") ? { irontrellis: "bin" } : {} });
    assert.equal(r.status, 0, line + "\n" + r.stdout + r.stderr);
  }
  await h.ok("agent", "create", "bea");
  await h.ok("signer", "test", "--key", "current");
  // Now both files name the key; the next-key file still is the only one that holds it.
  const after = (await h.ok("owner", "status")).stdout;
  assert.match(after, /names an owner key in force\. It may be your only way to sign\. Keep both files in place\./);
  noRemoval(after);
  assert.equal(after.split("\n").filter((line) => /^(?:irontrellis|ssh-add) /.test(line)).length, 0, "nothing more to do");
  assert.equal(JSON.parse(readFileSync(nextPath, "utf8")).credential, held);
});

test("a second init on a live history, and an output file that is there: the step says to leave it, and nothing changes", async (t) => {
  const h = place(t);
  await h.ok("init");
  const before = h.files(), again = await h.cli("init");
  assert.equal(again.code, 1);
  assert.match(again.text, /^error: HISTORY_EXISTS/m);
  assert.match(again.text, /Leave it and its companion files untouched: it may be your live history/);
  noRemoval(again.text);
  assert.deepEqual(h.files(), before);
  await h.ok("--history", h.history, "status");
  const out = await h.cli("signer", "to-ssh", "--key", "current", "--out", core.nextOwnerKeyPathFor(h.history));
  assert.match(out.text, /^error: FILE_EXISTS/m);
  assert.match(out.text, /Leave it in place: it may hold a key in use\. Choose another path/);
  noRemoval(out.text);
  assert.deepEqual(h.files(), before);
});

test("a check that fails and a damaged line: the text says to read the code and keep the file, never to put a copy in its place", async (t) => {
  const h = place(t);
  await h.ok("init");
  const before = h.files(), anchor = await h.cli("verify", "--require-anchor");
  assert.equal(anchor.code, 1);
  assert.match(anchor.text, /VERIFICATION_FAILED/);
  noRemoval(anchor.text);
  assert.deepEqual(h.files(), before, "the history that only lacks an anchor is whole");
  writeFileSync(h.history, readFileSync(h.history, "utf8").slice(0, -20)); // a line cut off
  const cut = await h.cli("status");
  assert.match(cut.text, /INVALID_HISTORY/);
  assert.match(cut.text, /Put nothing in its place before you know what failed/);
  noRemoval(cut.text);
});

test("every surface's rows for these refusals keep the file, and every guide section a step names is there", async () => {
  const { REFUSAL_ROWS_BY_SURFACE } = await import("../../core/dist/refusal-rows-data.js"), root = fileURLToPath(new URL("../../../", import.meta.url));
  let seen = 0;
  for (const [surface, rows] of Object.entries(REFUSAL_ROWS_BY_SURFACE)) for (const [code, row] of Object.entries(rows)) {
    const text = (row.meaning ?? "") + " " + (row.next ?? row);
    if (["HISTORY_EXISTS", "FILE_EXISTS", "COSIGN_FILE_EXISTS", "KEY_EXISTS", "VERIFICATION_FAILED", "INVALID_HISTORY"].includes(code)) { noRemoval(text); seen += 1; }
    if (code === "VERIFICATION_FAILED") assert.match(text, /Read the failure code and any check details\. Keep the history and its side files unchanged\./); // verify names the code; its step is in REFUSALS.md
    if (["HISTORY_LIMIT", "CAPACITY_CONTROL_ONLY"].includes(code) && surface !== "mcp-client") assert.match(text, /Keep (?:this history|it, and start).*at a fresh path/s, surface + " " + code);
    for (const [, page, heading] of text.matchAll(/((?:docs|packages)\/[\w./-]+\.md), "([^"]+)"/g)) {
      const headings = readFileSync(join(root, page), "utf8").split("\n").filter((line) => /^#+ /.test(line)).map((line) => line.replace(/^#+ (?:[\d.]+ )?/, ""));
      assert.ok(headings.includes(heading), surface + " " + code + ": no section \"" + heading + "\" in " + page);
    }
  }
  assert.ok(seen >= 8, "the rows were read: " + seen);
});

test("an older copy put back: doctor does not say to remove the next-key file, and it is the next key of the newer copy", async (t) => {
  const h = place(t), sides = [h.history, h.history + ".head"];
  await h.ok("init");
  const older = sides.map((file) => readFileSync(file));
  await h.ok("owner", "rotate-key");
  const newer = sides.map((file) => readFileSync(file));
  sides.forEach((file, i) => writeFileSync(file, older[i]));
  const found = JSON.parse((await h.cli("doctor", "--offline", "--json")).stdout).findings.find((f) => f.code === "NEXT_KEY_UNCOMMITTED");
  assert.match(found.fix, /^keep this file where it is: it may belong to a newer copy of this history/);
  noRemoval(found.message + " " + found.fix);
  sides.forEach((file, i) => writeFileSync(file, newer[i]));
  assert.equal(JSON.parse((await h.ok("owner", "status", "--json")).stdout).nextKeyFile.state, "COMMITTED");
  await h.ok("owner", "rotate-key"); // and it still replaces the owner key
});

test("init where the keys of a history that is away still lie: the step says to leave them, and that history can be put back and written", async (t) => {
  const h = place(t), keyPath = core.ownerKeyPathFor(h.history), nextPath = core.nextOwnerKeyPathFor(h.history), sides = ["", ".head", ".state", ".state.journal"].map((end) => h.history + end);
  await h.ok("init");
  const away = sides.filter((file) => existsSync(file));
  for (const file of away) renameSync(file, file + ".away");
  for (const hide of [undefined, keyPath]) { // the owner key file in the way, then only the next-key file
    if (hide !== undefined) renameSync(hide, hide + ".away");
    const before = h.files(), refused = await h.cli("init");
    assert.match(refused.text, /^error: KEY_EXISTS/m);
    assert.match(refused.text, /The requested key path is occupied: .*Leave it in place/s);
    assert.match(refused.text, /For a separate new history, use a fresh private directory/);
    assert.match(refused.text, /Before anything is changed, check which key it is and who holds it/);
    noRemoval(refused.text);
    assert.deepEqual(h.files(), before);
  }
  for (const file of [...away, keyPath]) renameSync(file + ".away", file);
  assert.ok(existsSync(nextPath));
  await h.ok("agent", "create", "bea");
});

test("the writer lock is held: the step says to leave the lock in place, and it is still there", async (t) => {
  const h = place(t), lock = h.history + ".writer-lock";
  await h.ok("init");
  writeFileSync(lock, JSON.stringify({ pid: 1, hostname: "elsewhere.example", createdAt: Date.now() }));
  const busy = await h.cli("agent", "create", "bea");
  assert.equal(busy.code, 1);
  assert.match(busy.text, /If the lock stays, leave it in place and follow "Stale writer lock" in docs\/OPERATOR\.md, "Incident playbook"/);
  noRemoval(busy.text);
  assert.ok(existsSync(lock));
});

test("a pin that was left behind, and a file that is behind its pin: the step is to compare first, and the pin put back opens the history again", async (t) => {
  const h = place(t), pin = h.history + ".head";
  await h.ok("init");
  await h.ok("agent", "create", "bea");
  const whole = readFileSync(h.history, "utf8");
  renameSync(pin, pin + ".left");
  const missing = await h.cli("status");
  renameSync(pin + ".left", pin);
  await h.ok("status");
  writeFileSync(h.history, whole.split("\n").slice(0, -2).join("\n") + "\n"); // the last event is gone
  const behind = await h.cli("status");
  for (const r of [missing, behind]) {
    assert.match(r.text, /^error: ROLLBACK_DETECTED/m);
    assert.match(r.text, /Stop writers\. Keep the history, its pin and its anchors as they are.*Leave the pin unchanged until that is settled: docs\/OPERATOR\.md/s);
    assert.doesNotMatch(r.text, /accept-rollback/);
    noRemoval(r.text.replace("Restore a verified copy that contains the pinned head", "")); // the row's next step stops writers and preserves first
  }
  writeFileSync(h.history, whole);
  await h.ok("agent", "create", "cleo");
});

test("a witness state file that cannot be read: the step says to keep it", async (t) => {
  const h = place(t), side = h.history + ".witness.json";
  await h.ok("init");
  writeFileSync(side, "{", { mode: 0o600 });
  const r = await h.cli("agent", "create", "bea");
  assert.match(r.text, /^error: WITNESS_UNREADABLE/m);
  assert.match(r.text, /Stop writers, keep it untouched and make a private copy of it\..*Ask for help before you replace or move it/s);
  assert.doesNotMatch(r.text, /move it aside|remove it|Repair or restore/);
  noRemoval(r.text);
  assert.equal(readFileSync(side, "utf8"), "{");
});

test("migrate with another override than its plan: the step keeps the plan, and another target works", { skip: process.platform === "win32" && "the kill worker needs POSIX signals" }, async (t) => {
  const h = place(t), source = join(h.dir, "legacy.jsonl"), target = join(h.dir, "target.jsonl"), other = join(h.dir, "other.jsonl"), plan = target + ".migration-plan.json";
  copyFileSync(fileURLToPath(new URL("../../reference-0.2/tests/fixtures/handover-history.jsonl", import.meta.url)), source);
  const accept = ["--accept-unpinned-source", "--reason", "test: the legacy fixture has no pinned head"];
  const killed = await runBounded(process.execPath, [fileURLToPath(new URL("./migrate-kill-worker.mjs", import.meta.url)), "plan-written", "migrate", source, target, ...accept], { env: h.env, stdio: ["ignore", "pipe", "pipe"] });
  assert.match(killed.stdout, /^CUT plan-written$/m);
  const planned = readFileSync(plan, "utf8");
  const refused = await h.cli("migrate", source, target, "--no-next-key", ...accept);
  assert.match(refused.text, /^error: MIGRATION_UNSUPPORTED/m);
  assert.match(refused.text, /or keep the plan and migrate to another target; nothing was written/);
  noRemoval(refused.text);
  await h.ok("migrate", source, other, "--no-next-key", ...accept);
  assert.equal(readFileSync(plan, "utf8"), planned);
});

test("the shared operator store is there already: nobody is sent to remove it or to run init again", async () => {
  const { writeCliError } = await import("../dist/error-output.js"), { CliError } = await import("../dist/history.js"), { style } = await import("../dist/output.js");
  for (const passes of [true, false]) {
    let text = "";
    const argv = ["operator-store", "init", "--shared", "--group", "staff"], add = (chunk) => { text += chunk; };
    writeCliError(new CliError("OPERATOR_STORE_NOT_INITIALIZED", undefined, { reason: "ALREADY_PRESENT", folder: "/var/lib/irontrellis/operator-records", passes }), { argv, json: false, style: style({ isTTY: false, env: {} }, false), io: { stdout: add, stderr: add }, commandName: () => "operator-store" });
    assert.match(text, /\[ALREADY_PRESENT\][\s\S]*Next: Run irontrellis operator-store status\..*Use the shared store only if it is listed and passes its checks\. .*Keep the folder\./);
    assert.doesNotMatch(text, /removes? the folder|start again|operator-store init/);
  }
});

test("doctor: a witness policy file that is missing, and a key file that is no usable reference: the variable stays set and the file is kept", { skip: process.platform === "win32" && "file modes are POSIX" }, async (t) => {
  const h = place(t), keyPath = core.ownerKeyPathFor(h.history), find = (r, code) => { const f = JSON.parse(r.stdout).findings.find((x) => x.code === code); assert.ok(f, code + "\n" + r.stdout); return f; };
  await h.ok("init");
  const policy = await runBounded(process.execPath, [BIN, "doctor", "--offline", "--json"], { env: { ...h.env, IRONTRELLIS_WITNESS_POLICY: join(h.dir, "no-policy.json") }, stdio: ["ignore", "pipe", "pipe"] });
  assert.match(find(policy, "WITNESS_POLICY_MISSING").fix, /^ask the administrator who set the variable to restore the file; keep the variable set/);
  writeFileSync(keyPath, readFileSync(keyPath, "utf8").slice(0, 60)); // a damaged key file
  const { fix } = find(await h.cli("doctor", "--offline", "--json"), "REFERENCE_REFUSED");
  assert.match(fix, /^keep the file, make a private copy and compare it with your own record of the reference: it can be a damaged key file\./);
  assert.doesNotMatch(fix, /replace it/);
});
