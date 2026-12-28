// The "Next:" line and the texts beside it, as an operator meets them with the real command. A next step must agree with the
// sentence above it, must be possible in that state, and must never tell anybody to delete a key. Build first (pnpm build).
import "../../../scripts/test-runner-only.mjs";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { appendFileSync, chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { spawnSyncBounded } from "./support/bounded-child.mjs";
import { nthPrepared, start, twoOfTwo, waitFor } from "./support/cosign-fixture.mjs";
import { isolateHome } from "./support/home-env.mjs";
import { recoverable } from "./support/recovery-fixture.mjs";
import { IronTrellisError } from "@ramex-labs/irontrellis";
isolateHome();

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const run = (args, env = {}) => {
  const r = spawnSyncBounded(process.execPath, [BIN, ...args], { encoding: "utf8", input: "", env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", ...env } }, 60_000);
  let value; try { value = JSON.parse(r.stdout); } catch { value = undefined; }
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, value };
};
const ok = (r) => { assert.equal(r.code, 0, r.stdout + r.stderr); return r; };
const scratch = (t) => { const dir = realpathSync(mkdtempSync(join(tmpdir(), "irontrellis-next-"))); t.after(() => rmSync(dir, { recursive: true, force: true })); return dir; };
const DELETE = /\b(remove|delete|destroy)\b/i;

test("KEY_EXISTS: the key file in the way is moved aside, by its exact name, and never deleted", (t) => {
  const dir = scratch(t), other = join(dir, "other.jsonl"), rotated = join(dir, "rotated.jsonl"), offline = join(dir, "offline-next-key.json");
  ok(run(["init", "--history", other]));
  ok(run(["init", "--history", rotated]));
  renameSync(rotated + ".owner-next-key.json", offline);
  copyFileSync(other + ".owner-next-key.json", rotated + ".owner-next-key.json");
  const cases = [
    [join(dir, "a.jsonl") + ".owner-key.json", ["init", "--history", join(dir, "a.jsonl")]],
    [join(dir, "b.jsonl") + ".owner-next-key.json", ["init", "--history", join(dir, "b.jsonl")]],
    [rotated + ".owner-next-key.json", ["owner", "rotate-key", "--next-key", offline, "--history", rotated]],
  ];
  for (const [file, args] of cases) {
    if (!existsSync(file)) writeFileSync(file, "a key of somebody", { mode: 0o600 });
    const before = readFileSync(file, "utf8"), text = run(args), json = run([...args, "--json"]);
    assert.deepEqual([text.code, json.code, json.value?.error?.code], [1, 1, "KEY_EXISTS"], json.stdout + json.stderr);
    assert.ok(text.stderr.includes("  keyPath: " + JSON.stringify(file) + "\n  Next: Leave " + JSON.stringify(basename(file)) + " (its full path: keyPath) in place. Before anything is changed, check which key it is and who holds it: "), text.stderr);
    assert.ok(text.stderr.includes("Only if no history and no pending key change uses it, move it aside under another name and keep it (it may be the only copy of a key), then run the command again. If one uses it, leave it where it is."), text.stderr);
    assert.ok(json.value.error.nextStep.startsWith("Leave " + JSON.stringify(basename(file)) + " (its full path: keyPath) in place. Before anything is changed"), json.value.error.nextStep);
    assert.doesNotMatch(text.stderr, DELETE);
    assert.equal(readFileSync(file, "utf8"), before);
  }
  const uncommitted = run(["doctor", rotated, "--offline", "--json"]).value.findings.find((f) => f.code === "NEXT_KEY_UNCOMMITTED");
  assert.match(uncommitted.fix, /^keep this file where it is: .*and you know that this key is yours, you can commit it: irontrellis owner commit-next-key/s);
  assert.doesNotMatch(uncommitted.fix, DELETE);
});

test("KEY_EXISTS: no table of any command tells anybody to delete the key file", async () => {
  const { REFUSAL_ROWS, REFUSAL_ROWS_BY_SURFACE } = await import("../../core/dist/refusal-rows-data.js");
  const rows = [REFUSAL_ROWS, ...Object.values(REFUSAL_ROWS_BY_SURFACE)].map((table) => table.KEY_EXISTS).filter((row) => row !== undefined);
  assert.ok(rows.length >= 2, "the command's and the gateway's rows");
  for (const row of rows) assert.doesNotMatch(typeof row === "string" ? row : row.meaning + " " + row.next, DELETE);
});

test("a missing, malformed or unattested pin: the next step is the one of the sentence, not a pinned head that is not there", (t) => {
  const history = join(scratch(t), "h.jsonl"), pin = history + ".head";
  ok(run(["init", "--history", history]));
  ok(run(["agent", "create", "bea", "--history", history]));
  const { attestation: _signed, ...unattested } = JSON.parse(readFileSync(pin, "utf8"));
  const states = [["PIN_MISSING", () => rmSync(pin)], ["PIN_MALFORMED", () => writeFileSync(pin, "{", { mode: 0o600 })], ["PIN_UNATTESTED", () => writeFileSync(pin, JSON.stringify(unattested), { mode: 0o600 })]];
  for (const [reason, arrange] of states) {
    arrange();
    const { error } = run(["status", "--history", history, "--json"]).value;
    assert.deepEqual([error.code, error.context.reason], ["ROLLBACK_DETECTED", reason]);
    assert.match(error.nextStep, /^Compare the history with your latest copy and with independent anchor or witness evidence\..*Only a file that is shown to be the right one is pinned again as it is: docs\/OPERATOR\.md, "When a local copy may have been rolled back"/, reason);
    assert.doesNotMatch(error.nextStep, /contains the pinned head/);
  }
  // The step does what it says in the last state: the file is right, so it is pinned as it is and opens again.
  ok(run(["verify", "--accept-rollback", "--reason", "the file is complete", "--history", history]));
  ok(run(["status", "--history", history]));
});

test("owner rotate-key without the committed next key: the next step asks for that key, not for the owner key file", (t) => {
  const dir = scratch(t), history = join(dir, "h.jsonl"), offline = join(dir, "offline-next-key.json");
  ok(run(["init", "--history", history]));
  renameSync(history + ".owner-next-key.json", offline);
  const { error } = run(["owner", "rotate-key", "--history", history, "--json"]).value;
  assert.deepEqual([error.code, error.context.reason], ["KEY_UNAVAILABLE", "NEXT_KEY_REQUIRED"]);
  assert.equal(error.nextStep, "Bring the next-key file back from offline storage, then run irontrellis owner rotate-key --next-key <file>.");
  ok(run(["owner", "rotate-key", "--next-key", offline, "--history", history]));
});

test("signer to-ssh says that the agent forgets the key before it speaks of destroying the export, and the way back works", async (t) => {
  const dir = scratch(t), history = join(dir, "h.jsonl"), offline = join(dir, "offline-owner-key.json"), first = join(dir, "first.ssh"), again = join(dir, "again.ssh");
  ok(run(["init", "--history", history]));
  const { stdout } = ok(run(["signer", "to-ssh", "--key", "current", "--out", first, "--history", history]));
  const forgets = stdout.indexOf("the OpenSSH agent forgets its keys at logout or restart"), back = stdout.indexOf("irontrellis signer to-ssh --from <the original> --out <new file>"), destroy = stdout.indexOf("Destroy the export");
  assert.ok(forgets > 0 && back > forgets && destroy > back, stdout);
  // The refusal the owner meets the next morning names the same way.
  const { writeCliError } = await import("../dist/error-output.js"), { style } = await import("../dist/output.js");
  let stderr = "";
  writeCliError(new IronTrellisError("KEY_UNAVAILABLE", false, "core text", { signer: "ssh-agent", reason: "KEY_NOT_IN_AGENT", agentKeys: 0 }),
    { argv: ["revoke"], style: style({ isTTY: false, env: {} }, false), json: false, io: { stdout: () => {}, stderr: (text) => { stderr += text; } }, commandName: (argv) => argv[0] });
  assert.match(stderr, /make it again from the offline original: irontrellis signer to-ssh --from <the original> --out <new file>\./);
  // Taken literally: the key file is offline, the export is gone.
  renameSync(history + ".owner-key.json", offline);
  rmSync(first);
  assert.equal(ok(run(["signer", "to-ssh", "--from", offline, "--out", again, "--json"])).value.publicKey, JSON.parse(readFileSync(offline, "utf8")).credential ?? JSON.parse(readFileSync(offline, "utf8")).publicKey);
});

test("a co-signer on another account: signs a copy in a folder of their own, and the asker puts the answer back under the printed name", async (t) => {
  const h = await twoOfTwo(t), theirs = join(h.dir, "theirs");
  mkdirSync(theirs, { mode: 0o700 });
  const job = start(["agent", "create", "bea", "--history", h.history, "--cosign-dir", h.cosignDir, "--cosign-timeout", "60s"]);
  const prepared = await nthPrepared(h.cosignDir, 1, job), copy = join(theirs, basename(prepared));
  await waitFor("the name of the answer", () => /entry\.json/.test(job.stderr()), job);
  const printed = / as (.*)<key id>(\.entry\.json)\n/.exec(job.stderr());
  assert.ok(printed, job.stderr());
  copyFileSync(prepared, copy);
  const { entry } = ok(run(["cosign", copy, "--key", h.o2File, "--yes", "--json"])).value;
  const answer = join(h.cosignDir, basename(entry));
  assert.ok(answer.startsWith(printed[1]) && answer.endsWith(printed[2]), answer);
  renameSync(entry, answer);
  const done = await job.done;
  assert.equal(done.code, 0, done.stdout + done.stderr);
});

test("an operation with rounds prints the co-signer's whole command, and it works as printed; a co-signer keeps it open", async (t) => {
  const r = await recoverable(t, { threshold: 2, recovery: "COMMITTED_NEXT_KEYS", byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } }, undefined, "2.3", true);
  const dir = join(r.dir, "approvals"), trusted = join(r.dir, "trusted.jsonl");
  mkdirSync(dir, { mode: 0o700 });
  copyFileSync(r.history, trusted);
  const job = start(["owner", "recover", "--history", r.history, "--next-key", join(r.keys, "n1.json"), "--keep-owner-key", "owner:2", "--new-next-public-key", r.x1.credential,
    "--reason", "recover", "--cosign-dir", dir, "--cosign-timeout", "60s", "--yes"]);
  await waitFor("the printed command", () => /each other owner runs: .*\n/.test(job.stderr()), job);
  const line = /each other owner runs: irontrellis (cosign .*)\n/.exec(job.stderr())[1], file = await nthPrepared(dir, 1, job);
  await waitFor("the advice to stay", () => /keeps that command open until the operation is finished\. If it ends before that, start the operation again\./.test(job.stderr()), job);
  // Taken literally: only the two placeholders are filled in.
  const args = line.replace(file, "FILE").replace("<their owner key file>", "KEY").replace("<their own copy of this history, not one from you>", "COPY").split(" ")
    .map((word) => ({ FILE: file, KEY: join(r.keys, "co.json"), COPY: trusted })[word] ?? word);
  const peer = start([...args, "--yes"]), signed = await peer.done;
  assert.equal(signed.code, 0, signed.stdout + signed.stderr);
  const done = await job.done;
  assert.equal(done.code, 0, done.stdout + done.stderr);
});

const secondVote = (history) => run(["owner", "status", "--history", history, "--json"]).value.warnings.find((w) => w.code === "NEXT_KEY_SECOND_VOTE");

test("two of two owners with recovery by next keys: an owner key and the next key are two votes, the next key alone is one; owner recover names who is removed", async (t) => {
  const policy = { threshold: 2, recovery: "COMMITTED_NEXT_KEYS" }, r = await recoverable(t, policy), away = join(r.dir, "away.json"), before = readFileSync(r.history);
  const dir = join(r.dir, "approvals");
  mkdirSync(dir, { mode: 0o700 });
  const args = ["owner", "recover", "--history", r.history, "--keep-owner-key", "owner:1", "--new-next-public-key", r.x1.credential, "--reset-policy", "--reason", "take over", "--yes", "--json"];
  // The next key alone: one vote of two.
  renameSync(r.history + ".owner-key.json", away);
  const alone = run([...args, "--next-key", join(r.keys, "n1.json")]);
  assert.equal(alone.code, 1, alone.stdout);
  assert.equal(alone.value.error.code, "CONTROL_AUTHORIZATION_INVALID", alone.stdout);
  renameSync(away, r.history + ".owner-key.json");
  // The next key with a third person: that person has to sign.
  const third = run([...args, "--reveal-elsewhere", "next:1=" + r.n1.credential, "--cosign-dir", dir, "--cosign-timeout", "2s"]);
  assert.deepEqual([third.code, third.value?.error?.code], [1, "COSIGN_TIMEOUT"], third.stdout + third.stderr);
  assert.deepEqual(readFileSync(r.history), before);
  // Both with one person: enough, and the other owner is out.
  const both = ok(run([...args, "--next-key", join(r.keys, "n1.json")]));
  assert.deepEqual(both.value.retired, ["owner:2"]);
  assert.match(both.stderr, /REMOVES {11}owner:2: in force now and not kept/);
  // Two next keys with one person count too, without any owner key.
  const two = await recoverable(t, policy);
  renameSync(two.history + ".owner-key.json", join(two.dir, "away.json"));
  assert.deepEqual(ok(run(["owner", "recover", "--history", two.history, "--next-key", join(two.keys, "n1.json") + "," + join(two.keys, "n2.json"), "--new-next-public-key", two.x1.credential, "--reset-policy", "--reason", "take over", "--yes", "--json"])).value.retired, ["owner:1", "owner:2"]);
});

test("owner status and doctor warn of the second vote only where a next key counts and two votes are needed", async (t) => {
  const r = await recoverable(t, { threshold: 2, recovery: "COMMITTED_NEXT_KEYS" });
  assert.match(secondVote(r.history).message, /^with committed-key recovery, count every eligible current and next key held by the same person: .* asks for 2\. If that person meets the threshold and the other policy conditions, they can replace the other owners alone\. Keep the next keys/);
  copyFileSync(join(r.keys, "n1.json"), r.history + ".owner-next-key.json");
  const history = realpathSync(r.history); // as the commands print it
  assert.ok(secondVote(r.history).message.includes("This account holds a current and a next key: " + history + ".owner-key.json and " + history + ".owner-next-key.json."));
  const found = run(["doctor", r.history, "--offline", "--json"]).value.findings.find((f) => f.code === "NEXT_KEY_SECOND_VOTE");
  assert.equal(found?.level, "WARN");
  assert.match(found.fix, /^keep the next keys with other people/);
  const one = await recoverable(t, { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" }), without = await recoverable(t, { threshold: 2 });
  assert.equal(secondVote(one.history), undefined, "one vote is enough here");
  assert.equal(secondVote(without.history), undefined, "a next key does not count here");
});

test("a left pending key file: owner status only shows it, witness sync settles it, also without witnesses, and doctor says so", (t) => {
  const dir = scratch(t), history = join(dir, "h.jsonl"), other = join(dir, "o.jsonl"), pending = history + ".owner-next-key.pending.json";
  ok(run(["init", "--history", history]));
  ok(run(["init", "--history", other]));
  copyFileSync(other + ".owner-next-key.json", pending);
  const { fix } = run(["doctor", history, "--offline", "--json"]).value.findings.find((f) => f.code === "KEY_FILE_PENDING");
  assert.match(fix, /^run irontrellis witness sync or any owner write: .*\(irontrellis owner status only shows it\)/);
  ok(run(["owner", "status", "--history", history]));
  assert.equal(existsSync(pending), true);
  assert.equal(run(["witness", "sync", "--history", history, "--json"]).value.error.code, "NO_WITNESS");
  assert.equal(existsSync(pending), false);
});

test("the same command twice: the second one says that it is there already, and an unknown cause stays as it was", (t) => {
  const history = join(scratch(t), "h.jsonl"), at = ["--history", history, "--json"];
  ok(run(["init", "--history", history]));
  ok(run(["agent", "create", "cy", ...at]));
  const credential = () => "0x" + generateKeyPairSync("ed25519").publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  const commands = [["agent", "create", "bea"], ["role", "create", "analyst"], ["appoint", "bea", "--role", "analyst", "--tenure", "shift:1", "--number", "1"],
    ["succession", "declare", "rule:1", "--from", "bea", "--to", "cy", "--role", "analyst"], ["budget", "declare", "b1", "--count-cap", "5"],
    ["session", "admit", "s:bea", "--agent", "bea", "--epoch", "1", "--key", "k:bea", "--expires", "+1d", "--credential", "NEW"], ["epoch", "advance", "bea", "--from", "1", "--to", "2"]];
  for (const args of commands) {
    const line = () => [...args.map((a) => a === "NEW" ? credential() : a), ...at];
    ok(run(line()));
    const { error } = run(line()).value;
    assert.deepEqual([error.code, error.context.reason], ["TRANSITION_REJECTED", "ALREADY_RECORDED"], args.join(" ") + JSON.stringify(error));
    assert.match(error.message, /the history already has (an? .* of this name|this control epoch or a later one)\); nothing was written\.$/);
    assert.match(error.nextStep, /^If you ran this command before, it was recorded then, and nothing more is to do\./);
  }
  assert.match(ok(run(["handover", "bea", "--history", history])).stdout, /s:bea/, "the command of the step shows the session");
  const other = run(["appoint", "nobody", "--role", "analyst", "--tenure", "shift:9", "--number", "2", ...at]).value.error;
  assert.deepEqual([other.code, other.context.reason], ["TRANSITION_REJECTED", undefined]);
});

test("KEY_UNAVAILABLE says what is wrong with the key file, and the next step names the file", { skip: process.platform === "win32" }, (t) => {
  const dir = scratch(t), history = join(dir, "h.jsonl"), key = history + ".owner-key.json", next = history + ".owner-next-key.json", kept = join(dir, "kept.json");
  ok(run(["init", "--history", history]));
  copyFileSync(key, kept);
  const back = () => { rmSync(key, { force: true }); copyFileSync(kept, key); chmodSync(key, 0o600); };
  const cases = [
    [() => chmodSync(key, 0o644), /can read or change the key file \(mode 0644\)/, (step) => step.startsWith("Run chmod 600 on " + JSON.stringify(basename(key)) + " (its full path: path),")],
    [() => writeFileSync(key, "xx"), /The key file is damaged, or it is not a key file of this kind/, (step) => step.startsWith("Move " + JSON.stringify(basename(key)) + " (its full path: path) aside and keep it")],
    [() => writeFileSync(key, "{}"), /The key file is damaged, or it is not a key file of this kind/, (step) => step.startsWith("Move " + JSON.stringify(basename(key)) + " (its full path: path) aside and keep it")],
    [() => { copyFileSync(next, key); chmodSync(key, 0o600); }, /is a next-key file/, (step) => step.startsWith("Move " + JSON.stringify(basename(key)) + " (its full path: path) aside and keep it")],
  ];
  for (const [arrange, sentence, step] of cases) {
    arrange();
    const { error } = run(["agent", "create", "bea", "--history", history, "--json"]).value;
    assert.equal(error.code, "KEY_UNAVAILABLE", JSON.stringify(error));
    assert.match(error.message, sentence);
    assert.ok(step(error.nextStep), error.nextStep);
    assert.equal(error.fields.path, key);
    back();
  }
  ok(run(["agent", "create", "bea", "--history", history]));
});

test("a disposition log with a damaged end: record names the repair, and the repair leads out", (t) => {
  const history = join(scratch(t), "h.jsonl"), log = history + ".dispositions.jsonl";
  ok(run(["init", "--history", history]));
  ok(run(["verify", "--allow-unpinned", "--reason", "x", "--history", history]));
  appendFileSync(log, '{"cut');
  const { error } = run(["dispositions", "record", "--history", history, "--json"]).value;
  assert.equal(error.code, "DISPOSITION_LOG_TORN", JSON.stringify(error));
  assert.match(error.nextStep, /^Run irontrellis dispositions repair --reason <text>/);
  ok(run(["dispositions", "repair", "--reason", "cut off", "--history", history]));
  ok(run(["dispositions", "record", "--history", history]));
  const again = run(["dispositions", "repair", "--reason", "cut off", "--history", history, "--json"]).value.error;
  assert.equal(again.code, "DISPOSITION_LOG_NOT_TORN", JSON.stringify(again));
  assert.match(again.nextStep, /^Nothing more is needed\./);
});

test("an anchor log that cannot be read: the step says what verify needs after the log was put aside, and it works", (t) => {
  const history = join(scratch(t), "h.jsonl"), log = history + ".anchors";
  ok(run(["init", "--history", history]));
  ok(run(["anchor", "--history", history]));
  appendFileSync(log, "{x\n");
  const { error } = run(["status", "--history", history, "--json"]).value;
  assert.equal(error.code, "ANCHOR_LOG_UNREADABLE", JSON.stringify(error));
  assert.match(error.nextStep, /start a new log with irontrellis anchor; .*--accept-missing-anchor-entries --reason <text>/);
  renameSync(log, log + ".aside");
  ok(run(["anchor", "--history", history]));
  assert.equal(run(["verify", "--history", history, "--json"]).code, 1, "the entry of the old log is missing");
  ok(run(["verify", "--accept-missing-anchor-entries", "--reason", "log put aside", "--history", history]));
});
