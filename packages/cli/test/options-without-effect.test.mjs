// Options that were taken and had no effect, without a word (Astra 2's reading of trial-42, 26 December 2026).
// Build first (pnpm build).
import test from "node:test";
import assert from "node:assert/strict";
import { runBounded } from "./support/bounded-child.mjs";
import { chmodSync, existsSync, mkdtempSync, realpathSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs";
import { generateKeyPair } from "@ramex-labs/irontrellis";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
isolateHome();

const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)), PAST = "2025-01-31", ISO = "2025-01-31T00:00:00.000Z";
const run = (args, env = {}) => runBounded(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", ...env } }).then(({ code, stdout, stderr }) => ({ code, stdout, stderr }));
const ok = (r) => { assert.equal(r.code, 0, r.stdout + r.stderr); return r; };
async function fresh(t) {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-no-effect-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  const history = join(dir, "h.jsonl"), env = { IRONTRELLIS_HISTORY: history };
  ok(await run(["init", "--owner", "ops"], env));
  return { dir, history, env };
}
/** Refused as every wrong use of this command is (exit 1) and in these words; the history is byte for byte what it was. */
async function refused(f, args, said) {
  const before = readFileSync(f.history), r = await run(args, f.env);
  assert.equal(r.code, 1, r.stdout + r.stderr); assert.match(r.stderr, /^error: USAGE /m); assert.match(r.stderr, said);
  assert.deepEqual(readFileSync(f.history), before, "nothing was written");
}

test("a minimum witness policy that no witness can meet is not taken for met: init, status and doctor say so", { skip: process.platform === "win32" ? "the policy file rule is POSIX here" : false }, async (t) => {
  const f = await fresh(t), policy = join(f.dir, "irontrellis-witness-policy.json"), env = { ...f.env, IRONTRELLIS_WITNESS_POLICY: policy };
  const put = (value) => writeFileSync(policy, JSON.stringify(value), { mode: 0o600 });
  const said = /IRONTRELLIS_WITNESS_POLICY asks for requireOnOpen, quorum 2, maxUnwitnessedEvents 5, and no remote witness is configured for this history: nothing of this is checked/;
  put({ witnesses: [] });
  assert.doesNotMatch(ok(await run(["status"], env)).stderr, /asks for/);
  put({ witnesses: [], requireOnOpen: true, quorum: 2, maxUnwitnessedEvents: 5 });
  const status = ok(await run(["status"], env));
  assert.equal(status.stderr.match(new RegExp(said, "g"))?.length, 1, status.stderr);
  const doctor = await run(["doctor", "--offline", "--json"], env);
  const lines = JSON.parse(doctor.stdout).findings.filter((x) => x.code === "WITNESS_POLICY");
  assert.deepEqual(lines.map((x) => x.level), ["WARN"], "the policy's one line is not OK"); assert.match(lines[0].message, said);
  // With one witness: a file with settings only works as documented, and a quorum of more witnesses than there are is named.
  const w = await startFakeWitness({ name: "no-effect" }); t.after(() => w.close());
  // Supplied by the file and not bound in the history: doctor asks nobody, so it says that, and not that nothing could tell an older copy.
  put({ witnesses: [{ url: w.url, verifierKey: w.verifierKey }] });
  const supplied = JSON.parse((await run(["doctor", "--offline", "--json"], env)).stdout).findings;
  assert.equal(supplied.find((x) => x.code === "NO_WITNESS"), undefined);
  const asked = supplied.find((x) => x.code === "WITNESS_NOT_CHECKED");
  assert.match(asked.message, /Other settings supply witnesses\. This doctor check did not contact them\./); assert.equal(asked.level, "NOT_CHECKED");
  ok(await run(["witness", "add", w.url, "--verifier-key", w.verifierKey], f.env));
  put({ witnesses: [], requireOnOpen: true, maxUnwitnessedEvents: 5 });
  assert.doesNotMatch(ok(await run(["status"], env)).stderr, /asks for/);
  put({ witnesses: [], quorum: 3 });
  assert.match(ok(await run(["status"], env)).stderr, /asks for quorum 3, and this history has only 1 remote witness: 1 witness must hold the head for it to count as witnessed/);
  put({ witnesses: [], requireOnOpen: true, quorum: 2, maxUnwitnessedEvents: 5 });
  const second = join(f.dir, "h2.jsonl");
  assert.match(ok(await run(["init", "--owner", "ops"], { ...env, IRONTRELLIS_HISTORY: second })).stderr, said);
});

test("a budget whose end has passed: declare and update say so, and the list says that it does not apply", async (t) => {
  const f = await fresh(t), said = /^NOTICE: --expires (\S+) has already passed: this budget is recorded, and it limits nothing\.$/m;
  assert.doesNotMatch(ok(await run(["budget", "declare", "now", "--count-cap", "3", "--expires", "+1d"], f.env)).stderr, /NOTICE/);
  assert.doesNotMatch(ok(await run(["budget", "show"], f.env)).stdout, /applies/);
  assert.equal(said.exec(ok(await run(["budget", "declare", "old", "--count-cap", "3", "--expires", PAST], f.env)).stderr)?.[1], ISO);
  assert.equal(said.exec(ok(await run(["budget", "update", "now", "--expires", PAST], f.env)).stderr)?.[1], ISO);
  // A relative end is the one that was recorded: it has passed by the time the write is done.
  ok(await run(["budget", "declare", "short", "--count-cap", "3"], f.env));
  const brief = ok(await run(["budget", "update", "short", "--expires", "+1ms"], f.env)), recorded = JSON.parse(ok(await run(["budget", "show", "short", "--json"], f.env)).stdout).budgets[0].budget.expiresAt;
  assert.equal(said.exec(brief.stderr)?.[1], new Date(recorded).toISOString());
  ok(await run(["budget", "close", "short"], f.env));
  const list = ok(await run(["budget", "show"], f.env)).stdout;
  assert.equal(list.match(/^  applies now: no$/gm)?.length, 2, list);
  assert.match(ok(await run(["budget", "show", "--at", "2099-01-31"], f.env)).stdout, /^  applies at that time: no$/m);
});

test("brief --known-issues reads no history: --exit-status and --from are refused beside it", async (t) => {
  const f = await fresh(t);
  for (const more of [["--exit-status"], ["--from", "0"]]) await refused(f, ["brief", "--known-issues", ...more], /--known-issues lists the installed release's issues only/);
  ok(await run(["brief", "--known-issues"], f.env));
});

test("session admit with an end that has passed is refused before a key file is made; --scheme needs --new-key", async (t) => {
  const f = await fresh(t), key = join(f.dir, "s.key");
  ok(await run(["agent", "create", "bea"], f.env));
  const admit = (expires, ...more) => ["session", "admit", "bea:1", "--agent", "bea", "--epoch", "1", "--key", "key:bea:1", "--expires", expires, ...more];
  await refused(f, admit(PAST, "--new-key", key), /--expires 2025-01-31T00:00:00\.000Z has already passed/);
  assert.equal(existsSync(key), false, "no key file");
  await refused(f, admit("+1d", "--credential", "0x" + "ab".repeat(32), "--scheme", "ed25519"), /--scheme goes with --new-key/);
  ok(await run(admit("+1d", "--new-key", key), f.env)); assert.ok(existsSync(key));
});

test("a comment or a disposition log without the override it belongs to, and signer settings beside a key file, are refused", async (t) => {
  const f = await fresh(t), log = join(f.dir, "own.jsonl");
  for (const option of [["--reason", "why"], ["--disposition-log", log]]) {
    const goes = new RegExp(option[0] + " goes with ");
    await refused(f, ["witness", "add", "http://127.0.0.1:9", "--verifier-key", "w+00000000+AAAA", ...option], goes);
    await refused(f, ["counterparty", "register", "v", "--key", "v:1=" + generateKeyPair("ed25519", "v:1").credential, ...option], goes);
  }
  await refused(f, ["witness", "remove", "http://127.0.0.1:9", "--disposition-log", log], /--disposition-log goes with --accept-loss/);
  await refused(f, ["signer", "test", "--key", "current", "--signer-timeout-ms", "5"], /--signer-timeout-ms goes with --signer/);
  ok(await run(["signer", "test", "--key", "current"], f.env));
});

test("an admission that failed after the new key file was made says, as text and as JSON, that the file stays and what to do with it", async (t) => {
  const f = await fresh(t), key = join(f.dir, "s.key"), env = f.env;
  ok(await run(["agent", "create", "bea"], env));
  const admit = (epoch, ...more) => run(["session", "admit", "bea:1", "--agent", "bea", "--epoch", epoch, "--key", "key:bea:1", "--expires", "+1d", "--new-key", key, ...more], env);
  const unused = /The session was not admitted, so the key in the new session key file is unused: before you run the command again, move that file aside or name a fresh one with --new-key\./;
  const stays = "Nothing was changed in the history; the new session key file stays.";
  let n = 0;
  const failed = async (epoch) => {
    const text = await admit(epoch);
    assert.notEqual(text.code, 0, text.stdout); assert.match(text.stderr, unused); assert.match(text.stderr, /^  keyFile: ".*s\.key"$/m); assert.ok(existsSync(key), "the file is left there");
    renameSync(key, key + "." + ++n);
    const json = JSON.parse((await admit(epoch, "--json")).stdout).error;
    assert.match(json.nextStep, unused); assert.deepEqual([json.outcome, json.fields.keyFile], [stays, key]);
  };
  await failed("9");
  const again = await admit("1");
  assert.match(again.stderr, /FILE_EXISTS/); assert.doesNotMatch(again.stderr, unused);
  renameSync(key, key + "." + ++n);
  if (process.platform !== "win32" && process.getuid() !== 0) {
    // The history cannot be opened for the append, as with no room on its disk.
    chmodSync(f.history, 0o400);
    try { await failed("1"); } finally { chmodSync(f.history, 0o600); }
    renameSync(key, key + "." + ++n);
  }
  ok(await admit("1"));
  const { keyFileAfterFailure } = await import("../dist/commands.js");
  assert.match(keyFileAfterFailure({ code: "WRITE_UNCONFIRMED", mayHaveCommitted: true }, "bea:1"), /not certain.*file private\. .*RUNTIME_SESSION_ADMITTED with the session ID "bea:1" and the same public credential.*Never share the key file/);
  assert.match(keyFileAfterFailure({ code: "WRITTEN_UNATTESTED" }, "bea:1"), /is admitted.*keep it/);
});
