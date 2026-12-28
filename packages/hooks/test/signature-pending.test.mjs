// The owner's signer signs a change and then declines the head after it. The change is recorded. init and the connector's renewal
// say so, end with 4 as the command line does, and name the command that settles it; the next run says it again until it is settled.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import test from "node:test";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createLocalDomain, createLocalOwner, generateKeyPair, keyReference, openHistoryStore, verifyHistory } from "@ramex-labs/irontrellis";
import { commandSignerScript } from "../../core/test/helpers/ssh-agent.mjs";
import { spawnSync } from "./support/spawn-guard.mjs";
import { tracked } from "./support/tmp.mjs";

const HOOK = fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)), CLI = fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url));
const PENDING = /The changes are recorded in the history, but the owner's signer did not sign the new head\. \[WRITTEN_UNATTESTED\] /;
/** For a run that recorded nothing itself: the pin is no word about who wrote the change. */
const EARLIER = /The pin does not show an owner signature covering the latest control change\. \[WRITTEN_UNATTESTED\] Verify the history before repinning\. /;

async function fixture() {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "signature-pending-"))));
  const project = join(root, "app"), history = join(root, "history.jsonl"), declined = join(root, "declined");
  mkdirSync(project, { mode: 0o700 });
  const key = generateKeyPair("ed25519", "owner:1"), signer = commandSignerScript(root, key.privateKey);
  // The head's signature is a request of its own; an event's signature is a "control-authorization".
  writeFileSync(signer, readFileSync(signer, "utf8").replace('const mode = "ok";', () =>
    `const mode = "ok";\nconst { existsSync } = await import("node:fs");\nif (request.purpose !== "control-authorization" && existsSync(${JSON.stringify(declined)})) process.exit(3);`), { mode: 0o700 });
  const owner = await createLocalOwner({ historyFile: history, domain: createLocalDomain(), owner: "principal:alice", controller: "controller:ops", now: () => Date.now(),
    ownerKeyReference: keyReference({ keyId: "owner:1", publicKey: key.credential, signer: { kind: "command", argv: [process.execPath, signer] } }), nextPublicKey: generateKeyPair("ed25519", "owner:2").credential });
  await owner.flush(); owner.close();
  const run = (program, args) => spawnSync(process.execPath, [program, ...args], { cwd: project, encoding: "utf8", timeout: 120_000,
    env: { ...process.env, HOME: root, IRONTRELLIS_HOME: join(root, "state"), NO_COLOR: "1" } });
  const settle = (r, words = ["repin"]) => { // the printed commands, in their order
    const lines = r.stderr.split("\n").filter((l) => /^irontrellis (?:verify|repin) /.test(l));
    assert.deepEqual(lines, words.map((word) => "irontrellis " + word + " --history " + history), r.stderr);
    for (const line of lines) {
      const done = run(CLI, line.split(" ").slice(1));
      assert.equal(done.status, 0, done.stdout + done.stderr);
    }
    const report = verifyHistory(history);
    assert.deepEqual([report.ok, report.pinnedAttestation, report.attestedHead.position], [true, "VERIFIED", report.pinnedHead.position], report.failures.join("; "));
  };
  const events = () => { const store = openHistoryStore(history, { inspect: true, witness: false }); try { return store.state().events.map((e) => e.type); } finally { store.close(); } };
  return { history, events, settle, hook: (...args) => run(HOOK, args), decline: (on) => (on ? writeFileSync(declined, "") : rmSync(declined)) };
}

test("init says that a change is recorded and its head is not signed, exit 4, until the printed command has settled it", async () => {
  const p = await fixture();
  p.decline(true);
  const first = p.hook("init", "--history", p.history, "--allow", "write-file", "--expires", "+1d", "--json");
  assert.equal(first.status, 4, first.stdout + first.stderr);
  assert.match(first.stderr, PENDING);
  assert.equal(JSON.parse(first.stdout).signaturePending, true);
  const recorded = p.events();
  p.decline(false);
  const again = p.hook("init", "--history", p.history, "--force");
  assert.equal(again.status, 4, "nothing new to sign: the head is still not signed: " + again.stderr);
  assert.match(again.stderr, EARLIER);
  assert.ok(!PENDING.test(again.stderr), "this run recorded nothing");
  assert.deepEqual(p.events(), recorded);
  p.settle(again, ["verify", "repin"]);
  const settled = p.hook("init", "--history", p.history, "--force", "--json");
  assert.deepEqual([settled.status, PENDING.test(settled.stderr) || EARLIER.test(settled.stderr), "signaturePending" in JSON.parse(settled.stdout)], [0, false, false], settled.stderr);
});

test("a connector renewal says the same after its fence, after its admission and when it is run again", async () => {
  const p = await fixture();
  assert.equal(p.hook("init", "--history", p.history).status, 0);
  const store = openHistoryStore(p.history, { inspect: true, witness: false }), state = store.state(); store.close();
  const connector = [...state.agents.keys()].find((id) => id.startsWith("hooks:"));
  const renew = () => p.hook("init", "--renew-connector", connector, "--history", p.history, "--history-id", state.eventHistoryHashes[0]);
  rmSync(p.history + ".connector.json");
  p.decline(true);
  const fenced = renew();
  assert.equal(fenced.status, 1, "the renewal is not complete: " + fenced.stderr);
  assert.match(fenced.stderr, PENDING);
  assert.match(fenced.stderr, /\nThen run the renewal again\./);
  p.decline(false); p.settle(fenced); p.decline(true);
  const admitted = renew();
  assert.deepEqual([admitted.status, admitted.stdout.startsWith("Connector session admitted.")], [4, true], admitted.stdout + admitted.stderr);
  assert.match(admitted.stderr, PENDING);
  const again = renew();
  assert.deepEqual([again.status, again.stdout.startsWith("The current connector key matches its session.")], [4, true], again.stdout + again.stderr);
  assert.match(again.stderr, EARLIER);
  assert.ok(again.stderr.startsWith("No connector renewal was needed. ") && !PENDING.test(again.stderr), again.stderr);
  p.decline(false); p.settle(again, ["verify", "repin"]);
  const last = renew();
  assert.deepEqual([last.status, PENDING.test(last.stderr) || EARLIER.test(last.stderr)], [0, false], last.stderr);
});
