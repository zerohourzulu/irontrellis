// ROADMAP-RC3 1.1(c), known issue 24: recovery against the REAL witness server process (Astra's recovery scope review 01,
// condition 2). A mixed recovery (the surviving current key here signs, with the committed next key) goes to the bound
// witness first (two phases) and is accepted there: the server checks the rotation with verifyRotationEvent (adm-aware),
// and the head statement for its position is signed by the current key. A pure recovery (no current key on this host)
// goes the same way through the witness recovery signer (SCOPING-02/-03): the head statement is signed by the revealed
// key and the witness records ONE version-2 HEAD leaf carrying the recovery. check-log and verify pass in both.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, renameSync } from "node:fs";
import { checkLog, cliFor, core, diskState, entriesOf, historyIdOf, ownerOn, scratch, startProxy, startWitnessServer, witnessLatest } from "./e2e-harness.mjs";

for (const mode of ["pure", "mixed"]) {
  test(`recovery with the real witness, ${mode}: two-phase and accepted before the local append; ${mode === "pure" ? "one version-2 HEAD leaf (statement by the revealed key), no ROTATED leaf" : "the current key signs the witness statement"}; check-log and verify pass`, async () => {
    const space = scratch(`itw-recovery-${mode}-`);
    try {
      const server = await startWitnessServer(space, { name: `recovery-${mode}.witness` });
      const history = space.path("history.jsonl");
      const cli = cliFor(history);
      await cli.ok(["init", "--owner", "ops", "--witness", server.url, "--verifier-key", server.verifierKey, "--token", server.token, "--mode", "sync", "--no-require-on-open", "--reason", "test: witnessed history opened without asking the witness"]);
      await cli.ok(["agent", "create", "agent:1"]);
      const id = historyIdOf(history);
      // Recovery on: a policy rotation that keeps owner:1 and the next-key commitment init made, sets recovery.
      const owner = ownerOn(history);
      const keys = owner.ownerKeyStatus();
      const prepared = await owner.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: keys.ownerKeys, nextKeyDigests: keys.commitment.nextKeyDigests, ownerPolicy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } } });
      await owner.submitControlEvent(prepared, [await core.authorizeControlEvent(core.loadOwnerKeyFile(core.ownerKeyPathFor(history)), prepared)]);
      await owner.flush();
      owner.close();
      const nextFile = core.nextOwnerKeyPathFor(history);
      assert.ok(existsSync(nextFile), "init wrote the committed next key beside the history (the test moves it as the operator would bring it back)");
      const fresh = core.generateKeyPair("ed25519", "fresh:1");
      const recover = ["owner", "recover", "--next-key", nextFile, "--new-next-public-key", fresh.credential, "--yes", "--reason", "test: recover with the committed next key"];
      // Pure: the owner key file is gone from this host.
      if (mode === "pure") renameSync(core.ownerKeyPathFor(history), space.path("owner-key.away.json"));
      const before = diskState(history).head.position, entriesBefore = await entriesOf(server);
      const done = await cli(recover, { json: true });
      assert.equal(done.code, 0, done.stdout + done.stderr);
      const value = done.json ?? JSON.parse(done.stdout);
      assert.equal(value.recovered, true);
      assert.equal(value.witnesses.accepted.length, 1, "the real witness accepted the recovery before the local append");
      assert.equal(value.emergency, false);
      const state = diskState(history);
      // 4ge (version set 2.3): the recovery at before + 1, its "owner recover" disposition record right after it;
      // ROTATED-RESUME: the key-change checkpoint (STATE_CHECKPOINT) at before + 3.
      assert.equal(state.head.position, before + 3);
      const last = state.events[before + 1], record = state.events[before + 2];
      assert.equal(last.type, "OWNER_KEYS_ROTATED");
      assert.deepEqual([record.type, record.data.path, record.data.coveredEventIds], ["OVERRIDE_DISPOSITION_RECORDED", "owner recover", [last.id]]);
      assert.equal(state.events[before + 3].type, "STATE_CHECKPOINT", "the key-change checkpoint follows the record");
      assert.deepEqual([value.head.position, value.historyHead.position, value.dispositionEventIds], [before + 1, before + 3, [record.id]]);
      // M = 1: the revealed key alone authorizes (the ruling on Astra's M = 1 block).
      assert.equal(last.data.controlAuthorization.keyId, last.data.nextKeyAuthorizations[0].keyId, "the first (and only) control signer is the revealed key");
      assert.notEqual(last.data.controlAuthorization.keyId, "owner:1");
      assert.equal(Object.hasOwn(last.data, "additionalControlAuthorizations"), false);
      assert.equal(last.data.nextKeyAuthorizations.length, 1);
      const added = (await entriesOf(server)).slice(entriesBefore.length);
      const recovery = added.filter((entry) => entry.historyId === id && (entry.kind === "ROTATED" || entry.version === "irontrellis-witness-entry/2"));
      if (mode === "pure") {
        assert.deepEqual(recovery.map((entry) => [entry.kind, entry.version]), [["HEAD", "irontrellis-witness-entry/2"]], "one version-2 HEAD, no ROTATED");
        assert.equal(recovery[0].signedStatement.keyId, last.data.controlAuthorization.keyId, "the head statement is by the revealed key");
      } else {
        assert.deepEqual(recovery.map((entry) => entry.kind), ["ROTATED"], "a mixed recovery is recorded as any rotation");
      }
      const status = await cli(["owner", "status"], { json: true });
      assert.equal((status.json ?? JSON.parse(status.stdout)).lastRecovery.eventId, last.id, "classified as a recovery by replay");
      assert.deepEqual(await witnessLatest(server, id), { hash: state.head.hash, position: state.head.position, canonicalTime: state.head.canonicalTime });
      const log = checkLog(server.dataDir);
      assert.equal(log.exitCode, 0, JSON.stringify(log));
      const verified = await cli(["verify"], { json: true });
      assert.equal(verified.code, 0, verified.stdout + verified.stderr);
    } finally {
      await space.cleanup();
    }
  });
}

// The docs-pass check (5 Nov): no recovery test ran under requireOnOpen, the default with --witness. Here every command
// opens the history under it, against the real witness server.
for (const mode of ["pure", "mixed"]) {
  test(`recovery under requireOnOpen (the default with --witness), ${mode}, with the real witness: with the witness down it refuses before anything is signed and writes nothing; with it up the dry run previews and sends nothing, the recovery is accepted, and the recovered history opens under requireOnOpen (owner status, verify)`, async () => {
    const space = scratch(`itw-recovery-roo-${mode}-`);
    try {
      const server = await startWitnessServer(space, { name: `recovery-roo-${mode}.witness` });
      // The history is bound to a proxy in front of the server, so the witness can be "down" at the same URL.
      const proxy = await startProxy(space, server);
      const history = space.path("history.jsonl");
      const cli = cliFor(history);
      await cli.ok(["init", "--owner", "ops", "--witness", proxy.url, "--verifier-key", server.verifierKey, "--token", server.token, "--mode", "sync"]);
      await cli.ok(["agent", "create", "agent:1"]);
      const id = historyIdOf(history);
      assert.equal(JSON.parse(readFileSync(`${history}.witness.json`, "utf8")).policy.requireOnOpen, true, "requireOnOpen is on (the --witness default)");
      const owner = ownerOn(history);
      const keys = owner.ownerKeyStatus();
      const prepared = await owner.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: keys.ownerKeys, nextKeyDigests: keys.commitment.nextKeyDigests, ownerPolicy: { threshold: 1, recovery: "COMMITTED_NEXT_KEYS" } } });
      await owner.submitControlEvent(prepared, [await core.authorizeControlEvent(core.loadOwnerKeyFile(core.ownerKeyPathFor(history)), prepared)]);
      await owner.flush();
      owner.close();
      const nextFile = core.nextOwnerKeyPathFor(history);
      const fresh = core.generateKeyPair("ed25519", "fresh:1");
      const recover = ["owner", "recover", "--next-key", nextFile, "--new-next-public-key", fresh.credential];
      if (mode === "pure") renameSync(core.ownerKeyPathFor(history), space.path("owner-key.away.json"));
      const bytes = () => readFileSync(history).toString("base64");
      const before = bytes(), head = diskState(history).head.position;
      // 1. The witness down: refused before anything is signed; nothing written.
      proxy.down = true;
      const down = await cli([...recover, "--yes", "--reason", "test: recover while the witness is down"], { json: true });
      const downValue = down.json ?? (() => { try { return JSON.parse(down.stdout); } catch { return {}; } })();
      assert.notEqual(down.code, 0, down.stdout + down.stderr);
      assert.equal(bytes(), before, "nothing written with the witness down");
      proxy.down = false;
      // 2. The dry run with the witness up: a preview (or the refusal it gives under requireOnOpen), and no witness write.
      const entriesBefore = await entriesOf(server);
      const dry = await cli([...recover, "--dry-run"], { json: true });
      const dryValue = dry.json ?? (() => { try { return JSON.parse(dry.stdout); } catch { return {}; } })();
      assert.equal((await entriesOf(server)).length, entriesBefore.length, "the dry run sends nothing");
      assert.equal(bytes(), before, "the dry run writes nothing");
      // Pinned: a pure recovery asks each witness whether it takes a recovery signer before signing, and one that cannot
      // answer is lacking; a mixed one needs every bound witness confirmed at the current head (two-phase).
      const [code, reason] = mode === "pure" ? ["TRANSITION_REJECTED", "RECOVERY_NEEDS_CURRENT_KEY_WITH_WITNESSES"] : ["WITNESS_UNAVAILABLE", "ROTATION_NEEDS_WITNESSES"];
      assert.deepEqual([downValue?.error?.code, downValue?.error?.context?.reason], [code, reason], down.stdout + down.stderr);
      if (mode === "pure") assert.deepEqual(downValue.error.context.lacking.map((l) => l.url), [proxy.url]);
      assert.equal(dry.code, 0, dry.stdout + dry.stderr);
      assert.ok(dryValue.dryRun !== undefined && dryValue.plan !== undefined, "the dry run previews the plan");
      // 3. The recovery: accepted by the witness before the local append.
      const done = await cli([...recover, "--yes", "--reason", "test: recover with the committed next key"], { json: true });
      assert.equal(done.code, 0, done.stdout + done.stderr);
      const value = done.json ?? JSON.parse(done.stdout);
      assert.equal(value.recovered, true);
      assert.equal(value.witnesses.accepted.length, 1);
      const state = diskState(history);
      // 4ge (version set 2.3): the recovery at head + 1, its "owner recover" disposition record right after it;
      // ROTATED-RESUME: the key-change checkpoint (STATE_CHECKPOINT) at head + 3.
      assert.equal(state.head.position, head + 3);
      assert.deepEqual([state.events[head + 1].type, state.events[head + 2].type, state.events[head + 2].data.coveredEventIds, state.events[head + 3].type],
        ["OWNER_KEYS_ROTATED", "OVERRIDE_DISPOSITION_RECORDED", [state.events[head + 1].id], "STATE_CHECKPOINT"]);
      assert.deepEqual(await witnessLatest(server, id), { hash: state.head.hash, position: state.head.position, canonicalTime: state.head.canonicalTime });
      // 4. The recovered history opens under requireOnOpen: the witness confirms the new head.
      const status = await cli(["owner", "status"], { json: true });
      assert.equal(status.code, 0, status.stdout + status.stderr);
      assert.equal((status.json ?? JSON.parse(status.stdout)).lastRecovery.eventId, state.events[head + 1].id);
      const verified = await cli(["verify"], { json: true });
      assert.equal(verified.code, 0, verified.stdout + verified.stderr);
      assert.equal(checkLog(server.dataDir).exitCode, 0);
    } finally {
      await space.cleanup();
    }
  });
}
