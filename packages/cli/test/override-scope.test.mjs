import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as core from "@ramex-labs/irontrellis";
import { commandSignerScript } from "../../core/test/helpers/ssh-agent.mjs";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";
import { events, nextPrepared, start, twoOfTwo } from "./support/cosign-fixture.mjs";

function fingerprint(file) {
  const { dev, ino, uid, mode, mtimeNs } = statSync(file, { bigint: true });
  return { dev, ino, uid, mode, mtimeNs, bytes: createHash("sha256").update(readFileSync(file)).digest("hex") };
}
function reference(h, key, label) {
  const original = JSON.parse(readFileSync(key));
  const requestLog = join(h.dir, label + ".requests");
  const script = commandSignerScript(h.dir, original.privateKey, "ok", label + ".mjs", { requestLog });
  const ref = core.keyReference({ keyId: original.keyId, publicKey: original.credential,
    signer: { kind: "command", argv: [process.execPath, script] } });
  const file = join(h.dir, label + ".json");
  writeFileSync(file, core.keyReferenceText(ref), { mode: 0o600 });
  const calls = () => existsSync(requestLog) ? readFileSync(requestLog, "utf8").trim().split("\n").map(line => JSON.parse(line)) : [];
  return { file, script, calls };
}

test("option-off owner writes and a directory owner using a command signer preserve participant files", async t => {
  const single = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 1 } });
  const key = core.ownerKeyPathFor(single.history);
  const provider = reference(single, key, "single-provider");
  copyFileSync(provider.file, key);
  const singleInputs = [provider.script, provider.file, key];
  const fingerprints = singleInputs.map(fingerprint);
  const normal = await start(["agent", "create", "solo", "--history", single.history]).done;
  assert.equal(normal.code, 0, normal.stdout + normal.stderr);
  assert.equal(events(single.history).at(-1).type, "AGENT_CREATED");
  assert.equal(provider.calls().filter(c => c.purpose === "control-authorization").length, 1);
  assert.deepEqual(readdirSync(single.cosignDir), []);
  assert.equal(existsSync(single.history + ".dispositions.jsonl"), false);
  assert.deepEqual(singleInputs.map(fingerprint), fingerprints);

  const witness = await startFakeWitness({ name: "scope", seed: 718 });
  t.after(() => witness.close());
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: { threshold: 1, byType: { AGENT_CREATED: 2 } },
    witness: { mode: "sync", witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }] } });
  const trusted = join(h.dir, "signer-history");
  copyFileSync(h.history, trusted);
  const witnessSide = core.witnessStatePathFor(trusted);
  copyFileSync(core.witnessStatePathFor(h.history), witnessSide);
  const peer = reference(h, h.o2File, "peer-provider");
  const ownerKey = core.ownerKeyPathFor(h.history);
  const local = reference(h, ownerKey, "local-provider");
  copyFileSync(local.file, ownerKey);
  const files = [trusted, witnessSide, h.o2File, peer.file, peer.script, local.file, local.script, ownerKey];
  const original = files.map(fingerprint);
  const before = readFileSync(h.history);
  const seen = new Set();
  const args = ["agent", "create", "scope-agent", "--history", h.history];
  const refused = await start(args).done;
  assert.equal(refused.value?.error?.code, "CONTROL_AUTHORIZATION_INVALID", refused.stdout);
  assert.deepEqual(readdirSync(h.cosignDir), []);
  assert.deepEqual(readFileSync(h.history), before);
  const cancelled = start([...args, "--cosign-dir", h.cosignDir]);
  await nextPrepared(h.cosignDir, seen, cancelled);
  cancelled.child.kill("SIGTERM");
  assert.equal((await cancelled.done).signal, "SIGTERM");
  assert.deepEqual(readFileSync(h.history), before);
  assert.deepEqual(peer.calls(), []);
  assert.deepEqual(files.map(fingerprint), original);

  const writing = start([...args, "--cosign-dir", h.cosignDir]);
  const prepared = await nextPrepared(h.cosignDir, seen, writing);
  const reviewed = JSON.parse(readFileSync(prepared));
  const signed = await start(["cosign", prepared, "--key", peer.file, "--yes", "--trusted-history", trusted]).done;
  assert.equal(signed.code, 0, signed.stdout + signed.stderr);
  const done = await writing.done;
  assert.equal(done.code, 0, done.stdout + done.stderr);
  const challenge = Buffer.from(reviewed.challengeHash.slice(2), "hex").toString("base64");
  assert.deepEqual(peer.calls(), [{ purpose: "control-authorization", message: challenge }]);
  assert.ok(local.calls().some(c => c.message === challenge));
  assert.equal(events(h.history).at(-1).id, reviewed.event.id);
  assert.equal(existsSync(h.history + ".dispositions.jsonl"), false);
  assert.deepEqual(files.map(fingerprint), original);
});
