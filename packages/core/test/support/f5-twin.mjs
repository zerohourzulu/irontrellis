// DESIGN-06 finding 5, control C1 (PLAN-F5-01): an SDK twin of the measured witnessed owner rotate-key --reset-policy with
// its disposition (RC3-DESIGN06-F5-run.mjs), with fixed time, ids, keys and witness seed, so two trees can be compared byte
// for byte: the history, its pin, the witness log entries and the JSON reply. runF5Twin is tree-relative (it imports this
// tree's src); the comparison across trees runs it on each tree at the same directory, start time and port.
import { createServer, request } from "node:http";
import { readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { baseHistory, bindWitness, fileDigest, OWNER, rotateDisposition } from "./f5-fixture.mjs";
import { startFakeWitness } from "../helpers/fake-witness.mjs";

const src = new URL("../../src/", import.meta.url);
const { openLocalOwner, createLocalDomain } = await import(new URL("owner.ts", src));
const { keyPairFromPrivateKey } = await import(new URL("crypto/suites.ts", src));
const { signerFromKeyPair } = await import(new URL("signer.ts", src));
const { resetWitnessViews } = await import(new URL("witness-session.ts", src));

const key = (id, byte) => signerFromKeyPair(keyPairFromPrivateKey("ed25519", id, "0x" + byte.repeat(32)));

/** A loopback forwarder on a fixed port, so the witness URL the history binds is the same in every run. */
async function forwarder(port, target) {
  const to = new URL(target);
  const server = createServer((incoming, outgoing) => {
    const forward = request({ host: to.hostname, port: to.port, method: incoming.method, path: incoming.url, headers: incoming.headers }, answer => {
      outgoing.writeHead(answer.statusCode ?? 502, answer.headers);
      answer.pipe(outgoing);
    });
    forward.on("error", () => { outgoing.writeHead(502); outgoing.end(); });
    incoming.pipe(forward);
  });
  await new Promise((resolve, reject) => { server.once("error", reject); server.listen(port, "127.0.0.1", resolve); });
  return { url: "http://127.0.0.1:" + port, close: () => new Promise(resolve => { server.closeAllConnections?.(); server.close(() => resolve()); }) };
}

/** Runs the twin in dir (removed first) and returns what C1 compares, plus what C2 needs. */
export async function runF5Twin({ dir, targetBytes, startTime, port, onPublished }) {
  rmSync(dir, { recursive: true, force: true });
  resetWitnessViews(); // a fresh process's view of the witness: a second run in one process meets a new history
  let t = startTime, w = startTime, n = 0;
  const now = () => (t += 1);
  const ids = () => "f5:" + String(n += 1).padStart(6, "0");
  const keys = { signer: key("owner:1", "11"), nextSigner: key("owner:2", "22") };
  const domain = createLocalDomain({ ids: () => "f5-twin" });
  const { historyFile } = await baseHistory(dir, targetBytes, { now, ids, domain, ...keys });
  const witness = await startFakeWitness({ name: "f5-twin", seed: 715, now: () => (w += 1) });
  const front = port === undefined ? undefined : await forwarder(port, witness.url);
  const endpoint = { url: front?.url ?? witness.url, verifierKey: witness.verifierKey };
  try {
    const policy = await bindWitness({ historyFile, domain, now, ids, witness: endpoint, keys });
    const original = readFileSync(historyFile);
    const owner = openLocalOwner({ historyFile, domain, ...OWNER, now, ids, witness: policy, ...keys });
    let reply;
    try {
      await owner.flush();
      reply = await owner.withDisposition(rotateDisposition(now()), () =>
        owner.rotateOwnerKey({ resetPolicy: true, nextSigner: keys.nextSigner, newNextSigner: key("owner:3", "33") }));
    } finally { owner.close(); }
    onPublished?.({ historyFile, original });
    return {
      historyFile, original, reply,
      history: readFileSync(historyFile), pin: readFileSync(historyFile + ".head"),
      witnessEntries: JSON.stringify(witness.entries), replyJson: JSON.stringify(reply),
      historySha256: fileDigest(historyFile),
    };
  } finally {
    await front?.close();
    await witness.close();
  }
}
