// DESIGN-06 finding 5 (PLAN-F5-01, option D): fixtures for the sealed-publication tests (f5-*.test.mjs) and the
// byte-identity twin (support/f5-twin.mjs). A base history is grown straight through the store with owner-signed
// AUTHORITY_GRANTED events of about 128 KiB each (no fsync), so 64 MiB takes seconds rather than the owner API's minutes.
// The witness is bound afterwards, as the measured run (RC3-DESIGN06-F5-run.mjs) did with witness add.
import { closeSync, copyFileSync, mkdirSync, openSync, readdirSync, readSync, statSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";

const src = new URL("../../src/", import.meta.url);
const { createLocalOwner, createLocalDomain, openLocalOwner } = await import(new URL("owner.ts", src));
const { openHistoryStore } = await import(new URL("store.ts", src));
const { signControlEvent, loadOwnerKeyFile, ownerKeyPathFor } = await import(new URL("signer.ts", src));

export const MiB = 2 ** 20;
export const OWNER = Object.freeze({ owner: "ops", controller: "ops" });

/** Grows historyFile past targetBytes with grants to agent bot (256 actions and 256 resources of 250 bytes each). */
export async function growWithGrants(historyFile, targetBytes, { signer, now, prefix = "grow" }) {
  const store = openHistoryStore(historyFile, { fsync: false, signer, witness: false });
  try {
    const domain = store.state().genesis.domain;
    const pad = (p, i) => (p + "-" + String(i).padStart(4, "0") + "-").padEnd(250, "x");
    for (let k = 1; statSync(historyFile).size < targetBytes; k += 1) {
      const id = prefix + ":" + k;
      const grant = { authorityId: id, rootAuthorityId: id, granteeId: "bot", grantorId: OWNER.owner, independent: true, kind: "PERMISSION",
        constraints: { actions: Array.from({ length: 256 }, (_, i) => pad("act", i)), resources: Array.from({ length: 256 }, (_, i) => pad("res" + k, i)),
          expiresAt: 1e13, maxDelegationDepth: 0, quantitative: false, requiredIntersectionIds: [] } };
      store.append(await signControlEvent(signer, { id: "event:" + id, type: "AUTHORITY_GRANTED", timestamp: now(), data: { grant } }, domain, store.head(), "sha256"));
    }
  } finally { store.close(); }
}

/**
 * A format-2 owner history in dir (history.jsonl, its owner and next key files, agent bot), grown past targetBytes, with no
 * witness. Fixed signer, nextSigner, ids and domain make it byte for byte reproducible (the twin); otherwise keys are files.
 */
export async function baseHistory(dir, targetBytes, { now, ids, domain = createLocalDomain(), signer, nextSigner } = {}) {
  mkdirSync(dir, { recursive: true });
  const historyFile = join(dir, "history.jsonl");
  const keys = { ...(signer === undefined ? {} : { signer }), ...(nextSigner === undefined ? {} : { nextSigner }) };
  const owner = await createLocalOwner({ historyFile, domain, ...OWNER, now, ...(ids === undefined ? {} : { ids }), witness: false, ...keys });
  try { await owner.createAgent({ id: "bot" }); await owner.flush(); } finally { owner.close(); }
  await growWithGrants(historyFile, targetBytes, { signer: signer ?? loadOwnerKeyFile(ownerKeyPathFor(historyFile)), now });
  return { historyFile, domain };
}

/** Copies a fixture directory (the history and every side file beside it) into a fresh directory. */
export function copyFixture(from, to) {
  mkdirSync(to, { recursive: true });
  for (const name of readdirSync(from)) if (statSync(join(from, name)).isFile()) copyFileSync(join(from, name), join(to, name));
  return join(to, "history.jsonl");
}

/** The same-append disposition owner rotate-key --reset-policy records (as the measured CLI run). */
export const rotateDisposition = (intentAt) => ({ intentId: "f5".padEnd(32, "0"), path: "owner rotate-key --reset-policy",
  reason: "Scheduled witnessed benchmark rotation", noticeId: "fixture/1", noticeSha256: "0x" + "a".repeat(64), intentAt,
  operator: { osUser: "ops", uid: 501, host: "fixture" } });

/** Binds the witness with a short-lived handle (the CLI's witness add), then opens the handle that rotates. */
export async function bindWitness({ historyFile, domain, now, ids, witness, keys = {} }) {
  const policy = { mode: "sync", witnesses: [{ url: witness.url, verifierKey: witness.verifierKey }] };
  const setup = openLocalOwner({ historyFile, domain, ...OWNER, now, ...(ids === undefined ? {} : { ids }), witness: policy, ...keys });
  try { await setup.addWitness({ url: witness.url, verifierKey: witness.verifierKey }, { mode: "sync" }); await setup.flush(); } finally { setup.close(); }
  return policy;
}

/** SHA-256 of bytes [start, end) of a file, streamed. */
export function fileDigest(path, start = 0, end = statSync(path).size) {
  const fd = openSync(path, "r"), hash = createHash("sha256"), buffer = Buffer.allocUnsafe(MiB);
  try {
    for (let at = start; at < end;) {
      const n = readSync(fd, buffer, 0, Math.min(buffer.length, end - at), at);
      if (n === 0) throw new Error("short read");
      hash.update(buffer.subarray(0, n));
      at += n;
    }
  } finally { closeSync(fd); }
  return hash.digest("hex");
}
