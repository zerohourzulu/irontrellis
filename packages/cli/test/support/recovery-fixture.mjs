import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as core from "@ramex-labs/irontrellis";
import { tracked } from "./tmp.mjs";

export async function recoverable(t, policy, witness, versionSet, coOwnerFile = false) {
  const dir = tracked(mkdtempSync(join(tmpdir(), "irontrellis-cli-recover-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl"), keys = join(dir, "keys");
  mkdirSync(keys, { mode: 0o700 });
  const co = coOwnerFile ? core.createOwnerKeyFile(join(keys, "co.json"), "owner:2") : core.generateKeyPair("ed25519", "owner:2");
  const owner = await core.createLocalOwner({ historyFile: history, domain: core.createLocalDomain(), owner: "operations", controller: "operator", now: () => Date.now(), witness: witness ?? false, nextKey: false,
    ...(versionSet === undefined ? {} : { versionSet }),
    coOwnerKeys: [{ keyId: co.keyId, scheme: co.scheme, credential: co.credential }] });
  await owner.createAgent({ id: "bea" });
  const n1 = core.createNextOwnerKeyFile(join(keys, "n1.json"), "next:1"), n2 = core.createNextOwnerKeyFile(join(keys, "n2.json"), "next:2");
  const pub = (s) => ({ keyId: s.keyId, scheme: s.scheme, credential: s.credential });
  const prepared = await owner.prepareControlEvent({ type: "OWNER_KEYS_ROTATED", data: { ownerKeys: owner.ownerKeyStatus().ownerKeys, nextKeyDigests: [core.ownerKeyDigest(pub(n1)), core.ownerKeyDigest(pub(n2))], ownerPolicy: policy } });
  await owner.submitControlEvent(prepared, [await core.authorizeControlEvent(core.loadOwnerKeyFile(core.ownerKeyPathFor(history)), prepared)]);
  if (witness !== undefined) await owner.flush();
  owner.close();
  const x1 = core.generateKeyPair("ed25519", "x:1"), x2 = core.generateKeyPair("ed25519", "x:2");
  return { dir, history, keys, n1, n2, x1, x2 };
}
