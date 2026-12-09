// MR-490 (a) (Coordinator, 9 Dec 2026; LANE-2b run48 in the suite): the gateway's call path signs with session keys and needs no owner
// key. With the owner key files OUT of the case (moved to another folder, as the approved wording says), an admitted gateway session
// serves its calls (the gateway's own start path: loadGatewayConfig, then createGateway); an owner write (revoke) is refused,
// KEY_UNAVAILABLE, with nothing written; with the key back the revoke is signed, and the session's next call is DENIED with the key
// out again. Red first on a mutant (mut-mr490.json): a start path that reads the owner key file fails the first served call.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { ownerKeyPathFor } from "@ramex-labs/irontrellis";
import { createDemoCase } from "../dist/demo.js";
import { loadGatewayConfig } from "../dist/config.js";
import { createGateway } from "../dist/gateway.js";
import { revokeAuthority } from "../dist/operations.js";
import { tracked } from "./support/tmp.mjs";

test("MR-490 (a): with the owner key out of the case, an admitted gateway session serves; revoke is refused KEY_UNAVAILABLE and writes nothing; with the key back it is signed, and the next call is DENIED", async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-mr490-"))));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const made = await createDemoCase(join(root, "case"));
  await made.owner.close?.();
  const history = made.local.historyFile;
  const keyFiles = [ownerKeyPathFor(history), history + ".owner-next-key.json"];
  const away = join(root, "owner-keys");
  mkdirSync(away, { mode: 0o700 });
  const moveOut = () => { for (const f of keyFiles) if (existsSync(f)) renameSync(f, join(away, basename(f))); };
  const moveIn = () => { for (const f of keyFiles) { const a = join(away, basename(f)); if (existsSync(a)) renameSync(a, f); } };
  const serve = async (job, args) => { const g = await createGateway(loadGatewayConfig(made.configFile).options); try { return await g.run(job, args); } finally { await g.close(); } };
  moveOut();
  assert.equal(existsSync(ownerKeyPathFor(history)), false, "premise: no owner key file in the case");
  assert.equal((await serve("read_incident", { document: "incident" })).status, "RESPONSE_RETAINED", "an allowed call is served with no owner key");
  const before = readFileSync(history);
  await assert.rejects(revokeAuthority({ historyFile: history, authority: "write" }), (e) => e.code === "KEY_UNAVAILABLE", "an owner write without the owner key is refused, named");
  assert.deepEqual(readFileSync(history), before, "nothing was revoked or written");
  moveIn();
  assert.equal((await revokeAuthority({ historyFile: history, authority: "write" })).status, "AUTHORITY_REVOKED", "the owner's write, with the key back");
  moveOut();
  assert.equal((await serve("create_incident_ticket", { title: "after the revoke" })).status, "DENIED", "the revocation reaches the session; the key is out again");
});
