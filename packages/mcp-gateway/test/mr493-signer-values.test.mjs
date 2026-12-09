// MR-493 (batch 13) through the gateway's owner write (revoke): the owner key is a reference to a command signer whose program folder
// and argument carry a marker and which writes the marker on stderr and fails. The refusal (message and detail) holds none of it, and
// names the key reference file; nothing is written. Red at 5b6fd136 (the EXIT refusal carried the signer's stderr).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ownerKeyPathFor } from "@ramex-labs/irontrellis";
import { createDemoCase } from "../dist/demo.js";
import { revokeAuthority } from "../dist/operations.js";
import { tracked } from "./support/tmp.mjs";

const MARK = "qx7privm";
test("MR-493: the gateway's owner write with a failing command signer: refused SIGNER_FAILED; no argv, program folder or signer output in the message or the detail; nothing written", async (t) => {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-mr493-gw-"))));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const made = await createDemoCase(join(root, "case"));
  await made.owner.close?.();
  const history = made.local.historyFile, keyFile = ownerKeyPathFor(history);
  const material = JSON.parse(readFileSync(keyFile, "utf8"));
  const folder = join(root, MARK + "-bin"); mkdirSync(folder, { recursive: true });
  const script = join(folder, "sign.mjs");
  writeFileSync(script, 'process.stdin.resume(); process.stdin.on("end", () => { process.stderr.write("' + MARK + ' failed for " + (process.argv[2] ?? "") + "\\n"); process.exit(3); });\n', { mode: 0o700 });
  rmSync(keyFile);
  writeFileSync(keyFile, JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: material.keyId, scheme: "ed25519", publicKey: material.credential, signer: { kind: "command", argv: [process.execPath, script, "--label=" + MARK + "-arg"], timeoutMs: 20000 } }) + "\n", { mode: 0o600 });
  const before = readFileSync(history);
  let e; try { await revokeAuthority({ historyFile: history, authority: "write" }); } catch (error) { e = error; }
  assert.ok(e !== undefined, "the revoke was refused");
  const text = String(e.message) + "\n" + JSON.stringify(e.detail ?? null) + "\n" + JSON.stringify(e.context ?? null);
  assert.ok(!text.toLowerCase().includes(MARK), "a value from the key reference or the signer's output is shown: " + text.slice(0, 600));
  assert.ok(text.includes(keyFile) || text.includes(JSON.stringify(keyFile).slice(1, -1)), "the key reference file is named: " + text.slice(0, 600));
  assert.deepEqual(readFileSync(history), before, "nothing was written");
});
