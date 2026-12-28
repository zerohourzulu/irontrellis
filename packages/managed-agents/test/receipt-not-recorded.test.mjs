// The handler has run, and the history can't take the receipt's record: the answer says so, and a repeat records only the receipt.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { governed } from "../dist/index.js";
import { setup } from "./helpers.mjs";

const HOLDER = fileURLToPath(new URL("./support/hold-writer-lock.mjs", import.meta.url));
/** A backend: another program takes the writer lock just before the receipt's record is appended, for `hold` ms. */
async function busyAtReceipt(t, hold) {
  const s = await setup(t);
  let ended, signedAfter = 0;
  const signHash = async (hash) => {
    const signature = await s.local.signHash(hash);
    // Core signs the receipt first and then its record, which it appends right after.
    if (s.effects === 1 && ++signedAfter === 2) {
      const child = spawn(process.execPath, [HOLDER, s.local.historyFile, String(hold)], { stdio: ["ignore", "pipe", "inherit"] });
      ended = once(child, "exit");
      t.after(() => child.kill());
      await once(child.stdout, "data");
    }
    return signature;
  };
  const backend = governed({ ...s.options, local: { ...s.local, signHash }, initializeJournal: false });
  t.after(() => backend.close());
  const receipts = () => s.events().filter((e) => e.type === "RECEIPT_RECORDED").length;
  return { s, backend, receipts, ended: () => ended };
}
test("another program writes when the receipt is recorded: the record waits and is made once", async (t) => {
  const { s, backend, receipts, ended } = await busyAtReceipt(t, 500);
  const r = await backend.record(s.call);
  assert.ok(ended(), "setup: the lock was taken at the receipt");
  assert.deepEqual([r.status, r.receipt?.status, s.effects, receipts()], ["CORE_RESULT", "RECEIPT_RESULT", 1, 1]);
});
test("the lock is held past the bound: not CORE_RESULT but receiptError, and the same call again records only the receipt", async (t) => {
  const { s, backend, receipts, ended } = await busyAtReceipt(t, 9000);
  const r = await backend.record(s.call);
  assert.ok(ended(), "setup: the lock was taken at the receipt");
  assert.equal(receipts(), 0);
  assert.deepEqual([r.status, r.receiptError?.code, r.receiptError?.mayHaveCommitted, r.receipt?.recording.status], ["UNCERTAIN", "RECEIPT_UNAVAILABLE", true, "UNAVAILABLE"]);
  await ended();
  const again = await backend.record(s.call);
  assert.equal(again.status, "CORE_RESULT", JSON.stringify(again.receiptError));
  assert.equal(again.receiptError, undefined);
  assert.deepEqual([s.effects, receipts()], [1, 1]);
});
