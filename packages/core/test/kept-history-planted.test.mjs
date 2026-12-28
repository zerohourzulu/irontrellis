// The setting IRONTRELLIS_KEPT_HISTORY_MIB in the BUILT package, as an operator uses it: no test condition, the product's own sizes
// (pieces of 1 MiB, nothing kept under 1 MiB). item13-compare.test.mjs plants its changes with pieces of 512 bytes, set by a test
// seam; here one byte of a real history of about 3 MiB changes at the places where a comparison in pieces could miss it: the
// first and the last byte, both sides of a page border and of a piece border, and a tail that this process or another one wrote.
// Each case runs twice, setting absent and setting given. Both must refuse, for the same reason, and with the setting the last
// check before the change must have been a comparison: otherwise the case shows nothing about it.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tracked } from "./support/tmp.mjs";

const SIDE = fileURLToPath(new URL("./support/kept-planted-side.mjs", import.meta.url));
const DIST = fileURLToPath(new URL("../dist/kept-history.js", import.meta.url));
const MIB = 1024 * 1024;
const root = tracked(mkdtempSync(join(realpathSync(tmpdir()), "irontrellis-kept-planted-")));

function side(mode, input, setting) {
  const env = { ...process.env };
  for (const name of ["NODE_TEST_CONTEXT", "IRONTRELLIS_TEST_KEPT_HISTORY", "IRONTRELLIS_KEPT_HISTORY_MIB"]) delete env[name];
  env.NODE_OPTIONS = (env.NODE_OPTIONS ?? "").split(/\s+/).filter((o) => o !== "" && o !== "--conditions=irontrellis-test").join(" ");
  if (setting !== undefined) env.IRONTRELLIS_KEPT_HISTORY_MIB = setting;
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SIDE, mode, JSON.stringify(input)], { env, stdio: ["ignore", "pipe", "pipe"] });
    let out = "", err = "";
    child.stdout.on("data", (b) => { out += b; }); child.stderr.on("data", (b) => { err += b; });
    child.once("error", reject);
    child.once("close", (code) => { if (code === 0) resolve(JSON.parse(out)); else reject(new Error(mode + " ended with " + code + ": " + err + out)); });
  });
}

let made;
/** One history for the file, a little under 3 MiB, so that the other writer's 180 KB cross the next piece border. */
const history = () => (made ??= (async () => {
  assert.ok(existsSync(DIST), "the package is built (pnpm -r build): a missing build is not a pass");
  const folder = join(root, "made"); mkdirSync(folder, { mode: 0o700 });
  const facts = await side("build", { file: join(folder, "history.jsonl"), bytes: 3 * MIB - 100 * 1024 });
  assert.ok(facts.bytes > 2 * MIB && facts.bytes < 3 * MIB - 50 * 1024, "the size of the history: " + facts.bytes);
  return { folder, ...facts };
})());
let runs = 0;
async function run(tail, at, when, setting) {
  const { folder, domain, privateKey } = await history();
  const own = join(root, "case-" + (runs += 1));
  cpSync(folder, own, { recursive: true, mode: 0 });
  return side("case", { file: join(own, "history.jsonl"), domain, privateKey, tail, at, when }, setting);
}

const PLACES = ["first byte", "last byte", "last byte of a page", "first byte of a page", "last byte of a piece", "first byte of a piece"];
const CASES = [
  ...["permission", "call", "while the call is out"].flatMap((when) => ["nothing", ...PLACES].map((at) => ["none", at, when])),
  ...["nothing", "last byte before the tail", "first byte of the tail", "middle of the tail", "last byte"].map((at) => ["own", at, "permission"]),
  ...["nothing", "last byte before the tail", "first byte of the tail", "middle of the tail", "last byte of a piece in the tail", "first byte of a piece in the tail", "last byte"].map((at) => ["other", at, "permission"]),
  ...["nothing", "first byte of the tail", "middle of the tail", "last byte", "first byte"].map((at) => ["other, unread", at, "permission"]),
];
test("the kept copy in the built package: one changed byte is refused as it is without the setting", { concurrency: 4 }, async (t) => {
  await history();
  await Promise.all(CASES.map(([tail, at, when]) => t.test("tail: " + tail + "; changed: " + at + "; before: " + when, async (t) => {
    const off = await run(tail, at, when), on = await run(tail, at, when, "8");
    t.diagnostic(JSON.stringify({ off, on }));
    for (const [name, r] of [["off", off], ["on", on]]) assert.ok(r.warm.length >= 2 && r.warm.every((s) => s === "SUBMITTED"), name + ": the calls before the change went through");
    assert.deepEqual([off.before.how, off.before.reason, off.after], ["hashed", "off", "hashed"], "without the setting every check hashes");
    assert.deepEqual([on.before.how, on.before.reason], ["compared", undefined], "with the setting the check before the change was a comparison");
    if (tail !== "other, unread") assert.equal(on.before.bytes, on.size, "that comparison covered the whole file, the tail included");
    const verdict = (r) => ({ status: r.status, admission: r.admission, refusal: r.refusal, sent: r.sent, written: r.written });
    assert.deepEqual(verdict(on), verdict(off), "the same verdict");
    if (at === "nothing") {
      assert.equal(on.refusal, undefined, "the control goes through");
      assert.equal(on.after, "compared");
      if (when !== "permission") assert.deepEqual([on.status, on.sent], ["SUBMITTED", 1]);
    } else if (when === "while the call is out") {
      // The call had left before the change. What came back cannot be recorded, and the answer says so.
      assert.equal(on.sent, 1);
      assert.ok(on.refusal !== undefined || on.status === "OUTCOME_UNKNOWN", "not reported as a success: " + JSON.stringify(verdict(on)));
    } else {
      // A reading refuses with an error. For a call the admission is written first, and the full check just before the call is
      // sent finds the change: NOT_INVOKED. That is so without the setting too (the verdicts above are the same).
      assert.ok(typeof on.refusal === "string" || (when === "call" && on.status === "NOT_INVOKED" && on.admission === "ADMITTED"), "refused: " + JSON.stringify(verdict(on)));
      assert.equal(on.sent, 0, "nothing was sent");
      if (typeof on.refusal === "string") assert.equal(on.written, 0, "nothing was written");
      assert.equal(on.after, "compared", "the check that found it was a comparison");
    }
  })));
});
