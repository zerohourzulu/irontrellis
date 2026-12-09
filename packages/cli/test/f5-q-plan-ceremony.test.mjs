// The anchor-disclosure ceremony and an override's planned head (the Coordinator's rulings 20261123T072701Z, Q3, and
// 20261123T083826Z, R1 and R2). The guarantee, word for word:
// "A moved head refuses before any effect-bearing history signature is sent or stored, before any mutation,
// registration or publication send, and before any history change. A signed local audit intent, an ordinary read-only
// witness freshness request, and a signature made in memory but never sent or stored may come before the refusal. In a
// co-signing ceremony, approvals that other owners sign while the command waits may already be stored when the move is
// detected; the command then refuses and marks the ceremony's prepared request superseded, so none of its approvals can
// be used. If it cannot write that mark, it says so and names the file to remove."
// (a) A move after the anchor's first check and before the ceremony's prepared request is written stores nothing: the plan
// is checked again immediately before the requester's approval is signed and written.
// (b) A move while the ceremony waits for approvals is found by the check before the submission: refused, nothing
// submitted, the prepared request kept and marked superseded (<stem>.superseded.json), and any later collection or approval
// of it refused (ANCHOR_DISCLOSURE_SUPERSEDED).
// R1: a move while the ceremony waits, and the wait ends without quorum (a timeout): the plan is rechecked in collection's
// finally path, so the request is marked superseded on that exit too.
// R2: a mark that cannot be written refuses with ANCHOR_DISCLOSURE_SUPERSEDE_FAILED and names the prepared file to remove.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { serve, pemOf } from "./support/rekor-fixture.mjs";
import { fakeRekorV2 } from "../../core/test/helpers/fake-rekor.mjs";
import { nthPrepared, start, twoOfTwo } from "./support/cosign-fixture.mjs";

const core = await import("@ramex-labs/irontrellis");
const { main } = await import("../dist/cli.js");
const { collectAnchorDisclosure } = await import("../dist/cosign.js");
const { OVERRIDE_PLAN } = await import("#test-seams");
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" };
const dispositionOnly = { threshold: 1, byType: { OVERRIDE_DISPOSITION_RECORDED: 2 } }; // the anchor's disposition needs owner:2 too
const cli = async (args) => {
  let stdout = "", stderr = "";
  const code = await main([...args, "--json"], { stdout: (s) => { stdout += s; }, stderr: (s) => { stderr += s; } });
  let value; try { value = JSON.parse(stdout); } catch { value = undefined; }
  return { code, value, text: stdout + stderr };
};
/** Another writer appends an event (owner:1 alone may: only dispositions need two owners). */
const move = (history, id) => {
  const r = spawnSyncBounded(process.execPath, [BIN, "agent", "create", id, "--history", history, "--json"], { encoding: "utf8", env }, 60_000);
  assert.equal(r.status, 0, r.stdout + r.stderr);
};
const ceremonyFiles = (dir) => readdirSync(dir).filter((n) => n.startsWith("anchor-disclosure.")).sort();
const posts = (target) => target.requests.filter((q) => (q.init?.method ?? "GET") === "POST");

async function fixture(t) {
  const h = await twoOfTwo(t, { versionSet: "2.3", ownerPolicy: dispositionOnly });
  const target = fakeRekorV2({ origin: "ceremony.irontrellis.test" });
  const url = await serve(t, target);
  const logKey = join(h.dir, "target.pem");
  writeFileSync(logKey, pemOf(target));
  const args = ["anchor", "--kind", "rekor", "--url", url, "--log-key", logKey, "--log-origin", target.log.origin, "--allow-remote",
    "--reason", "ceremony control: the history moves", "--history", h.history, "--cosign-dir", h.cosignDir];
  return { h, target, args };
}

test("Q3 (a): a move after the anchor's first check and before the prepared request is written: refused, no prepared file, no approval signed", async (t) => {
  const { h, target, args } = await fixture(t);
  const asked = [];
  OVERRIDE_PLAN.anchorSigner = (signer) => ({ ...signer,
    signHash: (hash, options) => { asked.push(options?.purpose ?? "signHash"); return signer.signHash(hash, options); },
    ...(signer.signHashSync === undefined ? {} : { signHashSync: (hash) => { asked.push("signHashSync"); return signer.signHashSync(hash); } }) });
  let moved = false;
  OVERRIDE_PLAN.beforeDisclosure = async () => { delete OVERRIDE_PLAN.beforeDisclosure; move(h.history, "mover-a"); moved = true; };
  t.after(() => { delete OVERRIDE_PLAN.beforeDisclosure; delete OVERRIDE_PLAN.anchorSigner; });
  const r = await cli([...args, "--cosign-timeout", "5s"]);
  assert.equal(r.value?.error?.code, "OVERRIDE_HISTORY_MOVED", r.text);
  assert.ok(moved, "the history moved after the first check");
  t.diagnostic("the anchor's owner signer was asked: " + JSON.stringify(asked));
  assert.deepEqual(asked.filter((purpose) => purpose === "anchor-disclosure"), [], "no requester approval signed");
  assert.deepEqual(ceremonyFiles(h.cosignDir), [], "no prepared request or approval stored");
  assert.deepEqual(posts(target), [], "nothing submitted");
});

test("Q3 (b): a move while the ceremony waits: refused, nothing submitted, the request marked superseded, and a later collection or approval refused", async (t) => {
  const { h, target, args } = await fixture(t);
  const trusted = join(h.dir, "independent.jsonl");
  writeFileSync(trusted, readFileSync(h.history), { mode: 0o600 });
  const writer = start([...args, "--cosign-timeout", "30s"]);
  const prepared = await nthPrepared(h.cosignDir, 1, writer);
  assert.match(prepared, /anchor-disclosure\.[0-9a-f-]+\.prepared\.json$/);
  const request = readFileSync(prepared);
  move(h.history, "mover-b"); // the history moves while the requester waits for owner:2
  const peer = start(["cosign", prepared, "--key", h.o2File, "--trusted-history", trusted, "--yes"]);
  const done = await writer.done;
  assert.equal(done.value?.error?.code, "OVERRIDE_HISTORY_MOVED", done.stdout + done.stderr);
  assert.deepEqual(posts(target), [], "nothing submitted to the log");
  assert.deepEqual(readFileSync(prepared), request, "the prepared request is kept as it was");
  const markerPath = prepared.replace(/\.prepared\.json$/, ".superseded.json");
  assert.ok(existsSync(markerPath), "the request is marked superseded");
  const marker = JSON.parse(readFileSync(markerPath, "utf8"));
  assert.deepEqual([marker.version, marker.request, marker.reason], ["irontrellis-anchor-disclosure-superseded/1", prepared.slice(h.cosignDir.length + 1), "OVERRIDE_HISTORY_MOVED"]);
  const peerDone = await peer.done;
  t.diagnostic("the co-signer while the ceremony waited: " + JSON.stringify(peerDone.value?.error?.code ?? peerDone.value));
  assert.notEqual(peerDone.code, 0, "the co-signer's approval leads nowhere: " + peerDone.stdout);
  // A later approval of the superseded request is refused before anything is signed.
  const again = start(["cosign", prepared, "--key", h.o2File, "--trusted-history", trusted, "--yes"]);
  const againDone = await again.done;
  assert.equal(againDone.value?.error?.code, "ANCHOR_DISCLOSURE_SUPERSEDED", againDone.stdout + againDone.stderr);
  // A later collection of it is refused before the requester's approval is signed.
  const asked = [];
  const owner1 = core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history));
  const spy = { ...owner1, signHash: (hash, options) => { asked.push(options?.purpose ?? "signHash"); return owner1.signHash(hash, options); } };
  const state = core.openHistoryStore(h.history, { inspect: true, witness: false }).state();
  const parsed = JSON.parse(request.toString("utf8")).request;
  await assert.rejects(collectAnchorDisclosure(state, parsed, spy, { dir: h.cosignDir, monotonicDeadline: performance.now() + 5_000 }, () => {}),
    (error) => error.code === "ANCHOR_DISCLOSURE_SUPERSEDED");
  assert.deepEqual(asked, [], "nothing signed by the refused collection");
  assert.deepEqual(posts(target), []);
});

/** Waits (asynchronously: the command runs in this process) until the ceremony's prepared request appears. */
async function preparedRequest(dir, running) {
  let finished = false;
  running.then(() => { finished = true; }, () => { finished = true; });
  for (const end = Date.now() + 30_000; Date.now() < end;) {
    const name = ceremonyFiles(dir).find((n) => n.endsWith(".prepared.json"));
    if (name !== undefined) return join(dir, name);
    if (finished) throw new Error("the command ended before its ceremony prepared a request: " + JSON.stringify(await running));
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
  throw new Error("timed out waiting for the prepared request");
}
/** A later collection of the request: refused before anything is signed. */
async function laterCollectionRefused(h, prepared) {
  const asked = [];
  const owner1 = core.loadOwnerKeyFile(core.ownerKeyPathFor(h.history));
  const spy = { ...owner1, signHash: (hash, options) => { asked.push(options?.purpose ?? "signHash"); return owner1.signHash(hash, options); } };
  const state = core.openHistoryStore(h.history, { inspect: true, witness: false }).state();
  const request = JSON.parse(readFileSync(prepared, "utf8")).request;
  await assert.rejects(collectAnchorDisclosure(state, request, spy, { dir: h.cosignDir, monotonicDeadline: performance.now() + 5_000 }, () => {}),
    (error) => error.code === "ANCHOR_DISCLOSURE_SUPERSEDED");
  assert.deepEqual(asked, [], "nothing signed by the refused collection");
}

test("R1: a move while the ceremony waits, then a timeout without quorum: refused, the request marked superseded, a later collection refused", async (t) => {
  const { h, target, args } = await fixture(t);
  const running = cli([...args, "--cosign-timeout", "4s"]);
  const prepared = await preparedRequest(h.cosignDir, running);
  move(h.history, "mover-r1"); // no co-signer comes: the wait ends with the timeout
  const r = await running;
  assert.equal(r.value?.error?.code, "OVERRIDE_HISTORY_MOVED", r.text);
  assert.deepEqual(posts(target), [], "nothing submitted");
  const marker = prepared.replace(/\.prepared\.json$/, ".superseded.json");
  assert.ok(existsSync(marker), "the request is marked superseded on the timeout's exit too");
  assert.equal(JSON.parse(readFileSync(marker, "utf8")).reason, "OVERRIDE_HISTORY_MOVED");
  await laterCollectionRefused(h, prepared);
});

test("R2: the superseded mark cannot be written: ANCHOR_DISCLOSURE_SUPERSEDE_FAILED, naming the prepared file to remove", async (t) => {
  const { h, target, args } = await fixture(t);
  OVERRIDE_PLAN.beforeSupersede = () => { throw new Error("injected: the private directory refused the write"); };
  t.after(() => { delete OVERRIDE_PLAN.beforeSupersede; });
  const running = cli([...args, "--cosign-timeout", "4s"]);
  const prepared = await preparedRequest(h.cosignDir, running);
  move(h.history, "mover-r2");
  const r = await running;
  assert.equal(r.value?.error?.code, "ANCHOR_DISCLOSURE_SUPERSEDE_FAILED", r.text);
  t.diagnostic("the refusal: " + r.value.error.message);
  assert.ok(r.value.error.message.includes("could not be marked superseded"), r.value.error.message);
  // MR-190/MR-185 (f22, the Coordinator's rulings 2026-11-29T18:20:32Z): the row's text, not Core's message; the path is a named field.
  assert.ok(r.value.error.message.includes("Remove the prepared request file (preparedFile)"), "the message names the file to remove: " + r.value.error.message);
  assert.equal(r.value.error.fields?.preparedFile, prepared, "the full path is its own field");
  assert.ok(!r.value.error.message.includes(prepared), r.value.error.message);
  assert.equal(r.value.error.context?.prepared, prepared);
  assert.equal(existsSync(prepared.replace(/\.prepared\.json$/, ".superseded.json")), false, "no mark was written");
  assert.deepEqual(posts(target), [], "nothing submitted");
});
