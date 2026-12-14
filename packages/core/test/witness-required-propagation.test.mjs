// Q2 and Q3 (Astra 20261213T000307Z; 20261213T001608Z section 3): a head refusal this process could not write into the side file
// is returned with that said (and shown by status), a verified clear is not undone by a later unrelated update, and the policy
// of a new history that could not be written into the side file is a finding of the committed creation. A writer process
// (support/witness-lock-child.mjs) holds the side file's lock while the owner API runs here.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";
import { startFakeWitness } from "./helpers/fake-witness.mjs";
import { tracked } from "./support/tmp.mjs";
const { FORMAT1_TEST_TOOLING } = await import("../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../src/events.ts");
const { createLocalOwner: createLocalOwnerDefault, createLocalDomain: createLocalDomainDefault } = await import("../src/owner.ts");
const createLocalOwner = (options) => createLocalOwnerDefault({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...options });
const createLocalDomain = (options = {}) => createLocalDomainDefault({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, ...options });
const { readWitnessState, witnessStatePathFor } = await import("../src/witness-state.ts");

const MODULE = new URL("../src/witness-state.ts", import.meta.url).href;
const CHILD = fileURLToPath(new URL("./support/witness-lock-child.mjs", import.meta.url));
const GATES = new URL("./support/fs-gates.mjs", import.meta.url).href;
let clock = 2_000_000;
const now = () => (clock += 1);

function place() {
  const directory = realpathSync(tracked(mkdtempSync(join(tmpdir(), "wreq-"))));
  const historyFile = join(directory, "history.jsonl"), statePath = witnessStatePathFor(historyFile);
  return { directory, historyFile, statePath, lockPath: statePath + ".lock" };
}
/** A writer process that holds the side file's lock (its own unrelated real-field update) until `hold` exists. */
function holder(h, id, hold) {
  const spec = { id, dir: h.directory, module: MODULE, statePath: h.statePath, lockPath: h.lockPath, edit: { kind: "latestCheckpoint", origin: "unrelated.example" }, hold };
  const env = { ...process.env, W1_FSGATE: JSON.stringify({ id, lockPath: h.lockPath, statePath: h.statePath, rules: [] }) };
  const cp = spawn(process.execPath, ["--experimental-strip-types", "--no-warnings", "--import", GATES, CHILD, JSON.stringify(spec)], { env, stdio: ["ignore", "ignore", "pipe"] });
  const bound = setTimeout(() => cp.kill("SIGKILL"), 60000);
  const ended = new Promise((resolve) => cp.on("exit", (code, signal) => { clearTimeout(bound); resolve({ code, signal }); }));
  return { ended, inside: join(h.directory, id + ".inside") };
}
async function until(condition, what, ms = 15000) {
  const end = Date.now() + ms;
  while (!condition()) { if (Date.now() > end) throw new Error("timed out waiting for " + what); await sleep(5); }
}
const refusalsIn = (doc) => Object.values(doc.witnesses).filter((entry) => entry.headRefused !== undefined);

test("T15 a head refusal that cannot be written into the side file is returned with that said, and status shows it; T16 a verified clear afterwards is not undone by an unrelated required update", async (t) => {
  const w = await startFakeWitness({ name: "one", seed: 1 });
  const w2 = await startFakeWitness({ name: "two", seed: 2 });
  t.after(() => Promise.all([w.close(), w2.close()]));
  const h = place();
  const owner = await createLocalOwner({ historyFile: h.historyFile, domain: createLocalDomain(), owner: "owner", controller: "controller", now });
  await owner.createAgent({ id: "agent:1" });
  await owner.addWitness({ url: w.url, verifierKey: w.verifierKey }, { mode: "sync" });
  w.rejectHeads = "HEAD_REFUSED_BY_TEST";
  const go = join(h.directory, "go");
  const hold = holder(h, "holder", go);
  await until(() => existsSync(hold.inside), "the holder inside its update");
  let failure;
  try { await owner.createAgent({ id: "agent:2" }); } catch (error) { failure = error; }
  const status = owner.witnessStatus();
  writeFileSync(go, "");
  await hold.ended;
  // T15: the refusal is reported for the committed write, and says it is not in the side file.
  assert.equal(failure?.code, "COMMITTED_WITH_FINDING", String(failure?.message));
  assert.match(failure.message, /NOT recorded in the side file/, "the finding says the refusal is not recorded for other processes");
  const entry = status.witnesses.find((x) => x.verifierKey === w.verifierKey);
  assert.equal(entry?.sideFile?.recorded, false, "status shows the unwritten record: " + JSON.stringify(entry));
  assert.equal(entry.sideFile.kind, "record");
  assert.ok(entry.headRefused !== undefined, "the local finding stays active");
  assert.equal(refusalsIn(readWitnessState(h.statePath)).length, 0, "guard: it really is not in the side file");
  // T16: the witness accepts again; a verified answer clears the refusal (written), and a later unrelated required update
  // (addWitness) never writes the old record back.
  w.rejectHeads = undefined;
  await owner.flush();
  const cleared = owner.witnessStatus().witnesses.find((x) => x.verifierKey === w.verifierKey);
  assert.equal(cleared?.headRefused, undefined, "cleared by a verified answer");
  assert.equal(cleared?.sideFile, undefined, "nothing pending for the side file any more");
  await owner.addWitness({ url: w2.url, verifierKey: w2.verifierKey }, { mode: "sync" });
  assert.equal(refusalsIn(readWitnessState(h.statePath)).length, 0, "no refusal record came back");
  owner.close();
});

test("T18 the witness policy of a new history that cannot be written into the side file is a finding of the committed creation", async (t) => {
  const w = await startFakeWitness({ name: "one", seed: 3 });
  t.after(() => w.close());
  const h = place();
  const go = join(h.directory, "go");
  const hold = holder(h, "holder", go);
  await until(() => existsSync(hold.inside), "the holder inside its update");
  let owner, failure;
  try {
    owner = await createLocalOwner({ historyFile: h.historyFile, domain: createLocalDomain(), owner: "owner", controller: "controller", now,
      witness: { witnesses: [{ url: w.url, verifierKey: w.verifierKey }], mode: "async" } });
  } catch (error) { failure = error; }
  writeFileSync(go, "");
  await hold.ended;
  owner?.close();
  assert.ok(existsSync(h.historyFile), "guard: the history was created");
  assert.equal(failure?.code, "COMMITTED_WITH_FINDING", "the creation is not reported as plain success when its side-file policy is missing: " + String(failure?.message ?? "no error"));
  assert.equal(failure.detail?.committed, true);
  assert.equal(typeof failure.detail?.eventId, "string");
  assert.match(failure.message, /witness policy into the side file/);
  assert.match(failure.message, /do not create it again/);
  assert.equal(readWitnessState(h.statePath).policy, undefined, "guard: the side file has no policy");
});
