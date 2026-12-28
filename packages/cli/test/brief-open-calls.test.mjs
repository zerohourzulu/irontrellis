// `irontrellis brief`: calls that were admitted and have no outcome stand under "Open now", in a history of any length, and a call
// whose result could not be kept is not called refused. Build first (pnpm -r build).
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { createLocalDomain, createLocalOwner, generateKeyPair, openHistoryStore, signHashWith } from "../../core/dist/index.js";
import { openLocalEvidenceTool, selectEvidence } from "../../core/dist/evidence.js";
import { recordRefusal } from "../../core/dist/operator-records.js";
import { buildBriefing } from "../../core/dist/briefing.js";
import { tracked } from "./support/tmp.mjs";
import { homeEnv, isolateHome } from "./support/home-env.mjs";
isolateHome();
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)), HOUR = 3_600_000;

test("two calls whose outcome is unknown: one line with the number, the oldest and the command that lists them; an answered call is not counted", async () => {
  const dir = tracked(fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "it-open-")))), home = join(dir, "home"), inputDirectory = join(dir, "in"), outputDirectory = join(dir, "out"), historyFile = join(dir, "h.jsonl");
  for (const d of [inputDirectory, outputDirectory]) fs.mkdirSync(d, { mode: 0o700 });
  const source = join(inputDirectory, "a.txt"); fs.writeFileSync(source, "Synthetic.\n", { mode: 0o600 });
  const config = { historyFile, domain: createLocalDomain(), owner: "operations", controller: "operator", now: Date.now }, owner = await createLocalOwner(config), pair = generateKeyPair("ed25519", "key:s1"), expiresAt = Date.now() + HOUR;
  await owner.createAgent({ id: "bea" }); await owner.createRole({ id: "reviewer" }); await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift", number: 1 });
  await owner.admitRuntime({ session: "s1", agent: "bea", epoch: 1, key: "key:s1", credential: pair.credential, expiresAt }); await owner.grant({ id: "g", to: "bea", actions: ["collect-evidence-packet"], resources: ["incident:42"], expiresAt });
  const tool = openLocalEvidenceTool({ ...config, session: "s1", signHash: signHashWith(pair), inputDirectory, outputDirectory, selection: selectEvidence(inputDirectory), resource: "incident:42", role: "reviewer", tenure: "shift" });
  const collect = (operationId) => tool.collect({ operationId, resource: "incident:42" });
  const env = { ...process.env, ...homeEnv(home), NO_COLOR: "1", IRONTRELLIS_HOME: home }, brief = (...more) => { const r = spawnSync(process.execPath, [BIN, "--history", historyFile, "brief", ...more], { encoding: "utf8", env, timeout: 120_000 }); assert.equal(r.status, 0, r.stdout + r.stderr); return r.stdout.replace(/\s+/g, " "); };
  assert.equal((await collect("answered")).packet.status, "PACKET_VERIFIED"); assert.match(brief(), /Open now \(0\)/);
  fs.writeFileSync(source, "Changed since.\n"); for (const id of ["first", "second"]) assert.notEqual((await collect(id)).packet.status, "PACKET_VERIFIED");
  assert.match(brief(), /Open now \(1\) - .*2 calls were admitted and have no outcome in the history\. The oldest is first of agent bea, from .* Next: irontrellis survives bea/);
  const open = JSON.parse(spawnSync(process.execPath, [BIN, "--history", historyFile, "brief", "--json"], { encoding: "utf8", env }).stdout).open.find((i) => i.kind === "calls-without-outcome"); assert.equal(open.count, 2);
  // The gateway's own record of a call whose result it could not keep, and of one it did refuse.
  const before = process.env.IRONTRELLIS_HOME; process.env.IRONTRELLIS_HOME = home;
  try { for (const [code, effect] of [["UNSUPPORTED_RESULT", "possible"], ["INVALID_ARGUMENTS", "none"]]) assert.equal(recordRefusal({ surface: "mcp-client", operation: "tools/call", code, effect, historyPath: historyFile }).recorded, true); }
  finally { if (before === undefined) delete process.env.IRONTRELLIS_HOME; else process.env.IRONTRELLIS_HOME = before; }
  const said = brief(); assert.match(said, /tools\/call ended without a known result for [^:]+: UNSUPPORTED_RESULT\. It may have been carried out\./); assert.match(said, /tools\/call was refused for [^:]+: INVALID_ARGUMENTS\./);
});

test("a history with 5,000 calls: the line counts them all, and only the ones without an outcome", () => {
  const dir = tracked(fs.mkdtempSync(join(tmpdir(), "it-open-"))), n = 5000, id = (i) => "call:" + i, ids = Array.from({ length: n }, (_, i) => i), lost = new Set([7, 4000, 4999]);
  const view = { events: ids.map((i) => ({ id: "e" + i, type: "TRANSACTION_INTENT_ADMITTED", timestamp: 1000 + i, data: {} })), eventHistoryHashes: ids.map((i) => "0x" + i), head: { position: n - 1, hash: "0x" + (n - 1), canonicalTime: 1000 + n },
    intentAdmissions: new Map(ids.map((i) => [id(i), { intentId: id(i), actorId: "ann", admissionEventPosition: i }])), intentConsumptions: new Map(ids.filter((i) => !lost.has(i)).map((i) => [id(i), {}])), admissionLapses: new Map([[id(4000), {}]]), intentOutcomeStates: new Map() };
  const { briefing } = buildBriefing({ historyPath: join(dir, "h.jsonl"), historyId: "0x1", view, trigger: "command", home: join(dir, "home"), me: { id: "uid:1" } }), open = briefing.open.filter((i) => i.kind === "calls-without-outcome");
  assert.deepEqual(open.map((i) => [i.count, i.position]), [[2, 7]]); assert.match(open[0].sentence, /^2 calls were admitted and have no outcome in the history\. The oldest is call:7 of agent ann/);
});

test("survives in a history too long for its answer: said in words, with the export and the brief as the way on (the text only)", async () => {
  const { renderSurvives } = await import("../dist/render.js"), { Lines, style } = await import("../dist/output.js"), out = new Lines(), scope = { headRelationship: "EXACT", freshness: "UNKNOWN", finality: "UNKNOWN" };
  renderSurvives(style({ isTTY: false, env: {} }), out, "ann", { epistemicStatus: "INDETERMINATE", code: "OUTPUT_LIMIT_EXCEEDED", scope }, 0);
  assert.match(out.text(), /^INDETERMINATE  survives ann \(INDETERMINATE: OUTPUT_LIMIT_EXCEEDED\)/); assert.match(out.text(), /longer than this command gives.*nothing is wrong with the history\.\n  Next: irontrellis export/); assert.match(out.text(), /irontrellis brief counts those calls/);
  const other = new Lines(); renderSurvives(style({ isTTY: false, env: {} }), other, "ann", { epistemicStatus: "INDETERMINATE", code: "EVIDENCE_UNAVAILABLE", scope }, 0); assert.doesNotMatch(other.text(), /export/);
});
