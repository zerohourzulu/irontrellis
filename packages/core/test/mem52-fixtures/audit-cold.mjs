// Port of the retained M21 verify-fixtures.mjs. Preserve its feature and single-change checks.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import * as core from '../../src/index.ts';
import { encodedHistoryBytes } from '../../src/store.ts';
import { directory, manifest, ordinary, summary, digest } from './common.mjs';
const [output, bundle] = process.argv.slice(2);
const dir = directory(output);
const FCOLD = path.join(bundle, 'fixtures/fcold'), CRAFT = path.join(bundle,'fixtures/crafted');
const OUTJ = path.join(dir,'features.json');
const sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
const read = (f) => { const b = fs.readFileSync(f); return { b, ev: b.toString("utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l).event) }; };
const F = read(path.join(FCOLD, "case", "history.jsonl")), ev = F.ev, N = ev.length;
const at = (pred) => ev.map((e, i) => (pred(e) ? i : -1)).filter((i) => i >= 0);
const one = (pred, what) => { const p = at(pred); if (p.length < 1) throw new Error("missing " + what); return p[0]; };
const t = (x) => (e) => e.type === x;
const checks = {};
const pair = (name, a, b) => { checks[name] = { from: a, to: b, distance: b - a, ok: Number.isInteger(a) && Number.isInteger(b) && b - a >= 200 }; };
pair("outcome recorded long after its admission (ticket:1)", one((e) => e.type === "TRANSACTION_INTENT_ADMITTED" && e.data.intentId === "ticket:1", "ticket admission"), one((e) => e.type === "OUTCOME_OBSERVATION_RECORDED" && e.data.intentId === "ticket:1", "late outcome"));
pair("lapse of an old admission (parcel:1)", one((e) => e.type === "TRANSACTION_INTENT_ADMITTED" && e.data.intentId === "parcel:1", "parcel admission"), one((e) => e.type === "ADMISSION_LAPSE_RECORDED" && e.data.intentId === "parcel:1", "lapse"));
{ const p = one(t("OVERRIDE_DISPOSITION_RECORDED"), "override"); pair("override disposition covering old events", 0, p); checks["override disposition covering old events"].covers = ev[p].data.coveredEventIds; checks["override disposition covering old events"].ok &&= ev[p].data.coveredEventIds.includes(ev[0].id); }
const oc = one(t("OBLIGATION_CREATED"), "obligation"), term = one((e) => e.type === "AGENT_TERMINATED" && e.data.agentId === "a", "termination"), opa = one(t("OBLIGATION_PERFORMANCE_ASSIGNED"), "reassignment");
pair("obligation created, then its performer terminated", oc, term); pair("performer terminated and succeeded, then the obligation reassigned", term, opa);
checks["successor in the same role after termination"] = { at: at(t("ROLE_TRANSFERRED")), ok: at(t("ROLE_TRANSFERRED")).some((p) => p > term && p < term + 5) };
const cps = at(t("STATE_CHECKPOINT"));
checks["three STATE_CHECKPOINT events"] = { at: cps, ok: cps.length === 3 };
pair("checkpoint 1 to checkpoint 2", cps[0], cps[1]); pair("checkpoint 2 to checkpoint 3", cps[1], cps[2]);
{ const s = at(t("STORAGE_GENERATION_ADVANCED")).map((p) => ev[p].data); const byId = {}; for (const d of s) (byId[d.storageId] ??= []).push(d);
  const chain = Object.values(byId).find((l) => l.length >= 2 && l[1].previousGenerationId === l[0].generationId);
  checks["two storage recoveries (one storage id, two generations)"] = { generations: s.length, ok: chain !== undefined }; }
for (const [name, type] of [["owner key rotation", "OWNER_KEYS_ROTATED"], ["witness binding", "WITNESSES_BOUND"], ["duty policy", "ATTEMPT_DUTY_POLICY_ACTIVATED"], ["duty disposition", "ATTEMPT_DUTY_DISPOSITION_RECORDED"],
  ["duty contest", "ATTEMPT_DUTY_CONTEST_RECORDED"], ["refusal", "REQUEST_REFUSED"], ["rate-limited batch", "REFUSALS_RATE_LIMITED"], ["effects", "EFFECT_RECORDED"], ["counterparty receipt", "COUNTERPARTY_RECEIPT_RECORDED"],
  ["reconciliation observations", "RECONCILIATION_OBSERVED"], ["receipts", "RECEIPT_RECORDED"]]) { const p = at(t(type)); checks[name] = { type, count: p.length, first: p[0], ok: p.length > 0 }; }
checks["F-cold is the code's own store encoding"] = { ok: Buffer.compare(encodedHistoryBytes("irontrellis-event/2", ev), F.b) === 0 };
const craft = JSON.parse(fs.readFileSync(path.join(CRAFT, "CRAFT.json"), "utf8"));
const copies = craft.cases.map((c) => { const C = read(path.join(CRAFT, c.file)); const diff = C.ev.map((e, i) => (core.canonicalEncode(e) === core.canonicalEncode(ev[i]) ? -1 : i)).filter((i) => i >= 0);
  return { name: c.name, position: c.position, sha256: sha(C.b), sha256AsCrafted: c.sha256, events: C.ev.length, changedAt: diff, encoderOutput: Buffer.compare(encodedHistoryBytes("irontrellis-event/2", C.ev), C.b) === 0,
    fromGenesis: c.position, fromHead: N - 1 - c.position, selfCheck: c.selfCheck,
    ok: C.ev.length === N && diff.length === 1 && diff[0] === c.position && sha(C.b) === c.sha256 && c.position >= 200 && N - 1 - c.position >= 200 && c.position >= Math.ceil(0.35 * N) && c.position <= Math.floor(0.65 * N) &&
      (c.selfCheck.reSignedOriginalIdentical === true || (c.selfCheck.signatureReproduced === true && c.selfCheck.hashReproduced !== false)) }; });
const out = { fcold: { sha256: sha(F.b), bytes: F.b.length, events: N, sha256AsCrafted: craft.fcold.sha256 }, features: checks, copies,
  featuresOk: Object.values(checks).every((c) => c.ok), copiesOk: copies.every((c) => c.ok) && sha(F.b) === craft.fcold.sha256 };
out.status = out.featuresOk && out.copiesOk ? "PASS" : "FAIL";
fs.writeFileSync(OUTJ, JSON.stringify(out, null, 1) + "\n");
console.log(JSON.stringify({ status: out.status, events: N, featuresOk: out.featuresOk, copiesOk: out.copiesOk, failing: Object.entries(checks).filter(([, c]) => !c.ok).map(([k]) => k).concat(copies.filter((c) => !c.ok).map((c) => c.name)) }));
if (out.status !== "PASS") process.exitCode = 1;

assert.equal(out.status, 'PASS');
const state = ordinary(F.b);
const pinned = JSON.parse(fs.readFileSync(path.join(FCOLD,'case/history.jsonl.head')));
assert.equal(state.head.hash,pinned.hash);
assert.equal(summary(state).root,pinned.attestation.stateRoot);
const inputs = {'verify-fixtures.mjs':digest(path.join(bundle,'scripts/verify-fixtures.mjs')), 'gen-fcold.mjs':digest(path.join(bundle,'scripts/gen-fcold.mjs')),
  'history.jsonl':out.fcold.sha256, 'history.jsonl.head':digest(path.join(FCOLD,'case/history.jsonl.head')), 'CRAFT.json':digest(path.join(CRAFT,'CRAFT.json'))};
const files=['features.json'];
for (const name of ['history.jsonl','history.jsonl.head','history.jsonl.anchors']) {
  const source=path.join(FCOLD,'case',name);
  inputs[name]=digest(source);
  fs.copyFileSync(source,path.join(dir,name));
  files.push(name);
}
const variants=[];
for (const c of craft.cases) {
  inputs[c.file]=digest(path.join(CRAFT,c.file));
  assert.throws(() => ordinary(fs.readFileSync(path.join(CRAFT,c.file))), e => {
    assert.equal(e.code,'INVALID_HISTORY');
    assert.equal(e.detail.position,c.position);
    assert.equal(e.detail.code,c.expected.detailCode);
    return true;
  });
  const name='crafted/'+c.name+'.jsonl';
  fs.mkdirSync(path.join(dir,'crafted'),{recursive:true});
  fs.copyFileSync(path.join(CRAFT,c.file),path.join(dir,name));
  files.push(name);
  variants.push({file:name,position:c.position,expected:c.expected});
}
manifest(dir,'F-cold',import.meta.filename,{},inputs,{expected:summary(state),featuresFile:'features.json',variants},files);
