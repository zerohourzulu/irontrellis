// Direct parity checks for opt-in parsing, leaf hashing and a signed offline checkpoint.
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { CanonicalError, replay, stateRecordsOf } from "../src/index.ts";
import { snapshotCompareEnabled, snapshotEntryEnd, snapshotRecordText } from "../src/snapshot-compare.ts";
import { SNAPSHOT_VERSION } from "../src/snapshot.ts";
import { canonicalRecordText } from "../src/state-records.ts";
import { recomputeRoot, recomputeRootTree } from "../src/state-rebuild.ts";
import { openHistoryStore, PINNED_HEAD_VERSION } from "../src/store.ts";
import { parseStrictJson, strictJsonProblem } from "../src/strict-json.ts";
import { tracked } from "./support/tmp.mjs";

const flag = "IRONTRELLIS_SNAPSHOT_COMPARE";
function select(t, enabled = true) {
  const names = Object.keys(process.env).filter(key => key.toUpperCase() === flag);
  const prior = names.map(key => [key, process.env[key]]);
  const clear = () => { for (const name of [flag, flag.toLowerCase(), ...names]) delete process.env[name]; };
  t.after(() => { clear(); for (const [key, value] of prior) process.env[key] = value; });
  clear();
  if (enabled) process.env[flag] = "1";
}

const fixture = name => readFileSync(new URL("../../../conformance/v2-g3/" + name, import.meta.url), "utf8");
const full = replay(JSON.parse(fixture("histories/budget-v2.json")));
assert.equal(full.status, "ACCEPTED");
const entries = stateRecordsOf(full.state).map(({kind, key, record}) => ({kind, key, record}));
const event = entries.find(e => e.kind === "event" && e.record.type === "AGENT_CREATED");
const agent = entries.find(e => e.kind === "agent");
const prefix = '{"version":"' + SNAPSHOT_VERSION + '","position":';
const document = text => prefix + '1,"records":[' + text + ']}';
function sameParse(input, depth = 40) {
  const problem = strictJsonProblem(input, depth);
  if (problem === undefined) assert.deepEqual(parseStrictJson(input, depth), JSON.parse(input));
  else assert.throws(() => parseStrictJson(input, depth), { name: problem.name, code: problem.code, message: problem.message });
  return problem?.code;
}
function sameRoot(rows, expectedCount) {
  const reference = recomputeRoot(rows);
  const result = recomputeRootTree(rows, true);
  assert.equal(result.specializedLeaves, expectedCount);
  assert.deepEqual(result.leaves, reference.leaves);
  assert.equal(result.root, reference.root);
}

test("a class instance must reach the same canonical refusal as the ordinary root builder", () => {
  class Model {}
  for (const entry of [agent, event]) {
    const record = Object.assign(new Model(), entry.record);
    const rows = [{...entry, record}];
    const refused = error => error instanceof CanonicalError && /not a plain record/.test(error.message);
    assert.throws(() => recomputeRoot(rows), refused);
    assert.throws(() => recomputeRootTree(rows, true), refused);
    assert.equal(snapshotRecordText(entry.kind, record), undefined);
  }
});

test("null prototypes are ordinary records and symbol-bearing values use the general leaf path", () => {
  for (const entry of [agent, event]) {
    const plain = Object.assign(Object.create(null), entry.record);
    assert.equal(snapshotRecordText(entry.kind, plain), canonicalRecordText(plain));
    sameRoot([{...entry, record:plain}], 1);
    const withSymbol = {...entry.record, [Symbol("extra")]: 1};
    assert.equal(snapshotRecordText(entry.kind, withSymbol), undefined);
    sameRoot([{...entry, record:withSymbol}], 0);
  }
});

test("only the exact uppercase name opts in, including on case-insensitive Windows environments", t => {
  select(t, false);
  process.env[flag.toLowerCase()] = "1";
  assert.equal(snapshotCompareEnabled(), false);
  delete process.env[flag.toLowerCase()];
  process.env[flag] = "1";
  assert.equal(snapshotCompareEnabled(), true);
});

test("entry keys preserve Unicode and NUL, and the workspace fits 68 key units but falls back at 69", t => {
  select(t);
  for (const sample of [agent, event]) {
    for (const key of ["", "\0", "a\0b", "\u007f", "\u2028", "\u2029", "\ufeff", "\u0800".repeat(68), "\u0800".repeat(69)]) {
      const entry = {...sample, key};
      assert.equal(sameParse(document(JSON.stringify(entry))), undefined);
      sameRoot([entry], key.length <= 68 ? 1 : 0);
    }
    for (const key of ["\ud800", "\udfff"]) {
      const entry = {...sample, key};
      assert.equal(sameParse(document(JSON.stringify(entry))), "LONE_SURROGATE");
      // A single leaf encodes the key as UTF-8. A sort also validates both protocol strings.
      sameRoot([entry], 1);
      assert.throws(() => recomputeRoot([entry, sample]), CanonicalError);
      assert.throws(() => recomputeRootTree([entry, sample], true), CanonicalError);
    }
  }
});

test("every writer field retains plain characters and the 15-digit scanner limit is independent of U53", t => {
  select(t);
  for (const sample of [event, agent]) {
    for (const field of Object.keys(sample.record)) {
      for (const value of ["\u007f", "\u2028", "\u2029", "\ufeff", 999999999999999, 1000000000000000, Number.MAX_SAFE_INTEGER]) {
        const entry = {...sample, record:{...sample.record, [field]:value}};
        const text = JSON.stringify(entry);
        const short = typeof value === "string" || String(value).length <= 15;
        assert.equal(snapshotEntryEnd(text, 0), short ? text.length : undefined);
        assert.equal(sameParse(document(text)), undefined);
        sameRoot([entry], 1);
      }
    }
    const tooLarge = {...sample, record:{...sample.record, position:Number.MAX_SAFE_INTEGER + 1}};
    assert.equal(sameParse(document(JSON.stringify(tooLarge))), "INVALID_NUMBER");
  }
});

test("strict parsing covers entries in other values and retains the exact depth boundary", t => {
  select(t);
  for (const entry of [agent, event]) {
    const text = JSON.stringify(entry);
    for (const extra of [0, 35, 36, 37, 38]) {
      const nested = "[".repeat(extra) + text + "]".repeat(extra);
      const elsewhere = prefix + nested + ',"records":[]}';
      for (const [input, needed] of [[document(nested), 4 + extra], [elsewhere, 3 + extra]]) {
        for (const depth of [needed - 1, needed, 40]) {
          assert.equal(sameParse(input, depth), depth < needed ? "DEPTH_EXCEEDED" : undefined);
        }
      }
    }
    assert.equal(sameParse(prefix + text + ',"position":0}'), "DUPLICATE_KEY");
    assert.equal(sameParse(prefix + text + "x}"), "INVALID_JSON");
  }
});

test("changing opt-in between parsing and root recomputation cannot change the signed root", t => {
  select(t);
  const text = document(entries.map(entry => JSON.stringify(entry)).join(","));
  for (const enabledAtParse of [true, false]) {
    if (enabledAtParse) process.env[flag] = "1";
    else delete process.env[flag];
    const rows = parseStrictJson(text).records;
    if (enabledAtParse) delete process.env[flag];
    else process.env[flag] = "1";
    const result = recomputeRootTree(rows);
    assert.equal(result.root, full.stateRoot);
    assert.deepEqual(result.leaves, recomputeRoot(rows).leaves);
    assert.equal(Object.hasOwn(result, "specializedLeaves"), !enabledAtParse);
  }
});

test("an offline snapshot with an altered agent must fall back from an otherwise usable signed snapshot", t => {
  select(t);
  const dir = tracked(mkdtempSync(join(tmpdir(), "snapshot-compare-")));
  const attestation = JSON.parse(fixture("vectors.json")).find(v => v.id === "attestation/v2/valid-final-head").input.attestation;
  assert.equal(attestation.stateRoot, full.stateRoot);
  const pin = {version:PINNED_HEAD_VERSION, ...full.head, recordHash:full.head.hash, pinnedAt:full.head.canonicalTime, attestation};
  for (const altered of [false, true]) {
    const path = join(dir, altered ? "stale.jsonl" : "valid.jsonl");
    const records = entries.map(e => altered && e === agent ? {...e, record:{...e.record, controlEpoch:e.record.controlEpoch + 1}} : e);
    assert.equal(recomputeRoot(records).root === full.stateRoot, !altered);
    const base = {version:SNAPSHOT_VERSION, position:full.head.position, stateRoot:full.stateRoot, records};
    const initial = JSON.stringify(base) + "\n";
    // Each fixture is created once with its final contents before the read-only inspection.
    const create = (name, bytes) => writeFileSync(name, bytes, {flag:"wx", mode:0o600});
    create(path, fixture("histories/budget-v2.jsonl"));
    create(path + ".head", JSON.stringify(pin) + "\n");
    create(path + ".state", initial);
    const store = openHistoryStore(path, {trust:"CHECKPOINT_RESUME", inspect:true, witness:false});
    try {
      assert.equal(store.loadedBy(), altered ? "FULL_REPLAY" : "CHECKPOINT_RESUME");
      const report = store.verify();
      assert.equal(report.snapshot, altered ? "STALE" : "USED");
      assert.equal(report.stateRoot, full.stateRoot);
    } finally { store.close(); }
    assert.equal(readFileSync(path + ".state", "utf8"), initial);
  }
});

test("seeded snapshot grammar differential checks values and the first strict error", t => {
  select(t);
  // Fixed work on every platform. No elapsed-time pass criterion.
  const seed = 0x731bb5a1, count = 400_000;
  let state = seed, valid = 0, eligible = 0;
  function next() {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  }
  const pick = list => list[next() % list.length];
  const values = ["", "plain", "\0", "\u007f", "\u2028", "\u2029", "\ufeff", "\u00e9", "e\u0301", "😀", '"', "\\",
    null, true, false, 0, 1000000000000000, Number.MAX_SAFE_INTEGER, -1, [], {x:"a"}];
  for (let i = 0; i < count; i++) {
    const sample = pick([agent, event]);
    const field = pick(Object.keys(sample.record));
    const key = "row-" + next();
    const entry = {...sample, key, record:{...sample.record, [field]:pick(values)}};
    let text = JSON.stringify(entry), depth = 40;
    switch (i % 16) {
      case 0: text = JSON.stringify({...entry, key:pick(values)}); break;
      case 1: text = JSON.stringify({...entry, record:{...sample.record, position:next()}}); break;
      case 2: text = text.replace('"key":', '"key":null,"k\\u0065y":'); break;
      case 3: text = text.replace('"record":', '"record":{},"record":'); break;
      case 4: text = text.slice(0, next() % text.length); break;
      case 5: text = text.replace(JSON.stringify(key), pick(["-0","01","1e0","1.5","9007199254740992",'"\\ud800"'])); break;
      case 6: text = JSON.stringify(entry, null, 1); break;
      case 7: text = JSON.stringify({...entry, record:Object.fromEntries(Object.entries(entry.record).reverse())}); break;
      case 8: text = JSON.stringify({...entry, record:{...entry.record, more:next()}}); break;
      case 9: text = text + pick(["", ",", " ", "x", ",null"]); break;
      case 10: depth = pick([3, 4, 5]); break;
      case 11: text = JSON.stringify({...entry, key:"中".repeat(next() % 70)}); break;
      case 12: text = text.replace('"record"', '"r\\u0065cord"'); break;
      case 13: text = JSON.stringify({...entry, record:{...sample.record, [field]:String(next())}}); break;
      case 14: text = JSON.stringify({...entry, kind:pick(["other", "event", "agent", ""])}); break;
      case 15: text = JSON.stringify({...entry, record:sample.record}); break;
    }
    if (snapshotEntryEnd(text, 0) === text.length) eligible++;
    const input = next() % 4 === 0 ? prefix + '0,"other":' + text + ',"records":[]}' : document(text);
    try { if (sameParse(input, depth) === undefined) valid++; }
    catch (error) { t.diagnostic("seed " + seed + ", case " + i); throw error; }
  }
  assert.ok(valid > count / 2 && valid < count);
  assert.ok(eligible > count / 6);
  t.diagnostic("seed " + seed + ", " + count + " cases, " + valid + " accepted, " + (count-valid) +
    " rejected, " + eligible + " whole entry shapes");
});
