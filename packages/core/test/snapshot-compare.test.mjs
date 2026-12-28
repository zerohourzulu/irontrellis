// Opt-in optimization for a fresh checkpoint resume. Keep the normal scanner and root builder as independent oracles.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { canonicalEncode, replay, stateRecordsOf } from "../src/index.ts";
import { recomputeRoot, recomputeRootTree } from "../src/state-rebuild.ts";
import { parseStrictJson, strictJsonProblem } from "../src/strict-json.ts";
import { SNAPSHOT_VERSION } from "../src/snapshot.ts";

const history = JSON.parse(readFileSync(new URL("../../../conformance/v2-g3/histories/budget-v2.json", import.meta.url), "utf8"));
const full = replay(history);
assert.equal(full.status, "ACCEPTED");
const entries = stateRecordsOf(full.state).map(({ kind, key, record }) => ({ kind, key, record }));
const event = entries.find(e => e.kind === "event" && e.record.type === "AGENT_CREATED");
const agent = entries.find(e => e.kind === "agent");
const source = (recordText) => `{"version":"${SNAPSHOT_VERSION}","position":1,"stateRoot":"${full.stateRoot}","records":[${recordText}]}\n`;
function mode(setting) {
  if (setting === undefined) delete process.env.IRONTRELLIS_SNAPSHOT_COMPARE;
  else process.env.IRONTRELLIS_SNAPSHOT_COMPARE = setting;
}
function restore(t) {
  const previous = process.env.IRONTRELLIS_SNAPSHOT_COMPARE;
  t.after(() => mode(previous));
}

test("the private resume builder compares common records only on explicit opt-in", (t) => {
  restore(t);
  const two = [agent, event];
  const baseline = recomputeRoot(two);
  for (const setting of [undefined, "0", "true", " 1", "1", "01", "1"]) {
    mode(setting);
    const result = recomputeRootTree(two);
    assert.equal(Object.hasOwn(result, "specializedLeaves"), setting === "1", String(setting));
    if (setting === "1") assert.equal(result.specializedLeaves, 2);
    assert.equal(result.root, baseline.root);
    assert.deepEqual(result.leaves, baseline.leaves);
    assert.deepEqual(recomputeRoot(two), baseline, "public recomputation stays independent");
  }
});

test("both exact writer shapes have canonical text and a bounded, anchored match", async () => {
  const { snapshotEntryEnd, snapshotRecordText } = await import("../src/snapshot-compare.ts");
  for (const entry of [event, agent]) {
    const text = JSON.stringify(entry);
    assert.equal(snapshotEntryEnd("x" + text + ",", 1), text.length + 1);
    assert.equal(snapshotEntryEnd("x" + text, 0), undefined);
    assert.equal(snapshotRecordText(entry.kind, entry.record), canonicalEncode(entry.record));
    for (const field of Object.keys(entry.record)) {
      const { [field]: value, ...rest } = entry.record;
      for (const changed of [rest, { ...rest, other: value }, { ...entry.record, extra: true }]) {
        assert.equal(snapshotRecordText(entry.kind, changed), undefined, field);
        assert.equal(snapshotEntryEnd(JSON.stringify({ ...entry, record: changed }), 0), undefined, field);
      }
    }
  }
});

test("the snapshot scanner and strict scanner agree on grammar, errors and depth", t => {
  restore(t);
  mode("1");
  for (const entry of [event, agent]) {
    const text = JSON.stringify(entry);
    const name = JSON.stringify(entry.record.eventId);
    for (const changed of [
      text, JSON.stringify(entry, null, 1), text.slice(0, -1), text + "x", text + ",",
      text.replace('"eventId":', '"eventId":null,"eventId":'),
      text.replace('"eventId":', '"eventId":null,"ev\\u0065ntId":'),
      text.replace('"record":', '"record":{},"record":'),
      ...["-0", "01", "0", "-1", "1.5", "1e2", "9007199254740991", "9007199254740992",
        "true", "null", "[]", "{}", '"\\ud800"', '"\\ud800\\udc00"', '"a\nb"', '"\\t"', '"\\u0022"', '"a\\\\b"', '"é中"']
        .map(value => text.replace(name, value))
    ]) {
      const input = source(changed);
      for (const depth of [3, 4, 40]) {
        const problem = strictJsonProblem(input, depth);
        if (problem === undefined) assert.deepEqual(parseStrictJson(input, depth), JSON.parse(input));
        else assert.throws(() => parseStrictJson(input, depth), { name: problem.name, code: problem.code, message: problem.message });
      }
    }
  }
});

test("every leaf and the complete root agree with the full replay, including fallback shapes", (t) => {
  restore(t);
  mode("1");
  const snapshot = parseStrictJson(source(entries.map(entry => JSON.stringify(entry)).join(",")));
  const result = recomputeRootTree(snapshot.records);
  assert.equal(result.root, full.stateRoot);
  assert.deepEqual(result.leaves, recomputeRoot(snapshot.records).leaves);
  for (const entry of [event, agent]) {
    const reversed = Object.fromEntries(Object.entries(entry.record).reverse());
    for (const record of [reversed, { ...entry.record, extra: 1 }, ...['a"b', "a\\b", "a\nb", "😀", "é", null,
      false, 7, -7, [], { nested: true }].map(eventId => ({ ...entry.record, eventId }))]) {
      const sample = [{ ...entry, record }];
      assert.deepEqual(recomputeRootTree(sample).leaves, recomputeRoot(sample).leaves);
    }
    for (const key of ["", "a", "é", "😀", "x".repeat(1000)]) {
      const sample = [{ ...entry, key }];
      assert.deepEqual(recomputeRootTree(sample).leaves, recomputeRoot(sample).leaves);
    }
  }
});
