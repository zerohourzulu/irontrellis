// B3-ARRAY-GUARD-02 (Astra-Sec 20261111T094556Z): canonical capture and encoding keep no topology decision across a
// read of the input. An own accessor on a dense array may run during the walk and put a counting Proxy above
// Array.prototype; nothing the walk does afterwards (work stacks, copies, later entries, nested containers, records)
// may reach it. Each row restores Array.prototype's prototype in `finally`, checks the output against the expected one,
// and requires zero has, set and defineProperty observations on the Proxy from the moment it is planted.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { canonicalEncode, captureEach, captureValue } from "../src/canonical.ts";

const ORIGINAL = Object.getPrototypeOf(Array.prototype);

/** A counting Proxy that forwards to an object inheriting from the original chain. */
function counter() {
  const counts = { has: 0, set: 0, defineProperty: 0 };
  const proxy = new Proxy(Object.create(ORIGINAL), {
    has(t, k) { counts.has += 1; return Reflect.has(t, k); },
    set(t, k, v, r) { counts.set += 1; return Reflect.set(t, k, v, r); },
    defineProperty(t, k, d) { counts.defineProperty += 1; return Reflect.defineProperty(t, k, d); },
  });
  return { counts, proxy };
}

/**
 * A dense array whose entry 1 is an own accessor that plants `proxy` above Array.prototype when read, then returns 2.
 * Entries after it are a nested array (more path pushes and a copy) and a record, so the walk keeps going after the plant.
 */
function planting(proxy) {
  const value = [{ a: 1 }, undefined, [4, [5]], { b: 6 }];
  let reads = 0;
  Object.defineProperty(value, 1, { enumerable: true, configurable: true, get() { reads += 1; Object.setPrototypeOf(Array.prototype, proxy); return 2; } });
  return { value, reads: () => reads };
}

/** Run `fn` with the planting input; restore the chain whatever happens; return its result and the counts. */
function run(fn) {
  const { counts, proxy } = counter();
  const { value, reads } = planting(proxy);
  let out;
  try { out = fn(value); } finally { Object.setPrototypeOf(Array.prototype, ORIGINAL); }
  assert.equal(Object.getPrototypeOf(Array.prototype), ORIGINAL, "restored");
  assert.ok(reads() >= 1, "the accessor ran inside the call (the Proxy was planted mid-call)");
  return { out, counts };
}

test("captureValue: an own accessor that plants a Proxy above Array.prototype mid-call; 0 has, set and defineProperty; the expected copy", () => {
  const { out, counts } = run((v) => captureValue(v));
  assert.deepEqual(counts, { has: 0, set: 0, defineProperty: 0 });
  assert.equal(JSON.stringify(out), '[{"a":1},2,[4,[5]],{"b":6}]');
  assert.ok(Array.isArray(out) && Object.getPrototypeOf(out) === Array.prototype && Object.isFrozen(out));
  assert.equal(Object.getPrototypeOf(out[3]), Object.prototype);
  assert.equal(Object.getPrototypeOf(out[2][1]), Array.prototype);
});

test("canonicalEncode: an own accessor that plants a Proxy above Array.prototype mid-call; 0 has, set and defineProperty; the expected text", () => {
  const { out, counts } = run((v) => canonicalEncode(v));
  assert.deepEqual(counts, { has: 0, set: 0, defineProperty: 0 });
  assert.equal(out, '[{"a":1},2,[4,[5]],{"b":6}]');
});

test("captureEach: the same plant mid-call; 0 has, set and defineProperty; the expected copy", () => {
  const { out, counts } = run((v) => captureEach(v, undefined));
  assert.deepEqual(counts, { has: 0, set: 0, defineProperty: 0 });
  assert.equal(JSON.stringify(out), '[{"a":1},2,[4,[5]],{"b":6}]');
  assert.ok(Object.getPrototypeOf(out) === Array.prototype && Object.isFrozen(out));
});

test("a record key named __proto__ is still an own data field of the copy, with the plant mid-call", () => {
  const { counts, proxy } = counter();
  const { value } = planting(proxy);
  value[3] = JSON.parse('{"__proto__":{"c":7},"b":6}');
  let out;
  try { out = captureValue(value); } finally { Object.setPrototypeOf(Array.prototype, ORIGINAL); }
  assert.deepEqual(counts, { has: 0, set: 0, defineProperty: 0 });
  assert.ok(Object.hasOwn(out[3], "__proto__"));
  assert.equal(Object.getPrototypeOf(out[3]), Object.prototype);
  assert.equal(canonicalEncode(out), canonicalEncode(JSON.parse('[{"a":1},2,[4,[5]],{"__proto__":{"c":7},"b":6}]')));
});

test("record copies: an own accessor plants a SETTER on Object.prototype mid-call for a key a later record copies; the copy defines its own field and the setter never runs", () => {
  let setterCalls = 0;
  const value = [{ a: 1 }, undefined, { plantedKey: 5, z: [1] }];
  Object.defineProperty(value, 1, { enumerable: true, configurable: true, get() {
    Object.defineProperty(Object.prototype, "plantedKey", { configurable: true, get() { return "inherited"; }, set() { setterCalls += 1; } });
    return 2;
  } });
  let captured, encoded;
  try {
    captured = captureValue(value);
    // Encoding reads, never assigns; it is run with the setter still planted for the same input shape.
    delete Object.prototype.plantedKey;
    Object.defineProperty(value, 1, { enumerable: true, configurable: true, get() {
      Object.defineProperty(Object.prototype, "plantedKey", { configurable: true, get() { return "inherited"; }, set() { setterCalls += 1; } });
      return 2;
    } });
    encoded = canonicalEncode(value);
  } finally { delete Object.prototype.plantedKey; }
  assert.equal(Object.hasOwn(Object.prototype, "plantedKey"), false, "restored");
  assert.equal(setterCalls, 0, "the planted setter never ran");
  assert.ok(Object.hasOwn(captured[2], "plantedKey"), "an own data field of the copy");
  assert.equal(Object.getOwnPropertyDescriptor(captured[2], "plantedKey").value, 5);
  assert.equal(JSON.stringify(captured), '[{"a":1},2,{"plantedKey":5,"z":[1]}]');
  assert.equal(encoded, '[{"a":1},2,{"plantedKey":5,"z":[1]}]');
});
