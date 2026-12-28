// MR-308 (audit M8): OUTCOME_UNKNOWN's cause names what stopped the record step in identifiers the PRODUCT chose: a product error
// class and its code, or a Node system error's code and errno; never a name or code an arbitrary error (a custom store, an
// adapter) carries, since those can hold operator data. It reads own data properties only (a getter is never called) and never
// throws, so a post-effect failure still returns its reconciliation result.
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { causeOf } from "../src/coordinators.ts";
import { EngineError } from "../src/errors.ts";

test("MR-308 M8: an arbitrary error's name, code and errno never reach the cause", () => {
  const e = Object.assign(new Error("account alice@example"), { name: "SampleAccount", code: "SampleCase42", errno: 42 });
  assert.deepEqual(causeOf("record-append", e), { stage: "record-append", name: "Error" });
  class StoreFailure extends Error {}
  assert.deepEqual(causeOf("record-append", Object.assign(new StoreFailure("x"), { code: "TENANT_ACME" })), { stage: "record-append", name: "Error" });
  assert.deepEqual(causeOf("record-sign", "a string thrown"), { stage: "record-sign", name: "string" });
});

test("MR-308 M8: getters are never called, and a throwing one cannot make the extractor throw", () => {
  let calls = 0;
  const changing = new Error("x");
  Object.defineProperty(changing, "code", { get() { calls += 1; return calls === 1 ? "EIO" : "operator data"; } });
  const throwing = new Error("y");
  Object.defineProperty(throwing, "name", { get() { throw new Error("boom"); } });
  assert.deepEqual(causeOf("record-prepare", changing), { stage: "record-prepare", name: "Error" });
  assert.equal(calls, 0, "no getter was called");
  assert.doesNotThrow(() => causeOf("record-sign", throwing));
  assert.doesNotThrow(() => causeOf("record-sign", new Proxy({}, { get() { throw new Error("trap"); }, getOwnPropertyDescriptor() { throw new Error("trap"); }, getPrototypeOf() { throw new Error("trap"); } })));
});

test("MR-308 M8: a product error keeps its class and code; a Node system error keeps its code and errno", () => {
  assert.deepEqual(causeOf("record-prepare", new EngineError("STORE_BUSY", "busy")), { stage: "record-prepare", name: "EngineError", code: "STORE_BUSY" });
  const sys = Object.assign(new Error("EIO: i/o error, write"), { code: "EIO", errno: -5, syscall: "write" });
  assert.deepEqual(causeOf("record-append", sys), { stage: "record-append", name: "Error", code: "EIO", errno: -5 });
  const fake = Object.assign(new Error("x"), { code: "EACME", errno: -5 }); // no syscall: not a system error
  assert.deepEqual(causeOf("record-append", fake), { stage: "record-append", name: "Error" });
});
