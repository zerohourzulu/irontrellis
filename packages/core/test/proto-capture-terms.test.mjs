// Astra-Sec's impact rating (MEDIUM, 10 Nov 2026) of the own "__proto__" capture defect: commitTerms could drop a field the
// application then reads, so the signed commitment did not bind the real terms. Her test list: nested and null-prototype
// inputs; distinct commitTerms hashes; accessors and proxies not invoked; no pollution; application-visible terms equal to
// the committed capture; and the same on the source, built and packed code. By default this runs on the source; with
// PROTO_CORE=<a core package's dist directory> it runs on that build (the VM runs it on dist and on a packed tarball).
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { join } from "node:path";

const base = process.env.PROTO_CORE;
const mod = (name) => import(base ? pathToFileURL(join(base, `${name}.js`)).href : new URL(`../src/${name}.ts`, import.meta.url).href);
const { captureData, record } = await mod("input");
const { commitTerms } = await mod("execution");
const { hashCanonical } = await mod("hash");
const where = base ? `built (${base})` : "source";

const protoValues = [3, null, "x", true, { nested: true }, [1, 2]];
const parse = (o) => JSON.parse(JSON.stringify(o).replace(/"PROTO"/g, '"__proto__"'));

test(`[${where}] top-level and nested own __proto__ fields survive capture, with the ordinary prototype`, () => {
  for (const v of protoValues) {
    for (const input of [parse({ safe: 1, PROTO: v }), parse({ outer: { PROTO: v } }), parse({ list: [{ PROTO: v }] })]) {
      const c = captureData(input);
      const holder = c.outer ?? c.list?.[0] ?? c;
      assert.equal(Object.hasOwn(holder, "__proto__"), true, `dropped: ${JSON.stringify(input)}`);
      assert.deepEqual(holder.__proto__, v);
      assert.equal(Object.getPrototypeOf(holder), Object.prototype, "the prototype was replaced");
    }
  }
});

test(`[${where}] a null-prototype input with an own __proto__ is captured with that field`, () => {
  const input = Object.create(null);
  input.safe = 1;
  Object.defineProperty(input, "__proto__", { value: 3, enumerable: true, writable: true, configurable: true });
  let c, err;
  try { c = captureData(input); } catch (e) { err = e; }
  // Either refused as unsupported input, or captured with the field: never silently without it.
  if (err) assert.equal(err.code, "INVALID_INPUT");
  else { assert.equal(Object.hasOwn(c, "__proto__"), true); assert.equal(c.__proto__, 3); }
});

test(`[${where}] commitTerms gives a distinct hash for every __proto__ value and for its absence`, () => {
  const hashes = new Set([commitTerms({ safe: 1 })]);
  for (const v of protoValues) hashes.add(commitTerms(parse({ safe: 1, PROTO: v })));
  assert.equal(hashes.size, protoValues.length + 1, "two different terms committed to the same hash");
});

test(`[${where}] the terms the application sees equal the committed capture`, () => {
  for (const v of protoValues) {
    const terms = parse({ amount: "10", PROTO: v });
    const captured = captureData(terms);
    assert.equal(commitTerms(terms), hashCanonical(captured, "keccak256"), "the commitment is not over the captured terms");
    // What the application reads from the same input is what was committed.
    assert.deepEqual(Object.getOwnPropertyDescriptor(captured, "__proto__")?.value, Object.getOwnPropertyDescriptor(terms, "__proto__")?.value);
    assert.deepEqual(Object.keys(captured).sort(), Object.keys(terms).sort());
  }
});

test(`[${where}] closed-record validation refuses an unlisted __proto__ and accepts a listed one`, () => {
  for (const v of protoValues) {
    const input = parse({ safe: 1, PROTO: v });
    assert.throws(() => record(input, ["safe"]), (e) => e.code === "INVALID_INPUT", `accepted unknown __proto__=${JSON.stringify(v)}`);
    assert.deepEqual(record(input, ["safe", "__proto__"]).__proto__, v);
  }
});

test(`[${where}] accessors and proxy get traps are never invoked`, () => {
  let invoked = 0;
  const nested = { safe: 1 };
  Object.defineProperty(nested, "__proto__", { enumerable: true, get() { invoked += 1; return 1; } });
  assert.throws(() => captureData({ outer: nested }), (e) => e.code === "INVALID_INPUT");
  const proxied = new Proxy({ safe: 1, ["__proto__"]: 2 }, { get(t, k, r) { invoked += 1; return Reflect.get(t, k, r); } });
  try { captureData(proxied); } catch { /* a refusal is fine; the trap must not run */ }
  assert.equal(invoked, 0, "an accessor or proxy get trap ran during capture");
});

test(`[${where}] capture never pollutes Object.prototype`, () => {
  const before = Object.getOwnPropertyNames(Object.prototype).sort().join(",");
  for (const v of protoValues) { captureData(parse({ PROTO: { polluted: true } })); captureData(parse({ a: { PROTO: v } })); commitTerms(parse({ PROTO: { polluted: 1 } })); }
  assert.equal(({}).polluted, undefined);
  assert.equal(Object.getOwnPropertyNames(Object.prototype).sort().join(","), before);
});
