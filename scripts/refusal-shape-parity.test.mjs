/**
 * f22 MR-190 item 6 (the Coordinator's ruling 2026-11-29T18:20:32Z): Route D's copies of Core's refusal helpers (cli, hooks,
 * witness, mcp-evidence: src/refusal-shape.ts) must not drift from packages/core/src/refusal-shape.ts. By source: each copy is
 * Core's file from its import line on, byte for byte. By behaviour: every built copy gives Core's built module's answers on a
 * shared case table. And no package keeps a second, private copy of the closed errno list or the "nothing" sentence rule.
 *
 *   node --test scripts/refusal-shape-parity.test.mjs        (after pnpm -r build)
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const COPIES = ["cli", "hooks", "witness", "mcp-evidence"];
const body = (text) => text.slice(text.indexOf('import { types } from "node:util";'));
const coreSource = readFileSync(join(ROOT, "packages/core/src/refusal-shape.ts"), "utf8");

test("by source: every Route D copy is Core's refusal-shape.ts from its import line on", () => {
  assert.ok(body(coreSource).length > 1000, "Core's file has its import line");
  for (const pkg of COPIES) {
    const copy = readFileSync(join(ROOT, "packages", pkg, "src/refusal-shape.ts"), "utf8");
    assert.equal(body(copy), body(coreSource), pkg + "/src/refusal-shape.ts drifted from packages/core/src/refusal-shape.ts");
  }
});

/** The shared case table: every helper, the edge cases of each rule. */
const TEXTS = [
  "Nothing was packed.", "The file is damaged. Nothing was written.", "The pack stopped; nothing was deleted and no call is sent.",
  "x.json is 2.4 MiB. Nothing was verified. Run it again.", "nothing of event:9a37 was written", "No snapshot was created.", "No key was signed.",
  "Some files may have been written; check the snapshot directory.", "The change was recorded.", "The event stays recorded; record the disposition.",
  "The write may have reached it.", "Done...", "", "The history moved; nothing is changed; run it again",
];
const ERRORS = () => [
  Object.assign(new Error("x"), { code: "ENOENT", syscall: "open", path: "/a" }), Object.assign(new Error("x"), { code: "EEXIST", errno: -17 }),
  Object.assign(new Error("x"), { code: "EFOO", syscall: "open" }), Object.assign(new Error("x"), { code: "INVALID_INPUT" }),
  new Proxy({ code: "ENOENT" }, {}), null, "ENOENT", { code: "EACCES" }, Object.create({ code: "ENOENT" }),
];
const answers = (m) => ({
  strip: TEXTS.map((t) => m.withoutNoneClaims(t)),
  states: TEXTS.map((t) => ["none", "possible", "recorded"].map((e) => m.statesEffect(t, e))),
  sentences: [["none", {}], ["none", { none: "Nothing was packed." }], ["possible", {}], ["possible", { where: "the record directory" }], ["recorded", {}]].map(([e, w]) => m.effectSentence(e, w)),
  errno: ERRORS().map((e) => m.fileErrno(e) ?? null),
  reasons: ["ENOENT", "EBUSY", "EEXIST", 7, undefined].map((c) => m.errnoReason(c)),
  tokens: [["A_B", 40], ["a_b", 40], ["X".repeat(41), 40], ["X".repeat(41), 64], [7, 40]].map(([v, max]) => [m.isToken(v, max), m.ownToken({ k: v }, "k", max) ?? null]),
  own: [m.ownData({ a: 1 }, "a"), m.ownData(Object.create({ a: 1 }), "a") ?? null, m.ownData(new Proxy({ a: 1 }, {}), "a") ?? null],
  lists: [m.FILE_ERRNO, m.ERRNO_TEXT],
});

test("by behaviour: every built copy answers the shared case table as Core's built module does", async () => {
  const load = async (pkg) => (await import(pathToFileURL(join(ROOT, "packages", pkg, "dist/refusal-shape.js")).href)).refusalShape;
  const expected = answers(await load("core"));
  assert.ok(expected.strip.includes("The file is damaged."), "the table exercises the stripping");
  for (const pkg of COPIES) assert.deepEqual(answers(await load(pkg)), expected, pkg + ": a helper answers differently from Core's");
});

test("no Route D package keeps a second private copy of the errno list or the nothing-sentence rule", () => {
  for (const pkg of COPIES) {
    const dir = join(ROOT, "packages", pkg, "src");
    for (const name of readdirSync(dir, { recursive: true }).filter((n) => /\.(ts|mts|mjs)$/.test(n) && !n.endsWith("refusal-shape.ts"))) {
      const text = readFileSync(join(dir, name), "utf8");
      assert.doesNotMatch(text, /"ENOENT", "EACCES", "EPERM"/, pkg + "/src/" + name + " lists the closed errno list itself; use refusal-shape.ts");
      assert.doesNotMatch(text, /nothing \(\?:was\|is\|has been\)/, pkg + "/src/" + name + " has its own nothing-sentence rule; use refusal-shape.ts");
    }
  }
});
