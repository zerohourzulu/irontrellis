/**
 * f22 step 5 (MR-182 (1); Fable's Q3 in REVIEW-LAYER-01.md; LAYER-DESIGN-02 §2 route D): the Python verifier keeps its own
 * refusal table (python/src/irontrellis/refusals.py ROWS), and for every code the irontrellis command also prints, its
 * sentence and its effect are the command's (packages/cli/src/messages.ts: CORE_MESSAGES with CORE_MESSAGE_ROWS, or
 * CLI_MESSAGE_ROWS). The next step may differ: each surface names its own command (design R7).
 *
 *   node --test scripts/refusal-python-parity.test.mjs        (after pnpm -r build; needs python3)
 */
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const python = spawnSync("python3", ["-I", "-B", "-c", "import json, sys; sys.path.insert(0, sys.argv[1]); from irontrellis.refusals import ROWS; print(json.dumps(ROWS))", join(ROOT, "python", "src")], { encoding: "utf8" });
const available = python.error === undefined && python.status === 0;

test("Python refusal rows: a code shared with the irontrellis command has the same sentence and effect", { skip: available ? false : "python3 is not available on this machine (" + (python.error?.message ?? python.stderr?.trim() ?? "") + ")" }, async () => {
  const rows = JSON.parse(python.stdout);
  const messages = await import(pathToFileURL(join(ROOT, "packages", "cli", "dist", "messages.js")).href);
  const cli = (code) => Object.hasOwn(messages.CLI_MESSAGE_ROWS, code) ? messages.CLI_MESSAGE_ROWS[code]
    : Object.hasOwn(messages.CORE_MESSAGES, code) ? { sentence: messages.CORE_MESSAGES[code], effect: messages.CORE_MESSAGE_ROWS[code].effect } : undefined;
  const shared = Object.keys(rows).filter((code) => cli(code) !== undefined).sort();
  // The codes both surfaces print today: a code dropped from either table must be a deliberate change of this list.
  assert.deepEqual(shared, ["FILE_UNAVAILABLE", "INTERNAL_ERROR", "INVALID_HISTORY", "INVALID_INPUT", "UNSUPPORTED_VERSION"]);
  for (const code of shared) {
    assert.equal(rows[code].sentence, cli(code).sentence, code + ": sentence");
    assert.equal(rows[code].effect, cli(code).effect, code + ": effect");
  }
  for (const [code, row] of Object.entries(rows)) {
    assert.match(code, /^[A-Z][A-Z0-9_]*$/, code);
    assert.ok(row.nextStep.trim().length > 0, code + ": a next step");
    // Every Python command only reads (LAYER-DESIGN-02 §3): no row may claim a write.
    assert.equal(row.effect, "none", code + ": effect");
  }
});
