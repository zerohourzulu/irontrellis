// f25 (SPEC-F25-02 section 17): the source mutants of the gateway, witness and evidence tests (14, 15, 27, 28, 30, 45), applied
// in a child process through a node:module load hook (registerHooks), as core's f24-mutants.mjs does. Each entry rewrites one
// exact fragment of one built module (dist: the tests run the built packages) and must match exactly once; the child reports
// which entries were applied (IT_F25_APPLIED), so a contrast can never pass vacuously.
// 'expose-render-harness' is no mutant: it loads f22's render harness (scripts/refusal-render.test.mjs) without registering its
// tests and exports its row builders, so test 14 walks the harness's own rows with the harness's own code.
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';

const OPS = '/packages/mcp-gateway/dist/ops-refusal-output.js', PUBLIC_ERROR = '/packages/mcp-gateway/dist/gateway-public-error.js', REFUSALS = '/packages/mcp-gateway/dist/operator-refusals.js';
const SERVER = '/packages/mcp-gateway/dist/server.js', OPS_MAIN = '/packages/mcp-gateway/dist/ops-main.js', CORE_RECORDS = '/packages/core/dist/operator-records.js';
const WITNESS_SERVER = '/packages/witness/dist/server.js', HARNESS = '/scripts/refusal-render.test.mjs', SCAN = '/scripts/refusal-scan.mjs';
const SEND = '        recordClientResult(value, scope);\n';

export const MUTANTS = {
  // Test 14: the ops output step without its writer.
  'skip-ops-writer': [[OPS, 'import { recordOpsRefusal, statedEffect } from "./operator-refusals.js";', 'import { statedEffect } from "./operator-refusals.js";\nconst recordOpsRefusal = () => {};']],
  // Test 14: the client writer moved into the builder (publicError), which can run more than once for one failure (review L2).
  'writer-in-public-error': [
    [PUBLIC_ERROR, 'import { UpstreamRateLimited } from "./stdio.js";', 'import { UpstreamRateLimited } from "./stdio.js";\nimport { recordClientResult as f25RecordClientResult } from "./operator-refusals.js";'],
    [PUBLIC_ERROR, 'export function publicError(error, dispatch = "UNKNOWN") {', 'export function publicError(error, dispatch = "UNKNOWN") { const built = publicErrorBuilt(error, dispatch); f25RecordClientResult(built); return built; }\nfunction publicErrorBuilt(error, dispatch = "UNKNOWN") {'],
    [SERVER, SEND, '\n'],
  ],
  // Test 14 (the base's behaviour): no line is ever written.
  'base-no-writer': [[CORE_RECORDS, 'export function recordRefusal(fields, kind = "refusal") {\n    try {\n', 'export function recordRefusal(fields, kind = "refusal") {\n    return { recorded: false, counted: false };\n    try {\n']],
  // Test 27: the writer throws into its caller (no P9 wrapper).
  'writer-throws': [[REFUSALS, '    try {\n        recordRefusal(fields);\n    }\n    catch { /* P9: the refusal is primary */ }', '    recordRefusal(fields);\n    throw new Error("f25 writer-throws");']],
  'writer-throws-mcp': [
    [REFUSALS, '    try {\n        recordRefusal(fields);\n    }\n    catch { /* P9: the refusal is primary */ }', '    recordRefusal(fields);\n    throw new Error("f25 writer-throws");'],
    [SERVER, SEND, SEND + '        throw new Error("f25 writer-throws");\n'],
  ],
  // Test 27: the "could not be recorded" sentence on a non-interactive output and in an MCP result.
  'note-everywhere': [[OPS, '    recordOpsRefusal(operation, shown, context.inputs?.historyFile);\n', '    recordOpsRefusal(operation, shown, context.inputs?.historyFile);\n    context.stderr.write("note: this refusal could not be recorded for the next operator\'s briefing (the disk is full).\\n");\n']],
  'note-everywhere-mcp': [[SERVER, SEND + '        return result;', SEND + '        return { ...result, content: [...result.content, { type: "text", text: "note: this refusal could not be recorded for the next operator\'s briefing (the disk is full)." }] };']],
  // Test 30: the line keeps the refusal's detail (its named fields and inputs; the client's request).
  'store-detail': [[OPS, '    recordOpsRefusal(operation, shown, context.inputs?.historyFile);\n', '    recordOpsRefusal(operation + JSON.stringify(fieldsOf(error)) + JSON.stringify(context.inputs ?? {}), shown, context.inputs?.historyFile);\n']],
  'store-detail-mcp': [[SERVER, SEND, '        recordClientResult(value, scope, "tools/call " + JSON.stringify(params));\n']],
  // Test 45 (the base's ops command): no f25 module is loaded by the ops command at all.
  'ops-no-f25': [
    [OPS_MAIN, 'import { recordBeforeOwnerAct, recordOwnerWord, recordRelayResult } from "./operator-refusals.js";', 'const recordBeforeOwnerAct = () => {}, recordOwnerWord = () => {}, recordRelayResult = () => {};'],
    [OPS, 'import { recordOpsRefusal, statedEffect } from "./operator-refusals.js";', 'const recordOpsRefusal = () => {}, statedEffect = (_text, fallback) => fallback;'],
  ],
  // Test 45: the ops command reads the operator cache on every run.
  'ops-auto-step': [[OPS_MAIN, 'import { recordBeforeOwnerAct, recordOwnerWord, recordRelayResult } from "./operator-refusals.js";', 'import { recordBeforeOwnerAct, recordOwnerWord, recordRelayResult } from "./operator-refusals.js";\nimport { readCache as f25ReadCache, operatorHome as f25Home } from "@ramex-labs/irontrellis/internal-operator";\nf25ReadCache(f25Home(false));']],
  // Test 28: one line per refused HTTP request instead of the hourly count.
  'per-request-lines': [
    [WITNESS_SERVER, 'import { HourlyRefusalCounter } from "@ramex-labs/irontrellis/internal-operator";', 'import { HourlyRefusalCounter, recordRefusal } from "@ramex-labs/irontrellis/internal-operator";'],
    [WITNESS_SERVER, 'countRefusal(context.code);', 'recordRefusal({ surface: "irontrellis-witness", operation: "serve", code: context.code, effect: "none" });'],
  ],
  // Test 15: the scan without its f25 rule.
  'no-f25-scan-rule': [[SCAN, '  const findings = [];\n  for (const pkg of packages) {\n    const srcDir', '  const findings = [];\n  for (const pkg of []) {\n    const srcDir']],
  // Test 14: f22's render harness, loaded without its tests, exporting its row builders.
  'expose-render-harness': [
    [HARNESS, 'import test from "node:test";', 'const test = () => {};'],
    [HARNESS, 'let renderedRows = null;', 'let renderedRows = null;\nexport { buildError, tableSpecs, SURFACES, loadSurfaces, wrapLoader };'],
  ],
};

/** Installs the named mutants; returns the applied entry keys and the expected ones (every entry whose module was loaded). */
export function applyF25Mutants(names) {
  const entries = [];
  for (const name of names) {
    const list = MUTANTS[name];
    assert.ok(list, 'unknown mutant ' + name);
    list.forEach(([suffix, from, to], index) => entries.push({key: name + '#' + index, suffix, from, to}));
  }
  const applied = new Set(), loaded = new Set();
  registerHooks({load(url, context, next) {
    const result = next(url, context);
    const normal = decodeURIComponent(url).replaceAll('\\', '/');
    const mine = entries.filter((e) => normal.endsWith(e.suffix));
    for (const e of mine) loaded.add(e.key);
    if (mine.length === 0) return result;
    let source = Buffer.from(result.source).toString();
    for (const e of mine) {
      const count = source.split(e.from).length - 1;
      assert.equal(count, 1, 'mutant ' + e.key + ' must match exactly once in ' + e.suffix + ' (found ' + count + ')');
      source = source.replace(e.from, () => e.to);
      applied.add(e.key);
    }
    return {...result, source};
  }});
  return {applied, get expected() { return entries.filter((e) => loaded.has(e.key)).map((e) => e.key); }, get all() { return entries.map((e) => e.key); }};
}
