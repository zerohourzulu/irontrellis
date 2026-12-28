/**
 * M5 (FABLE-REVIEW-01, MR-212; MR-169): the refusal scan can fail, and this file proves it on made-up sites. Each test scans
 * a one-package fixture tree (a GatewayError class and one known refusal; the repo's typescript, required through a one-line
 * package in the fixture's node_modules), takes the
 * fixture's own registry from that scan, adds one made-up site, and expects exactly the finding it must give:
 *   a new code, a new reason on a known code, one plain "throw new Error" over the ratchet (scan + checkRegistry since step 6);
 *   a caught error's message reaching refusal text directly (MR-193), through one local variable (const m = e.message),
 *   through its stack, its cause or its cause's message, and through an own-data helper read (own(e, "message")) (M5).
 * And the other way round: a registry row that its package no longer raises, by package, code and exact reason.
 * A message that is only compared is no finding (the control).
 *   node --test scripts/refusal-scan-contrast.test.mjs        (after pnpm install)
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildRegistry, checkRegistry, readRegistry, scanRefusals } from "./refusal-scan.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const fromGateway = createRequire(join(ROOT, "packages", "mcp-gateway", "package.json"));
const TS_DIR = dirname(fromGateway.resolve("typescript/package.json"));
/** The repo's typescript, by its real path (the module the fixture's one-line package hands on). */
const TS_MAIN = fromGateway.resolve("typescript");
const BASE = `export class GatewayError extends Error {
  readonly code: string; readonly detail: string | undefined; readonly reason: string | undefined;
  constructor(code: string, detail?: string, reason?: string) { super(code); this.code = code; this.detail = detail; this.reason = reason; }
}
export const ownData = (value: unknown, key: string): unknown => (value as Record<string, unknown>)[key];
export function known(): never { throw new GatewayError("KNOWN_CODE", "a fixed detail", "KNOWN_REASON"); }
`;

/** The scan of a fixture tree: a base.ts for each package named in `bases`, plus the gateway's extra.ts when given. */
function scanOf(t, extra, bases = { "mcp-gateway": BASE }) {
  const root = mkdtempSync(join(tmpdir(), "refusal-scan-contrast-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  // MR-462 (itrunner): no link. A standard Windows account may not make a symbolic link (EPERM), and on the Windows test machine
  // it cannot follow a junction it made itself; so the fixture's node_modules holds a one-line package that requires the repo's
  // typescript by its real path. The premise: the scan's own lookup (createRequire from the fixture package) gets the very same
  // module as the repo's, on every host and account.
  const shim = join(root, "node_modules", "typescript");
  mkdirSync(shim, { recursive: true });
  writeFileSync(join(shim, "package.json"), JSON.stringify({ name: "typescript", private: true, main: "index.js" }));
  writeFileSync(join(shim, "index.js"), "module.exports = require(" + JSON.stringify(TS_MAIN) + ");\n");
  for (const [name, base] of Object.entries(bases)) {
    const pkg = join(root, "packages", name);
    mkdirSync(join(pkg, "src"), { recursive: true });
    writeFileSync(join(pkg, "package.json"), JSON.stringify({ name: "refusal-scan-fixture", private: true, type: "module" }));
    writeFileSync(join(pkg, "tsconfig.json"), JSON.stringify({ compilerOptions: { strict: true, target: "ES2022", module: "NodeNext", moduleResolution: "NodeNext", noEmit: true, skipLibCheck: true, types: [] }, include: ["src"] }));
    assert.equal(createRequire(join(pkg, "package.json"))("typescript"), fromGateway("typescript"), "the premise: the fixture resolves the repo's typescript (" + TS_DIR + ")");
    writeFileSync(join(pkg, "src", "base.ts"), base);
  }
  if (extra !== undefined) writeFileSync(join(root, "packages", "mcp-gateway", "src", "extra.ts"), 'import { GatewayError, ownData, known } from "./base.js";\nvoid ownData; void known;\n' + extra);
  return scanRefusals({ root, packages: Object.keys(bases) }).sites;
}
let registry;
const registryOf = (t) => (registry ??= buildRegistry(scanOf(t)));
/** Exactly one finding, on extra.ts, matching `pattern`. */
function onlyFinding(t, extra, pattern) {
  const findings = checkRegistry(scanOf(t, extra), registryOf(t));
  assert.equal(findings.length, 1, "expected exactly one finding, got " + JSON.stringify(findings));
  assert.match(findings[0], pattern);
  return findings[0];
}
const caught = (body) => `export function f(work: () => void): void {
  try { work(); } catch (e) {
    ${body}
  }
}
`;

test("control: the fixture's own registry passes its own scan, and a message that is only compared is no finding", { timeout: 120_000 }, (t) => {
  assert.deepEqual(checkRegistry(scanOf(t), registryOf(t)), []);
  assert.deepEqual(checkRegistry(scanOf(t, caught(`if ((e as Error).message === "x" || ownData(e, "message") === "y") throw new GatewayError("KNOWN_CODE", "a fixed detail", "KNOWN_REASON"); throw e;`)), registryOf(t)), []);
});

test("a new code fails the scan with its file and line", { timeout: 120_000 }, (t) => {
  onlyFinding(t, `export function a(): never { throw new GatewayError("NEW_REFUSAL_X", "a detail"); }\n`, /extra\.ts:\d+: new refusal code NEW_REFUSAL_X \(mcp-gateway\) is not in scripts\/refusal-registry\.json/);
});

test("a new reason on a known code fails the scan", { timeout: 120_000 }, (t) => {
  onlyFinding(t, `export function a(): never { throw new GatewayError("KNOWN_CODE", "a detail", "NEW_REASON_X"); }\n`, /extra\.ts:\d+: new reason "NEW_REASON_X" on KNOWN_CODE \(mcp-gateway\)/);
});

test("a registry row that its own package no longer raises fails the scan, also when another package raises the same refusal", { timeout: 120_000 }, (t) => {
  const both = buildRegistry(scanOf(t, undefined, { core: BASE, "mcp-gateway": BASE }));
  assert.deepEqual([both.pairs.core, both.pairs["mcp-gateway"]], [{ KNOWN_CODE: ["KNOWN_REASON"] }, { KNOWN_CODE: ["KNOWN_REASON"] }], "the premise: both packages raise the refusal");
  const silent = BASE.replace('throw new GatewayError("KNOWN_CODE", "a fixed detail", "KNOWN_REASON");', "for (;;);");
  assert.notEqual(silent, BASE);
  const findings = checkRegistry(scanOf(t, undefined, { core: BASE, "mcp-gateway": silent }), both);
  assert.equal(findings.length, 1, JSON.stringify(findings));
  assert.match(findings[0], /^scripts\/refusal-registry\.json: no source raises KNOWN_CODE\{KNOWN_REASON\} \(mcp-gateway\) any more/);
});

test("a registry row whose exact reason is no longer raised fails the scan, also when its code still is", { timeout: 120_000 }, (t) => {
  for (const [reason, shown] of [["OLD_REASON_X", "KNOWN_CODE\\{OLD_REASON_X\\}"], ["", "KNOWN_CODE"]]) {
    const older = structuredClone(registryOf(t));
    older.pairs["mcp-gateway"].KNOWN_CODE.push(reason);
    const findings = checkRegistry(scanOf(t), older);
    assert.equal(findings.length, 1, JSON.stringify(findings));
    assert.match(findings[0], new RegExp("no source raises " + shown + " \\(mcp-gateway\\) any more"));
  }
});

test("one plain throw new Error over the ratchet fails the scan", { timeout: 120_000 }, (t) => {
  onlyFinding(t, `export function a(): never { throw new Error("boom"); }\n`, /packages\/mcp-gateway\/src: 1 plain "throw new Error" site\(s\), the ratchet allows 0/);
});

test("MR-193: a caught error's message in the refusal text fails the scan", { timeout: 120_000 }, (t) => {
  onlyFinding(t, caught(`throw new GatewayError("KNOWN_CODE", (e as Error).message, "KNOWN_REASON");`), /extra\.ts:\d+: refusal text built from a caught error's message \(\(e as Error\)\.message\)/);
});

test("M5: a caught message through one local variable (const m = e.message) fails the scan", { timeout: 120_000 }, (t) => {
  onlyFinding(t, caught(`const m = (e as Error).message;\n    throw new GatewayError("KNOWN_CODE", m, "KNOWN_REASON");`), /extra\.ts:\d+: refusal text built from a caught error's message \(m = \(e as Error\)\.message\)/);
});

test("M5: a caught error's text through one local variable inside a template fails the scan", { timeout: 120_000 }, (t) => {
  onlyFinding(t, caught(`const text = String(e);\n    throw new GatewayError("KNOWN_CODE", \`the step failed: \${text}\`, "KNOWN_REASON");`), /extra\.ts:\d+: refusal text built from a caught error's message \(text = String\(e\)\)/);
});

test("M5: a caught error's stack fails the scan", { timeout: 120_000 }, (t) => {
  onlyFinding(t, caught(`throw new GatewayError("KNOWN_CODE", (e as Error).stack, "KNOWN_REASON");`), /extra\.ts:\d+: refusal text built from a caught error's message \(\(e as Error\)\.stack\)/);
});

test("M5: a caught error's cause, and its cause's message, fail the scan", { timeout: 120_000 }, (t) => {
  onlyFinding(t, caught(`throw new GatewayError("KNOWN_CODE", String((e as { cause?: unknown }).cause), "KNOWN_REASON");`), /extra\.ts:\d+: refusal text built from a caught error's message \(\(e as \{ cause\?: unknown \}\)\.cause\)/);
  onlyFinding(t, caught(`throw new GatewayError("KNOWN_CODE", (e as { cause?: { message?: string } }).cause?.message, "KNOWN_REASON");`), /extra\.ts:\d+: refusal text built from a caught error's message \(\(e as \{ cause\?: \{ message\?: string \} \}\)\.cause\?\.message\)/);
});

test("M5: an error's message read through an own-data helper fails the scan unless it is listed", { timeout: 120_000 }, (t) => {
  const finding = onlyFinding(t, caught(`const detail = \`the history file is damaged: \${String(ownData(e, "message"))}\`;\n    throw new GatewayError("KNOWN_CODE", "a fixed detail", "KNOWN_REASON"); void detail;`),
    /extra\.ts:\d+: refusal text built from a caught error's message \(ownData\(e, "message"\)\)/);
  assert.match(finding, /give it a row or closed fields, or list it with a reason/);
});

test("M5: the repo's message-flow list names the two INVALID_HISTORY sites that print Core's plain reason, each with its reason", () => {
  const flows = readRegistry(ROOT).messageFlow;
  for (const key of ['packages/mcp-gateway/src/refusal-complete.ts#ownData(error, "message")', "packages/mcp-gateway/src/snapshot-public-error.ts#own(primary, 'message')"]) {
    assert.ok(Object.hasOwn(flows, key), key + " is listed");
    assert.match(flows[key].reason, /INVALID_HISTORY/, key);
    assert.match(flows[key].reason, /H2 G5/, key);
  }
});
