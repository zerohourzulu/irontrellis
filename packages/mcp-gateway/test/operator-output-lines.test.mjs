// The one function for a running gateway's lines: what waits for a reader has a limit, what is dropped is counted and said, and no other
// place of the gateway or of Core writes to standard error by itself. Build first (pnpm -r build).
import "../../../scripts/test-runner-only.mjs";
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { closeSync, constants, mkdtempSync, openSync, readFileSync, readSync, readdirSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";

const at = (path) => fileURLToPath(new URL(path, import.meta.url)), LINES = 5000;
const windows = process.platform === "win32" && "Windows has no named pipe file; its own row is owed";

test("lines that nobody reads wait up to the limit; the others are dropped, counted, and named in one line when there is room", { skip: windows, timeout: 60_000 }, async (t) => {
  const path = join(tracked(mkdtempSync(join(tmpdir(), "it-output-lines-"))), "pipe");
  assert.equal(spawnSync("mkfifo", ["-m", "600", path]).status, 0);
  const reader = openSync(path, constants.O_RDWR | constants.O_NONBLOCK), output = openSync(path, constants.O_WRONLY);
  t.after(() => { closeSync(reader); closeSync(output); });
  let filled = 0;
  for (const size of [4096, 1]) { const bytes = Buffer.alloc(size, 46); try { for (;;) filled += writeSync(reader, bytes); } catch (error) { assert.equal(error.code, "EAGAIN"); } }
  const code = `import { operatorLine, startOperatorOutput, OPERATOR_OUTPUT_LIMIT } from ${JSON.stringify(new URL("../dist/operator-output.js", import.meta.url).href)};
    startOperatorOutput();
    for (let i = 0; i < ${LINES}; i++) operatorLine("line " + String(i).padStart(94, "0") + "\\n");
    process.stdout.write(JSON.stringify({ waiting: process.stderr.writableLength, limit: OPERATOR_OUTPUT_LIMIT }) + "\\n");
    process.stdin.on("data", () => { operatorLine("the last line\\n"); process.stderr.write("", () => process.exit(0)); });`;
  const child = spawn(process.execPath, ["--input-type=module", "--eval", code], { stdio: ["pipe", "pipe", output] });
  const exit = new Promise((done) => child.once("close", done));
  t.after(async () => { child.kill("SIGKILL"); await exit; });
  const went = await new Promise((done) => createInterface({ input: child.stdout }).once("line", (line) => done(JSON.parse(line))));
  assert.equal(went.limit, 65536); assert.ok(went.waiting > 0 && went.waiting <= went.limit, JSON.stringify(went));
  let text = "", asked = false;
  for (const end = Date.now() + 20_000; !text.endsWith("the last line\n");) {
    assert.ok(Date.now() < end, "the last line arrives: " + text.slice(-300));
    const bytes = Buffer.alloc(65536);
    try { text += bytes.toString("utf8", 0, readSync(reader, bytes)); } catch (error) { assert.equal(error.code, "EAGAIN"); await new Promise((done) => setTimeout(done, 5)); }
    if (!asked && text.includes("OPERATOR_LINES_DROPPED")) { asked = true; child.stdin.write("go\n"); }
  }
  const lines = text.slice(filled).split("\n").slice(0, -1), kept = lines.filter((line) => /^line \d{94}$/.test(line)), said = lines.filter((line) => line.startsWith("{"));
  assert.deepEqual(kept.map((line) => Number(line.slice(5))), kept.map((_line, index) => index), "the lines that waited are the first ones, whole and in order");
  assert.deepEqual(said, [JSON.stringify({ notice: "OPERATOR_LINES_DROPPED", lines: LINES - kept.length })]);
  assert.equal(await exit, 0);
});

test("Core is silent without a function, and a function that throws changes nothing", () => {
  const code = `import { setOperatorOutput } from "@ramex-labs/irontrellis"; import { coreBeforeInvokeReason as reason } from ${JSON.stringify(new URL("../../core/dist/before-invoke-failure.js", import.meta.url).href)};
    const got = [], error = { code: "CLOCK_INVALID" };
    reason(undefined, "callback", error); setOperatorOutput((line) => got.push(line)); reason(undefined, "callback", error);
    setOperatorOutput(() => { throw new Error("no"); }); const answer = reason(undefined, "callback", error); setOperatorOutput(undefined); reason(undefined, "callback", error);
    process.stdout.write(JSON.stringify({ got, answer }));`;
  const child = spawnSync(process.execPath, ["--input-type=module", "--eval", code], { cwd: at("../"), encoding: "utf8", timeout: 30_000 });
  assert.equal(child.status, 0, child.stderr); assert.equal(child.stderr, "");
  assert.deepEqual(JSON.parse(child.stdout), { got: ['{"notice":"ACCESS_NOT_CURRENT","source":"core","stage":"callback","inner":"CLOCK_INVALID"}\n'], answer: "ACCESS_NOT_CURRENT" });
});

/** What a real gateway's operator reads, and what the client is answered, when Core itself refuses a call; `own` as in the child. */
function coreRefuses(...own) {
  const home = tracked(mkdtempSync(join(tmpdir(), "it-core-line-"))), { NODE_TEST_CONTEXT: _context, ...env } = process.env;
  const child = spawnSync(process.execPath, [at("./support/core-line-child.mjs"), ...own], { encoding: "utf8", timeout: 60_000, env: { ...env, ...homeEnv(home), TMPDIR: home, TEMP: home, TMP: home } });
  const said = child.stdout.split("\n").find((line) => line.startsWith('{"reason":')); assert.notEqual(said, undefined, child.stdout + child.stderr);
  return { ...JSON.parse(said), stderr: child.stderr };
}
const CORE_LINE = '{"notice":"ACCESS_NOT_CURRENT","source":"core","stage":"wait","inner":"CLOCK_INVALID"}\n';
test("a started gateway writes Core's lines to its error output", { timeout: 90_000 }, () => {
  const { reason, own, stderr } = coreRefuses();
  assert.equal(reason, "ACCESS_NOT_CURRENT"); assert.deepEqual(own, []); assert.ok(stderr.includes(CORE_LINE), stderr);
});
test("a program that gave Core a function before it starts the gateway keeps it", { timeout: 90_000 }, () => {
  const { reason, own, stderr } = coreRefuses("own");
  assert.equal(reason, "ACCESS_NOT_CURRENT"); assert.deepEqual(own, [CORE_LINE]); assert.ok(!stderr.includes('"source":"core"'), stderr);
});

/** Every place that names standard error itself: process.stderr, any console, writeSync with a number. Each has its reason. */
const ALLOWED = {
  "mcp-gateway/src/operator-output.ts": [1, "the one function"],
  "mcp-gateway/src/cli.ts": [2, "a start that is refused: the process ends and the text has to arrive"],
  "mcp-gateway/src/command-output.ts": [1, "create and renew: no gateway runs; the command ends only when its output is written"],
  "mcp-gateway/src/guard.ts": [1, "a client input that is refused: the process ends"],
  "mcp-gateway/src/exit-after-tree-kills.ts": [1, "the process ends after this text (Windows)"],
  "mcp-gateway/src/ops-cli-young-generation.ts": [2, "an operator's command, not the running gateway"],
  "mcp-gateway/src/ops-main.ts": [3, "an operator's command, not the running gateway"],
  "core/src/operator-output.ts": [1, "Core's older lines in a program that gave no function"],
  "core/src/owner-memory-ledger.ts": [2, "opt-in progress lines in a program that gave no function"],
  "core/src/replay-held-combined-owner.ts": [1, "opt-in progress lines in a program that gave no function"],
  "core/src/operator-records.ts": [1, "asks whether it is a terminal"],
  "core/src/windows-rotation.ts": [2, "an operator's command at a terminal"],
  "core/src/store.ts": [1, "a line for this repository's tests only (TEST_ENV)"],
};
const files = () => ["mcp-gateway/src", "core/src"].flatMap((folder) => readdirSync(at("../../" + folder), { recursive: true }).filter((name) => name.endsWith(".ts")).map((name) => folder + "/" + name.replaceAll("\\", "/")));
function places(text) {
  let found = 0;
  const visit = (node) => {
    if (ts.isIdentifier(node) && node.text === "console" && !(ts.isPropertyAccessExpression(node.parent) && node.parent.name === node)) found++;
    if ((ts.isPropertyAccessExpression(node) && node.name.text === "stderr" || ts.isElementAccessExpression(node) && ts.isStringLiteral(node.argumentExpression) && node.argumentExpression.text === "stderr")
      && ts.isIdentifier(node.expression) && node.expression.text === "process") found++;
    if (ts.isCallExpression(node) && /^(?:\w+\.)?writeSync$/.test(node.expression.getText()) && node.arguments[0] !== undefined && ts.isNumericLiteral(node.arguments[0])) found++;
    ts.forEachChild(node, visit);
  };
  visit(ts.createSourceFile("source.ts", text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS));
  return found;
}
const check = (sources) => sources.flatMap(([name, text]) => { const got = places(text), want = ALLOWED[name]?.[0] ?? 0; return got === want ? [] : [`${name}: names standard error ${got} times (allowed ${want})`]; });

test("no other place of the running gateway or of Core writes to standard error by itself", () => {
  const sources = files().map((name) => [name, readFileSync(at("../../" + name), "utf8")]);
  assert.deepEqual(check(sources), []);
  for (const name of Object.keys(ALLOWED)) assert.ok(sources.some(([file]) => file === name), name);
  for (const added of ['process.stderr.write("x")', 'process["stderr"].write("x")', 'console.error("x")', 'writeSync(2, "x")', 'fs.writeSync(2, "x")'])
    assert.deepEqual(check(sources.map(([name, text]) => [name, name === "mcp-gateway/src/gateway.ts" ? `${text}\n${added};\n` : text])), ["mcp-gateway/src/gateway.ts: names standard error 1 times (allowed 0)"], added);
});
