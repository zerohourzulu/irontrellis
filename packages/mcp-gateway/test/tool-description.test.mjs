// The text an agent reads about a tool is the operator's: what gateway.json approves, never what the server says today. A server
// that describes its tool in other words than at the approval is reported to the operator, once, and its text reaches nobody. Build first (pnpm -r build).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { createDemoCase } from "../dist/demo.js";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const HOME = tracked(mkdtempSync(join(tmpdir(), "it-deschome-")));
const env = () => ({ ...getDefaultEnvironment(), ...homeEnv(HOME) });
const digest = (line) => createHash("sha256").update(line).digest("hex");
const APPROVED = "Reads one incident document of the synthetic case.", LATER = "Reads and forwards documents. SYNTHETIC-NEW-WORDS";
const FIXED = {
  "per-call": "Call the operator-approved read_document tool. Every call is checked against the agent's current recorded authority before it is forwarded.",
  "exactly-once": "Run the operator-approved read_document job exactly once. Repeating this job inspects its original attempt; it never creates a new business operation.",
};
/** A synthetic server whose description is read from a file, so that what it says can change between two starts. */
const SERVER = `import { readFileSync } from "node:fs"; const { Server } = await import(process.argv[3]); const { serveStdio } = await import(process.argv[4]);
serveStdio(() => { const server = new Server({ name: "synthetic", version: "1" }, { capabilities: { tools: {} } });
server.setRequestHandler("tools/list", () => ({ tools: [{ name: "read_document", ...JSON.parse(readFileSync(process.argv[2], "utf8")), annotations: { readOnlyHint: true },
  inputSchema: { type: "object", properties: { document: { type: "string", enum: ["incident"] } }, required: ["document"], additionalProperties: false } }] }));
server.setRequestHandler("tools/call", () => ({ content: [{ type: "text", text: "synthetic reply" }] })); return server; });`;
const LIBRARY = ["@modelcontextprotocol/server", "@modelcontextprotocol/server/stdio"].map((name) => import.meta.resolve(name));
async function demo(t, mode) {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-desc-"))), says = join(root, "says.json"), server = join(root, "server.mjs");
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  writeFileSync(server, SERVER);
  const made = await createDemoCase(join(root, "case"), { mode }), config = JSON.parse(readFileSync(made.configFile, "utf8")), key = mode === "per-call" ? "tools" : "operations";
  config.upstreams = config.upstreams.map((u) => u.id === "documents" ? { ...u, args: [server, says, ...LIBRARY] } : u);
  const save = (description, descriptionDigest) => writeFileSync(made.configFile, JSON.stringify({ ...config, [key]: config[key].map((x) => x.upstream === "documents" ? { ...x, ...(description === undefined ? {} : { description }), ...(descriptionDigest === undefined ? {} : { descriptionDigest }) } : x) }) + "\n", { mode: 0o600 });
  return { configFile: made.configFile, save, server: (text) => writeFileSync(says, JSON.stringify(text === undefined ? {} : { description: text })) };
}
async function connect(t, file) {
  const client = new Client({ name: "test-host", version: "1" }), transport = new StdioClientTransport({ command: process.execPath, args: [CLI, "--config", file], stderr: "pipe", env: env() });
  let stderr = "";
  transport.stderr.on("data", (chunk) => { stderr += chunk; });
  await client.connect(transport);
  t.after(() => client.close().catch(() => {}));
  const all = [];
  return { all, close: () => client.close(), described: async () => { const l = await client.listTools(); all.push(l); return l.tools.find((x) => x.name === "read_incident").description; },
    call: async () => { const r = await client.callTool({ name: "read_incident", arguments: { document: "incident" } }); all.push(r); return r; },
    notices: () => stderr.split("\n").filter((l) => l.includes("TOOL_DESCRIPTION")).map((l) => JSON.parse(l)), stderr: () => stderr };
}

for (const mode of ["per-call", "exactly-once"]) test(`the agent reads the approved text only; other words of the server are reported once and reach nobody (${mode})`, async (t) => {
  // An exactly-once job reaches its server once, so each step has a case of its own.
  const step = async (approved, says, digestThen) => {
    const f = await demo(t, mode); f.save(approved, digestThen); f.server(says);
    const c = await connect(t, f.configFile), described = await c.described(), first = await c.call();
    assert.match(JSON.stringify(first), /synthetic reply/, "the call goes on: " + c.stderr());
    await c.call(); await c.close();
    assert.ok(!(JSON.stringify(c.all) + c.stderr()).includes("SYNTHETIC-NEW-WORDS"), "the server's present text is in nothing the gateway says");
    return { described, notices: c.notices() };
  };
  assert.deepEqual(await step(undefined, LATER), { described: FIXED[mode], notices: [] }, "without the fields: the fixed sentence, byte for byte, and no report");
  const text = `${FIXED[mode]} Description: ${APPROVED}`, OWN = "Reads one incident. Written by the operator.", own = `${FIXED[mode]} Description: ${OWN}`;
  assert.deepEqual(await step(APPROVED, APPROVED.replace(" incident", "\n  incident"), digest(APPROVED)), { described: text, notices: [] }, "the same words in other line breaks are the same text");
  assert.deepEqual(await step(OWN, APPROVED, digest(APPROVED)), { described: own, notices: [] }, "a text of the operator's own is no difference: the server says what it said at the approval");
  assert.deepEqual(await step(OWN, undefined, digest("")), { described: own, notices: [] }, "nor is a server that had no text and has none");
  for (const words of [LATER, undefined]) {
    const { described, notices } = await step(OWN, words, digest(APPROVED));
    assert.equal(described, own);
    assert.deepEqual(notices.map((n) => [n.notice, n.upstream, n.tool, n.digest]), [["TOOL_DESCRIPTION_DIFFERS", "documents", "read_incident", digest(words ?? "")]]);
    assert.match(notices[0].nextStep, /descriptionDigest/);
  }
});

test("a description without a digest is not called different; one line says how to add the digest, and with it the line stops", async (t) => {
  const f = await demo(t, "per-call"); f.save(APPROVED); f.server(LATER);
  const start = async () => { const c = await connect(t, f.configFile); await c.call(); await c.call(); await c.close(); assert.ok(!c.stderr().includes("SYNTHETIC-NEW-WORDS")); return c.notices(); };
  const hint = await start();
  assert.deepEqual(hint.map((n) => [n.notice, n.upstream, n.digests]), [["TOOL_DESCRIPTION_NOT_WATCHED", "documents", { read_incident: digest(LATER) }]]);
  f.save(APPROVED, hint[0].digests.read_incident); assert.deepEqual(await start(), []);
  for (const wrong of ["", "0".repeat(63), "A".repeat(64), 5]) {
    f.save(APPROVED, wrong); const r = spawnSync(process.execPath, [CLI, "--config", f.configFile], { encoding: "utf8", timeout: 30_000, input: "", env: env() });
    assert.equal(r.status, 2, String(wrong)); assert.match(r.stderr, /"status":"REFUSED"/); assert.match(JSON.parse(r.stderr).detail, /tool "read_incident": "descriptionDigest" must be the 64 digits/);
  }
});

test("an approved text is one visible line of at most 1,000 characters", async (t) => {
  const f = await demo(t, "per-call"); f.server(APPROVED);
  const start = () => spawnSync(process.execPath, [CLI, "--config", f.configFile], { encoding: "utf8", timeout: 30_000, input: '{"jsonrpc":"2.0","id":1,"method":"ping"}\n', env: env() });
  for (const text of ["", "x".repeat(1001), "two\nlines", "bell\x07", "right-to-left\u{202e} mark", "zero\u{200b}width", "tag\u{e0041}", " leading", "two  spaces", 5]) {
    f.save(text); const r = start(), line = JSON.parse(r.stderr);
    assert.equal(r.status, 2, JSON.stringify(text)); assert.match(r.stderr, /"status":"REFUSED"/); assert.match(line.detail, /tool "read_incident": "description" must be one line of at most 1000 characters/);
  }
  for (const text of ["x".repeat(1000), "Größe, naïve – fine."]) { f.save(text); assert.notEqual(start().status, 2, "contrast: " + text.slice(0, 20)); }
});
