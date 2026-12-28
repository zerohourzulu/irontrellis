// The HTTP example of docs/OPERATIONS.md leads to a first call: both programs are run as they are printed there. Build first (pnpm -r build).
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { openLocalOwner } from "@ramex-labs/irontrellis";
import { homeEnv } from "./support/home-env.mjs";

const GUIDE = readFileSync(new URL("../docs/OPERATIONS.md", import.meta.url), "utf8"), SERVER = fileURLToPath(new URL("./support/notes-server.mjs", import.meta.url));
const OWN = { "@ramex-labs/irontrellis-mcp-gateway": "../dist/index.js", "@ramex-labs/irontrellis-mcp-gateway/http": "../dist/http.mjs" };
/** A program of the guide; the packages it names are found from here, because the test's folder has none. */
const program = (name) => /```js\n([^]*?)```/.exec(GUIDE.slice(GUIDE.indexOf("```js\n// " + name)))[1].replace(/from "([@a-z][^":]*)"/g, (_all, what) => `from ${JSON.stringify(OWN[what] === undefined ? import.meta.resolve(what) : new URL(OWN[what], import.meta.url).href)}`);

test("the guide's HTTP example: a granted tool answers; a case without records is refused by name", { timeout: 120_000 }, async (t) => {
  const { planCase, discoverTools, writeCase } = await import("../dist/create-case.js"), dir = realpathSync(mkdtempSync(join(tmpdir(), "it-http-"))); t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  writeFileSync(join(dir, "says.json"), JSON.stringify({ tools: [{ name: "add_note", description: "Adds a note.", inputSchema: { type: "object", properties: {} } }] }));
  for (const name of ["serve-http.mjs", "call-http.mjs"]) writeFileSync(join(dir, name), program(name));
  const env = { ...getDefaultEnvironment(), ...homeEnv(join(dir, "home")) }, make = async (folder, recordCalls) => {
    const plan = planCase({ directory: join(dir, folder), server: "notes", command: process.execPath, args: [SERVER, join(dir, "says.json")], lastsMs: 3_600_000, recordCalls }), made = await writeCase(plan, await discoverTools(plan)), config = JSON.parse(readFileSync(made.configFile, "utf8"));
    const owner = openLocalOwner({ historyFile: config.historyFile, domain: config.domain, owner: config.owner, controller: config.controller, now: Date.now }); await owner.grant({ id: "g", to: "worker", actions: ["add_note"], resources: ["notes:add_note"], expiresAt: Date.now() + 3_600_000 }); owner.close();
    return made.configFile;
  };
  const serve = (config) => { const child = spawn(process.execPath, [join(dir, "serve-http.mjs"), config], { env, stdio: ["ignore", "pipe", "pipe"] }), said = { out: "", err: "" }; child.stdout.on("data", (d) => { said.out += d; }); child.stderr.on("data", (d) => { said.err += d; });
    const ended = new Promise((r) => child.once("exit", (code) => r({ code, ...said }))), first = new Promise((r) => child.stdout.on("data", () => { if (said.out.split("\n").length > 2) r(said.out.trim().split("\n")); })); t.after(() => child.kill("SIGKILL")); return { child, ended, first }; };
  const run = serve(await make("recorded", true)), [url, token] = await Promise.race([run.first, run.ended.then((e) => assert.fail(e.err))]);
  const answer = await new Promise((r) => execFile(process.execPath, [join(dir, "call-http.mjs"), url, token, "add_note", "{}"], { env, timeout: 60_000 }, (error, out, err) => r({ error, out, err })));
  assert.equal(answer.error, null, answer.err); assert.equal(JSON.parse(answer.out).structuredContent.status, "FORWARDED", answer.out); assert.match(answer.out, /synthetic reply of add_note/);
  const again = await new Promise((r) => execFile(process.execPath, [join(dir, "call-http.mjs"), url, token, "add_note", "{}"], { env, timeout: 60_000 }, (error, _out, err) => r({ error, err }))); assert.notEqual(again.error, null); assert.match(again.err, /429|RATE_LIMIT|rate/i, "one tool call in 12 seconds");
  run.child.kill("SIGTERM"); await run.ended;
  const none = await serve(await make("plain", false)).ended; assert.notEqual(none.code, 0); assert.match(none.err, /INVALID_INPUT/); assert.match(none.err, /create --record-calls/);
});
