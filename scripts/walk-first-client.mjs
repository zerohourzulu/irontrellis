#!/usr/bin/env node
// The way of a first client, from nothing to a checked refusal, with the real packages and public MCP servers. A step before a
// release, on a fresh Linux or macOS machine with network: each step says what must hold, and the walk stops at the first that does not.
//
//   node scripts/walk-first-client.mjs <new folder> --packages <package or .tgz>...   the walk; everything stays in the new folder
//   node scripts/walk-first-client.mjs <folder> --hold                                two clients at work: now restart the machine
//   node scripts/walk-first-client.mjs <folder> --after-restart                       what the restart asks of the owner
//   node scripts/walk-first-client.mjs <folder> --uninstall                           last: the packages go, the case stays
//
// It uses a home folder of its own inside the new folder. Not covered: an installation with npm -g, a real MCP client, a person who
// reads the screens, Windows (the printed lines are pasted into /bin/sh).
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, delimiter, dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const SERVERS = ["@modelcontextprotocol/server-filesystem@2.5.0", "@modelcontextprotocol/server-memory@2.2.4"];
/** Removes the two old key files that renew names, and only if both lie inside the walk's own folder: the place on the disk counts,
 * not the text, and what was compared is what goes. Otherwise it removes nothing. */
export function removeOldKeys(folder, printed) {
  const old = [...printed.matchAll(/^ +(\/.*\.key)$/gm)].map((m) => m[1]); if (old.length !== 2) throw new Error("renew should name the two old key files");
  const own = realpathSync.native(folder) + sep, places = old.map((file) => join(realpathSync.native(dirname(file)), basename(file)));
  const outside = places.filter((place) => !place.startsWith(own)); if (outside.length > 0) throw new Error("renew named a file outside the walk's folder, and nothing was removed: " + outside.join(", "));
  for (const place of places) rmSync(place);
}

const isMain = process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url);
const [folder = ".", mode, ...packages] = isMain ? process.argv.slice(2) : [];
const usage = () => { console.error("usage: walk-first-client.mjs <folder> (--packages <package or .tgz>... | --hold | --after-restart | --uninstall)"); process.exit(2); };
if (isMain && (!["--packages", "--hold", "--after-restart", "--uninstall"].includes(mode) || (mode === "--packages") !== packages.length > 0)) usage();
if (isMain && process.platform === "win32") { console.error("this walk needs /bin/sh"); process.exit(2); }
const W = resolve(folder), at = (...parts) => join(W, ...parts), tools = at("tools"), bin = join(tools, "node_modules", ".bin"), notes = at("notes");
if (mode === "--packages" && existsSync(W)) { console.error("the folder is there already; name a new one"); process.exit(2); }
if (isMain && mode !== "--packages" && !existsSync(at("walk.json"))) { console.error("no walk was finished in this folder"); process.exit(2); }
const { NODE_OPTIONS: _options, ...outer } = process.env, env = { ...outer, HOME: at("home"), PATH: [bin, dirname(process.execPath), "/usr/bin", "/bin"].join(delimiter) };

const times = [];
const must = (holds, what, shown = "") => { if (!holds) { console.error(`\nTHE WALK STOPS: ${what}\n${shown}`); process.exit(1); } };
async function step(name, work) { const began = Date.now(), result = await work(); times.push([name, (Date.now() - began) / 1000]); console.log(`ok  ${((Date.now() - began) / 1000).toFixed(1).padStart(5)} s  ${name}`); return result; }
function run(command, args, { cwd = W, status = 0 } = {}) {
  const r = spawnSync(command, args, { cwd, env, encoding: "utf8", timeout: 300_000, maxBuffer: 64 << 20 }), text = r.stdout + r.stderr;
  must(r.status === status, `${[command, ...args].join(" ").slice(0, 300)} ended with ${r.status ?? r.signal ?? r.error}, not ${status}`, text);
  return text;
}
const paste = (line) => run("/bin/sh", ["-c", line]);
const has = (text, pattern, what) => { const m = pattern.exec(text); must(m !== null, what, text); return m; };

async function connect(name) {
  const need = createRequire(join(tools, "node_modules", "@ramex-labs", "irontrellis-mcp-gateway", "package.json"));
  const { Client } = need("@modelcontextprotocol/client"), { StdioClientTransport } = need("@modelcontextprotocol/client/stdio");
  const client = new Client({ name: "walk", version: "1" }), transport = new StdioClientTransport({ command: join(bin, "irontrellis-mcp-gateway"), args: ["--config", at(name, "gateway.json")], env, stderr: "pipe" });
  let stderr = ""; transport.stderr.on("data", (chunk) => { stderr += chunk; });
  let failed; try { await client.connect(transport); } catch (error) { failed = error; await client.close().catch(() => {}); }
  return { failed, stderr: () => stderr, close: () => client.close(), call: async (tool, input) => { const r = await client.callTool({ name: tool, arguments: input }); return { ...r.structuredContent, text: JSON.stringify(r) }; } };
}
async function once(name, tool, input) { const c = await connect(name); must(c.failed === undefined, "the gateway did not start", c.stderr()); try { return await c.call(tool, input); } finally { await c.close(); } }
const READ = ["read_text_file", { path: join(notes, "one.txt") }], WRITE = ["write_file", { path: join(notes, "two.txt"), content: "x" }], GRAPH = ["read_graph", {}];
const passed = (r) => must(r.status === "FORWARDED", "the call should have been passed on", r.text);
const refused = (r, reason) => must(r.status !== "FORWARDED" && [r.reason, r.why?.code].includes(reason), `the call should have been refused with ${reason}`, r.text);
const verified = (name) => has(run("irontrellis", ["--history", at(name, "history.jsonl"), "verify"]), /^VERIFIED/m, "the history should be VERIFIED");
const server = (name) => { const root = at("servers", "node_modules", "@modelcontextprotocol", name), { bin: b } = JSON.parse(readFileSync(join(root, "package.json"), "utf8")); return join(root, typeof b === "string" ? b : Object.values(b)[0]); };
const grantLine = (screen, tool) => has(screen, new RegExp(`^ +(irontrellis --history .* grant ${tool} .*)$`, "m"), "create should print a line that grants " + tool)[1];

async function walk() {
  for (const d of ["home", "tools", "servers", "notes"]) mkdirSync(at(d), { recursive: true });
  writeFileSync(join(notes, "one.txt"), "hello from the notes\n");
  const install = (where, what) => { writeFileSync(join(where, "package.json"), '{"private":true}\n'); run("npm", ["install", "--no-fund", "--no-audit", ...what], { cwd: where }); };
  await step("install the packages", () => install(tools, packages.map((p) => p.endsWith(".tgz") ? resolve(p) : p)));
  console.log("    " + run("irontrellis", ["--version"]).trim() + "; Node " + process.version);
  await step("install two public servers", () => install(at("servers"), SERVERS));
  const screen = await step("create a case for the file server", () => run("irontrellis-mcp-gateway", ["create", at("case"), "--server", "files", "--", process.execPath, server("server-filesystem"), notes]));
  writeFileSync(at("create-screen.txt"), screen);
  const [, count, out] = has(screen, /offers (\d+) tools the gateway can serve\. Left out: (\d+)\./, "the numbers should stand at the top"); console.log(`    ${count} tools, ${out} left out, ${screen.split("\n").length - 1} lines`);
  await step("the first call is refused: nothing was granted", async () => refused(await once("case", ...READ), "NO_AUTHORITY"));
  await step("the printed line for one tool", () => paste(grantLine(screen, "read_text_file")));
  await step("that tool passes; another is still refused, and its file is not written", async () => {
    const c = await connect("case"); must(c.failed === undefined, "the gateway did not start", c.stderr());
    const r = await c.call(...READ); passed(r); must(r.text.includes("hello from the notes"), "the server's answer should arrive", r.text);
    refused(await c.call(...WRITE), "ACTION_NOT_ALLOWED"); must(!existsSync(WRITE[1].path), "the refused call wrote a file"); await c.close();
  });
  await step("verify, and brief shows the refusals", () => { verified("case"); has(run("irontrellis", ["--history", at("case", "history.jsonl"), "brief"]), /Refusals \([1-9]/, "brief should show the refusals"); });
  await step("renew without --fence is refused while the sessions are in force", () => has(run("irontrellis-mcp-gateway", ["renew", "--config", at("case", "gateway.json")], { status: 2 }), /--fence/, "the refusal should say what to add"));
  const renewed = await step("renew --fence while a client works: its next call is refused, and the notice has the whole command", async () => {
    const c = await connect("case"); must(c.failed === undefined, "the gateway did not start", c.stderr()); passed(await c.call(...READ));
    const text = run("irontrellis-mcp-gateway", ["renew", "--config", at("case", "gateway.json"), "--fence"]);
    refused(await c.call(...READ), "RUNTIME_NOT_CURRENT"); await c.close(); must(c.stderr().includes("SESSIONS_NOT_CURRENT") && c.stderr().includes(at("case", "gateway.json")), "the notice should name gateway.json", c.stderr()); return text;
  });
  await step("after the client's restart it works, also without the old key files", async () => {
    passed(await once("case", ...READ)); try { removeOldKeys(W, renewed); } catch (error) { must(false, error.message, renewed); }
    passed(await once("case", ...READ));
  });
  const recorded = await step("create a case that records every call", () => run("irontrellis-mcp-gateway", ["create", at("rec"), "--server", "memory", "--record-calls", "--", process.execPath, server("server-memory")]));
  writeFileSync(at("create-screen-recorded.txt"), recorded); has(recorded, /^ +irontrellis-mcp-ops recover-dead-host --storage .*rec\/records'?$/m, "create should print the command for a restart, whole");
  await step("its printed line, a recorded call, verify", async () => { paste(grantLine(recorded, "read_graph")); passed(await once("rec", ...GRAPH)); must(readdirSync(at("rec", "records")).some((n) => n.endsWith(".attempt.json")), "the call should be recorded"); verified("rec"); });
}
async function hold() {
  const clients = [await connect("case"), await connect("rec")]; for (const c of clients) must(c.failed === undefined, "the gateway did not start", c.stderr());
  passed(await clients[0].call(...READ)); passed(await clients[1].call(...GRAPH));
  console.log("Two gateways are at work. Restart the machine now; then run this script with --after-restart."); setInterval(() => {}, 60_000);
}
async function afterRestart() {
  await step("the case without records works at once", async () => passed(await once("case", ...READ)));
  const line = has(readFileSync(at("create-screen-recorded.txt"), "utf8"), /^ +(irontrellis-mcp-ops recover-dead-host --storage .*)$/m, "create should have printed the command")[1];
  await step("the case with records does not start, and the reason is on stderr", async () => { const c = await connect("rec"); must(c.failed !== undefined && c.stderr().includes("HOST_ALREADY_OWNED"), "it should be refused; was the machine restarted while --hold ran?", c.stderr()); has(c.stderr(), /has been started again since that lease was written/, "the reason should be the restart"); });
  const more = await step("the command create printed changes nothing and says what to confirm", () => { const lock = at("rec", "records", "gateway-host.lock.json"), before = readFileSync(lock, "utf8"), text = run("/bin/sh", ["-c", line], { status: 2 }); must(readFileSync(lock, "utf8") === before, "the lock should be unchanged"); return has(text, /--confirm-all-stopped --lock [0-9a-f]+/, "it should name what to add")[0]; });
  // True here: the machine was restarted and nothing but this walk knows the folder.
  await step("with what it named, the lock goes; neither history nor rights change", () => has(paste(`${line} ${more}`), /"historyChanged": false,\s+"authorityChanged": false/, "it should say that nothing else changed"));
  await step("the case with records works, and its history is VERIFIED", async () => { passed(await once("rec", ...GRAPH)); verified("rec"); });
}
async function uninstall() {
  await step("uninstall: the packages go, the case with its keys stays", () => { const before = readdirSync(at("case")).sort().join(); run("npm", ["uninstall", "--no-fund", "--no-audit", "irontrellis", "@ramex-labs/irontrellis", "@ramex-labs/irontrellis-mcp-gateway"], { cwd: tools }); must(!existsSync(join(bin, "irontrellis-mcp-gateway")), "the command should be gone"); must(readdirSync(at("case")).sort().join() === before, "the case should be as it was"); });
}

if (isMain) await { "--packages": walk, "--hold": hold, "--after-restart": afterRestart, "--uninstall": uninstall }[mode]();
if (isMain && mode !== "--hold") { const report = at(`walk${mode === "--packages" ? "" : mode.slice(1)}.json`); writeFileSync(report, JSON.stringify({ at: new Date().toISOString(), node: process.version, platform: process.platform, servers: SERVERS, steps: times }, null, 2) + "\n"); console.log(`\nTHE WALK HOLDS: ${times.length} steps, ${times.reduce((a, [, s]) => a + s, 0).toFixed(1)} s. ${report}`); }
