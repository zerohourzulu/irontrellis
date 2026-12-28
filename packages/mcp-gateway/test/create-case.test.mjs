// `irontrellis-mcp-gateway create`: a private case for one server, with no right in it. The server is started once and asked only
// for its list; what it says is shown as its own words and never becomes part of a command. Build first (pnpm -r build).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { createLocalAttemptOwner, createLocalDomain, createLocalOwner, createNextOwnerKeyFile, openHistoryStore, generateKeyPair, createOwnerKeyFile, ownerKeyPathFor } from "@ramex-labs/irontrellis";
import { createdText, planText, secretLooking } from "../dist/create-command.js";
import { visibleJson } from "../dist/foreign-text.js";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url)), OWNER_CLI = fileURLToPath(new URL("../../cli/bin/irontrellis.mjs", import.meta.url));
const SERVER = fileURLToPath(new URL("./support/notes-server.mjs", import.meta.url));
const HOME = tracked(mkdtempSync(join(tmpdir(), "it-createhome-")));
const env = (more = {}) => ({ ...getDefaultEnvironment(), ...homeEnv(HOME), ...more });
const schema = (properties = {}) => ({ type: "object", properties });
const NOTES = [{ name: "add_note", description: "Adds a note\n  to the notebook.", inputSchema: schema({ title: { type: "string", description: "A short title." } }) },
  { name: "list-notes", description: "Lists all notes.", inputSchema: schema(), annotations: { readOnlyHint: true } }];
function place(t, says = { tools: NOTES }, name = "it create ") { // the space is meant: printed paths must survive a shell
  const root = tracked(mkdtempSync(join(tmpdir(), name)));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const file = join(root, "says.json"), target = join(root, "case");
  writeFileSync(file, JSON.stringify(says));
  return { root, file, target, asked: () => existsSync(file + ".log") ? readFileSync(file + ".log", "utf8").trim().split("\n") : [],
    create: (options = [], { more = {}, program = [process.execPath, SERVER, file], folder = target } = {}) =>
      spawnSync(process.execPath, [CLI, "create", folder, "--server", "notes", ...options, "--", ...program], { encoding: "utf8", timeout: 60_000, env: env(more), cwd: root }) };
}
const refused = (r, pattern) => { assert.equal(r.status, 2, r.stdout + r.stderr); assert.match(r.stderr, /"status":"REFUSED"/); const line = JSON.parse(r.stderr.trim().split("\n").at(-1)); assert.equal(line.status, "REFUSED"); assert.match(line.detail, pattern); assert.doesNotMatch(line.detail, /\.\.\./, "not cut off"); assert.match(line.detail, /Nothing was created\.$/); return line; };
async function connect(t, config, more = {}) {
  const client = new Client({ name: "test-host", version: "1" });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [CLI, "--config", config], stderr: "ignore", env: env(more) }));
  t.after(() => client.close().catch(() => {}));
  return client;
}
const stateOf = (history) => { const store = openHistoryStore(history, { inspect: true, witness: false }); try { return store.state(); } finally { store.close(); } };
/** The printed lines, run by a shell as a person would paste them; "irontrellis" is this workspace's command. */
const paste = (line) => spawnSync("/bin/sh", ["-c", `irontrellis() { "$NODE" "$OWNER_CLI" "$@"; }; ${line}`], { encoding: "utf8", timeout: 60_000, env: env({ NODE: process.execPath, OWNER_CLI }) });
const POSIX = { skip: process.platform === "win32" && "the lines are pasted into a POSIX shell here" };

test("a new case allows nothing until the owner runs the printed lines; then the calls they name pass", POSIX, async (t) => {
  const f = place(t), r = f.create();
  assert.equal(r.status, 0, r.stderr); assert.equal(r.stderr, "");
  assert.deepEqual(f.asked().slice(1), ["initialize", "notifications/initialized", "tools/list"], "the server is started once and no tool is called");
  assert.ok(r.stdout.indexOf("This starts the program below once") < r.stdout.indexOf('The server "notes" offers 2 tools'), "said before it is done");
  for (const name of readdirSync(f.target)) assert.equal(statSync(join(f.target, name)).mode & 0o077, 0, name);
  assert.equal(statSync(f.target).mode & 0o777, 0o700);
  const history = join(f.target, "history.jsonl"), state = stateOf(history);
  assert.ok(!state.events.some((e) => /GRANT|DELEGAT|AUTHORITY/.test(e.type)), "no right in the new history: " + state.events.map((e) => e.type));
  const hour = 3_600_000, ends = [...state.runtimeSessions.values()].map((s) => s.expiresAt);
  assert.equal(ends.length, 2); assert.equal(ends[0], ends[1]); assert.ok(Math.abs(ends[0] - Date.now() - 7 * 24 * hour) < hour, "both sessions end together, in 7 days");
  const lines = r.stdout.split("\n").map((l) => l.trim()).filter((l) => l.startsWith("irontrellis --history")), config = join(f.target, "gateway.json");
  assert.equal(lines.length, 2);
  const before = await connect(t, config), listed = (await before.listTools()).tools;
  assert.match(listed.find((x) => x.name === "add_note").description, / Description: Adds a note to the notebook\.$/);
  for (const name of ["add_note", "list_notes"]) assert.equal((await before.callTool({ name, arguments: {} })).structuredContent.status, "DENIED", name);
  await before.close();
  const pasted = paste(lines[0]); assert.equal(pasted.status, 0, pasted.stderr);
  const after = await connect(t, config);
  assert.match(JSON.stringify(await after.callTool({ name: "add_note", arguments: { title: "Synthetic" } })), /synthetic reply of add_note/);
  assert.equal((await after.callTool({ name: "list_notes", arguments: {} })).structuredContent.status, "DENIED", "a line allows its own tool only");
});

test("create and its guide promise of the next key and of the entries for refused calls only what a new case does", async (t) => {
  const f = place(t), r = f.create(); assert.equal(r.status, 0, r.stderr);
  const flat = (text) => text.replace(/\s+/g, " "), guide = flat(readFileSync(new URL("../docs/OPERATIONS.md", import.meta.url), "utf8")), said = flat(r.stdout);
  const recorded = f.create(["--record-calls"], { folder: join(f.root, "recorded") }); assert.equal(recorded.status, 0, recorded.stderr);
  for (const text of [said, flat(recorded.stdout), guide]) {
    assert.doesNotMatch(text, /spare key|lost or stolen\. Move|allowed or refused|Refused calls are (always )?recorded/i);
    assert.ok(text.includes("The next key is for a planned change of the owner key, which needs both keys. It does not replace a lost owner key unless recovery was enabled before. So keep a second copy of the owner key itself."), text);
    assert.match(text, /a call refused for lack of a right is recorded without its arguments\. The same refusal again within a minute makes no new entry, and when many come at once the rest are only counted\./i);
  }
  const history = join(f.target, "history.jsonl"), key = history + ".owner-key.json", away = join(f.root, "away.json");
  const owner = (...args) => spawnSync(process.execPath, [OWNER_CLI, "--history", history, "owner", ...args, "--json"], { encoding: "utf8", timeout: 60_000, env: env(), cwd: f.root });
  // The same refusal twice: one entry, and nothing of the arguments in the case.
  const client = await connect(t, join(f.target, "gateway.json")), marker = "synthetic-title-7e41", before = stateOf(history).events.length;
  for (let i = 0; i < 2; i++) assert.equal((await client.callTool({ name: "add_note", arguments: { title: marker } })).structuredContent.status, "DENIED");
  await client.close();
  assert.deepEqual(stateOf(history).events.slice(before).map((e) => e.type), ["REQUEST_REFUSED"]);
  for (const name of readdirSync(f.target)) assert.ok(!readFileSync(join(f.target, name), "utf8").includes(marker), name);
  // The owner key is gone: the next key alone replaces nothing in a new case.
  const later = createNextOwnerKeyFile(join(f.root, "later.json"), "owner:later"), recover = () => owner("recover", "--next-key", history + ".owner-next-key.json", "--new-next-public-key", later.credential, "--yes", "--reason", "test: the owner key is lost");
  renameSync(key, away);
  const lost = recover(); assert.notEqual(lost.status, 0); assert.match(lost.stdout + lost.stderr, /RECOVERY_NOT_ENABLED/);
  // With both keys the owner enables recovery as docs/OPERATOR.md 4.3 says; from then on the next key does replace a lost one.
  renameSync(away, key); const policy = join(f.root, "policy.json"); writeFileSync(policy, '{"threshold":1,"recovery":"COMMITTED_NEXT_KEYS"}');
  const enabled = owner("rotate-key", "--owner-policy", policy, "--reason", "test: enable recovery"); assert.equal(enabled.status, 0, enabled.stdout + enabled.stderr);
  rmSync(key); const back = recover(); assert.equal(back.status, 0, back.stdout + back.stderr);
});

test("a word such as -h, --help or help among the server's own arguments, or as its name, belongs to the server: the case is made", async (t) => {
  for (const word of ["-h", "--help", "help"]) {
    const f = place(t), r = f.create([], { program: [process.execPath, SERVER, f.file, word, "localhost"] });
    assert.equal(r.status, 0, r.stderr); assert.ok(existsSync(join(f.target, "gateway.json")), word);
    assert.deepEqual(JSON.parse(readFileSync(join(f.target, "gateway.json"), "utf8")).upstreams[0].args.slice(-2), [word, "localhost"]);
  }
  const f = place(t), named = spawnSync(process.execPath, [CLI, "create", f.target, "--server", "help", "--", process.execPath, SERVER, f.file], { encoding: "utf8", timeout: 60_000, env: env(), cwd: f.root });
  assert.equal(named.status, 0, named.stderr); assert.ok(existsSync(join(f.target, "gateway.json")), "a server named help");
  const g = place(t), help = g.create(["--help"]);
  assert.equal(help.status, 0); assert.match(help.stdout, /^◆ IronTrellis MCP gateway/); assert.ok(!existsSync(g.target), "before --, it still asks for the help text");
});

test("a case made without --record-calls has no storage directory: irontrellis-mcp-ops inspect and snapshot say so, and name what works instead", async (t) => {
  const f = place(t), OPS = fileURLToPath(new URL("../dist/ops-cli.js", import.meta.url)), config = join(f.target, "gateway.json");
  assert.equal(f.create().status, 0); assert.equal(JSON.parse(readFileSync(config, "utf8")).storage, undefined, "guard: no storage in it");
  for (const [effect, ...command] of [["Nothing was reported.", "inspect", "--config", config], ["No snapshot was created.", "snapshot", "--config", config, "--directory", join(f.root, "snap")]]) {
    const r = spawnSync(process.execPath, [OPS, ...command], { encoding: "utf8", timeout: 60_000, env: env() }), line = JSON.parse(r.stderr.trim().split("\n").at(-1));
    assert.equal(r.status, 2, r.stdout); assert.equal(r.stdout, ""); assert.deepEqual([line.status, line.reason], ["REFUSED", "USAGE"]);
    assert.ok(r.stderr.includes('"detail":' + JSON.stringify("this case keeps no call records: gateway.json names no storage directory, so this command has nothing to work on. " + effect)), r.stderr); assert.doesNotMatch(line.detail, /--config/, "it was given"); assert.match(line.nextStep, /irontrellis --history <file> verify.*copy the history, gateway\.json and the files beside the history except the key files/);
    // The step tells a key file by its name: that finds every key a case has, and no other file holds one.
    assert.match(line.nextStep, /owner-key or owner-next-key in the name or end in \.key/);
  }
  const key = (name) => /owner-key|owner-next-key|\.key$/.test(name), files = readdirSync(f.target);
  assert.deepEqual(files.filter(key).sort(), ["gateway-1.key", "history.jsonl.owner-key.json", "history.jsonl.owner-next-key.json", "worker-1.key"]);
  for (const name of files.filter((n) => !key(n))) assert.doesNotMatch(readFileSync(join(f.target, name), "utf8"), /private_?key/i, name);
  assert.ok(!existsSync(join(f.root, "snap")));
});

test("with recorded calls, create says before it starts the server when snapshot and inspect will refuse the place, by their own check; the case is made all the same", async (t) => {
  const { holdAncestry } = await import("../dist/anchored-walk.js"), { closeSync } = await import("node:fs");
  const judged = (path) => { try { for (const d of holdAncestry(path)) closeSync(d.fd); return undefined; } catch (e) { return e.detail; } };
  for (const open of [false, true]) {
    const f = place(t); if (open) chmodSync(f.root, 0o777);
    const why = judged(join(realpathSync(f.root), "case")), r = f.create(["--record-calls"]), at = r.stdout.indexOf("irontrellis-mcp-ops inspect and snapshot will refuse this case");
    assert.equal(r.status, 0, r.stderr); assert.ok(existsSync(join(f.target, "gateway.json")));
    if (process.platform === "darwin" && open) assert.match(why, /is not a private ancestor/, "guard");
    if (why === undefined) assert.equal(at, -1, r.stdout); else assert.ok(at > 0 && at < r.stdout.indexOf('The server "notes" offers') && r.stdout.includes(why), r.stdout);
  }
  const plain = place(t); chmodSync(plain.root, 0o777); assert.doesNotMatch(plain.create().stdout, /will refuse this case/, "without records there is nothing for them to read");
});

test("a refusal leaves nothing behind, and a folder that is there is not touched", async (t) => {
  const many = Array.from({ length: 65 }, (_, i) => ({ name: "t" + i, inputSchema: schema() }));
  for (const [says, pattern] of [[{ tools: [] }, /offers no tools/], [{ tools: many }, /more than 64 tools/], [{ tools: NOTES, nextCursor: "2" }, /more than one page/], [{ tools: [NOTES[0], NOTES[0]] }, /two tools of the same name/],
    [{ tools: [{ name: "x y", inputSchema: schema() }] }, /can serve none of the server's tools/], [{ exit: 3 }, /the program ended/], [{ noise: "Welcome!\n", tools: NOTES }, /answered something else/]]) {
    const f = place(t, says); refused(f.create(), pattern); assert.ok(!existsSync(f.target), String(pattern));
  }
  const f = place(t);
  refused(f.create([], { program: [join(f.root, "no-such-program")] }), /the program was not found/);
  refused(f.create([], { program: ["node", SERVER, f.file] }), /needs its full path/);
  refused(f.create(["--expires", "+31d"]), /at most \+30d|between \+1m and \+30d/);
  refused(f.create(["--env", "NOTES_TOKEN"]), /needs the environment variable NOTES_TOKEN/);
  const name = refused(f.create(["--env", "NOTES_CHANNELS"], { more: { NOTES_CHANNELS: "x" } }), /--env number 1 .*"envReviewed"/); assert.ok(!name.detail.includes("NOTES_CHANNELS"));
  assert.match(name.detail, /--env-reviewed/);
  refused(f.create(["--env", "NODE_OPTIONS"], { more: { NODE_OPTIONS: "" } }), /names a variable that can decide which code/);
  refused(f.create(["--env-reviewed", "NODE_OPTIONS"], { more: { NODE_OPTIONS: "" } }), /--env-reviewed number 1 names a variable that can decide which code/);
  refused(f.create(["--env-reviewed", "NOTES_CHANNELS=x"]), /--env-reviewed number 1 is not the name of a variable/);
  assert.ok(!existsSync(f.target)); assert.deepEqual(f.asked(), [], "none of these started the server");
  mkdirSync(f.target); writeFileSync(join(f.target, "worker-1.key"), "synthetic", { mode: 0o600 });
  refused(f.create(), /has a session key and no gateway\.json: a create that was interrupted, or a case in use.*Keep it as it is and name a new location/); assert.deepEqual(readdirSync(f.target), ["worker-1.key"], "it is named and not deleted");
  rmSync(join(f.target, "worker-1.key")); writeFileSync(join(f.target, "mine.txt"), "mine");
  refused(f.create(), /the folder already exists\. Name a new one/); assert.deepEqual(readdirSync(f.target), ["mine.txt"]); assert.equal(readFileSync(join(f.target, "mine.txt"), "utf8"), "mine");
});

test("a create with --history that stopped part way: its refusal says how to look into the shared history, and the printed commands end the session", POSIX, async (t) => {
  const f = place(t), history = join(f.root, "shared.jsonl"), key = history + ".owner-key.json";
  const owner = await createLocalAttemptOwner({ historyFile: history, domain: createLocalDomain(), owner: "owner", controller: "owner", now: Date.now });
  renameSync(key, key + ".away");
  const r = f.create(["--history", history, "--agent", "notes"]), line = JSON.parse(r.stderr.trim().split("\n").at(-1));
  assert.equal(r.status, 2, r.stdout + r.stderr); assert.match(r.stderr, /"status":"REFUSED"/); assert.ok(!existsSync(f.target)); renameSync(key + ".away", key);
  assert.match(line.detail, /Check whether the case folder remains\. Keep it private until you have checked the history\. .*Look into the history first: irontrellis --history <file> handover <agent>, run for notes and for notes-gateway, .*create grants no permissions: .*Only if the session belongs to this interrupted creation, is current at epoch 1 and the agent is not used elsewhere, end it: .*epoch advance <agent> --from 1 --to 2\. If you are unsure, leave it\. The names stay used: name a new one with --agent next time\.$/);
  // What a create leaves that is killed after its first session: that session in the history, and the folder with its keys.
  await owner.createAgent({ id: "notes" });
  await owner.admitRuntime({ agent: "notes", session: "notes:1", epoch: 1, key: "key:notes:1", credential: generateKeyPair("ed25519", "key:notes:1").credential, expiresAt: Date.now() + 3_600_000 });
  owner.close(); mkdirSync(f.target); writeFileSync(join(f.target, "notes-1.key"), "synthetic", { mode: 0o600 });
  const again = refused(f.create(["--history", history, "--agent", "notes"]), /Keep it as it is and name a new location/);
  assert.match(again.nextStep, /^Was it made with --history\? Do not delete the folder while a case may use it\. Before you ever delete it, do this: Look into the history first: .*run for notes and for notes-gateway/);
  const word = `'${history}'`, report = () => paste(`irontrellis --history ${word} handover notes`).stdout;
  assert.match(report(), /Live grants that do not follow notes \(0\)[\s\S]*notes:1 [^\n]* current/);
  const ended = paste(`irontrellis --history ${word} epoch advance notes --from 1 --to 2`); assert.equal(ended.status, 0, ended.stderr);
  assert.match(report(), /notes:1 [^\n]* not current/);
  writeFileSync(join(f.target, "history.jsonl"), "synthetic");
  assert.doesNotMatch(refused(f.create(["--agent", "notes"]), /Keep it as it is and name a new location/).nextStep, /--history/, "the history is in the folder: nothing outside it");
});

test("a folder that comes to the name while the server is asked is not touched: making the folder decides, not the look before it", async (t) => {
  const { planCase, discoverTools, writeCase } = await import("../dist/create-case.js");
  const f = place(t), plan = planCase({ directory: f.target, server: "notes", command: process.execPath, args: [SERVER, f.file] }), found = await discoverTools(plan);
  mkdirSync(f.target); writeFileSync(join(f.target, "mine.txt"), "mine");
  await assert.rejects(writeCase(plan, found), (e) => e.code === "INVALID_INPUT" && /the folder already exists/.test(e.detail ?? e.message));
  assert.deepEqual(readdirSync(f.target), ["mine.txt"]); assert.equal(readFileSync(join(f.target, "mine.txt"), "utf8"), "mine");
});

test("a server that does not answer is ended at the time limit, and nothing is written", async (t) => {
  const f = place(t, { stay: true }), { discoverTools, planCase } = await import("../dist/create-case.js"), began = Date.now();
  await assert.rejects(discoverTools(planCase({ directory: f.target, server: "notes", command: process.execPath, args: [SERVER, f.file] }), 1500), (e) => e.code === "UPSTREAM_UNAVAILABLE" && /did not answer as an MCP server/.test(e.detail));
  assert.ok(Date.now() - began < 15_000); assert.ok(!existsSync(f.target));
});

test("a server's names and texts are shown as its words and never become part of a command", async (t) => {
  const names = ["x; touch pasted", "$(touch pasted)", "`touch pasted`", "a b", "-rf", "a,b", "{title}", "a'b", 'a"b', "a|b", "a\nb", "a\u{202e}b", "*", "irontrellis_status", "x".repeat(49)];
  const long = "Synthetic. ".repeat(120).trim(), secretly = "Lists notes.\u{200b}\u{e0041}";
  const f = place(t, { tools: [...names.map((name) => ({ name, description: "Synthetic.", inputSchema: schema() })), NOTES[0], { name: "add.note", inputSchema: schema() }, { name: "long_note", description: long, inputSchema: schema() },
    { name: "hidden_note", description: secretly, inputSchema: schema({ q: { type: "string", description: secretly } }) }, { name: "odd", inputSchema: schema({ q: { type: "nonsense" } }) }] });
  const r = f.create(); assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.match(/Left out: number \d+/g).length, names.length + 3); // and add.note, whose name add_note is taken, the one with hidden characters and the one whose arguments cannot be checked
  for (const line of r.stdout.split("\n").filter((l) => /^\s+irontrellis --history/.test(l))) assert.match(line, /^ +irontrellis --history ('[^']+'|\S+) grant \w+ --to worker --actions [\w.\/-]+ --resources notes:[\w.\/-]+ --expires \+7d$/);
  for (const name of names.slice(0, 13)) assert.ok(!r.stdout.includes(name) || /^[-*a]/.test(name), JSON.stringify(name));
  assert.match(r.stdout, new RegExp(`${names.length + 3} of the server's ${names.length + 5} tools are left out`));
  assert.ok(!r.stdout.includes("touch pasted")); assert.doesNotMatch(r.stdout, /[\u{200b}\u{202e}\u{e0041}]/u, "no invisible character is printed");
  assert.match(r.stdout, /longer than 1,000 characters, so it is not written and the agent does not get it/); assert.match(r.stdout, /" \(shortened\)/); assert.match(r.stdout, /write it by hand: one line of at most 1,000 characters, as "description" in this tool's entry in gateway\.json/);
  assert.match(r.stdout, new RegExp(`offers 2 tools the gateway can serve\\. Left out: ${names.length + 3}\\. Said by the server to only read: 0\\.`));
  const config = JSON.parse(readFileSync(join(f.target, "gateway.json"), "utf8"));
  assert.ok(config.tools.every((x) => /^[0-9a-f]{64}$/.test(x.descriptionDigest)), "the server's text is remembered by digest, the unwritten ones too");
  assert.deepEqual(config.tools.map((x) => [x.name, x.description]), [["add_note", "Adds a note to the notebook."], ["long_note", undefined]]);
});

test("a printed path is one word of the shell, whatever it holds", POSIX, async () => {
  const { shellWord } = await import("../dist/create-command.js");
  for (const path of ["/tmp/plain/history.jsonl", "/tmp/a b/c", "/tmp/it's", "/tmp/$(touch x)", "/tmp/`x`;y", '/tmp/"q"', "/tmp/a\\b", "/tmp/größe"])
    assert.equal(spawnSync("/bin/sh", ["-c", "printf %s " + shellWord(path)], { encoding: "utf8" }).stdout, path);
});

/** What is printed on Windows for each path. In double quotes: one form for PowerShell and cmd. In single quotes: PowerShell only. */
const WINDOWS_WORDS = [
  ["C:\\it\\history.jsonl", "C:\\it\\history.jsonl"], ["C:\\Program Files\\it", '"C:\\Program Files\\it"'], ["C:\\it's", '"C:\\it\'s"'], ["C:\\größe", '"C:\\größe"'], ["C:\\a&b^c", '"C:\\a&b^c"'],
  ["C:\\$env\\it", "'C:\\$env\\it'"], ["C:\\$(calc)", "'C:\\$(calc)'"], ["C:\\a`tb", "'C:\\a`tb'"], ["C:\\%TEMP%\\it", "'C:\\%TEMP%\\it'"], ["100%", "'100%'"],
  ["C:\\it's $x", "'C:\\it''s $x'"], ["C:\\\u{2019} $x", "'C:\\\u{2019}\u{2019} $x'"], ["C:\\\u{201c}$x\u{201d}", "'C:\\\u{201c}$x\u{201d}'"], ["C:\\\u{201e}a; b\u{201d}", "'C:\\\u{201e}a; b\u{201d}'"],
];
function asPlatform(platform, step) {
  const own = Object.getOwnPropertyDescriptor(process, "platform"); Object.defineProperty(process, "platform", { ...own, value: platform });
  try { return step(); } finally { Object.defineProperty(process, "platform", own); }
}
test("a path printed on Windows holds nothing that PowerShell expands, and nothing that cmd expands unless no form is safe for both (any host, the text only)", async () => {
  const { shellWord } = await import("../dist/shell-word.js"), { sessionsEndNotice } = await import("../dist/session-notice.js"), { grantCommand } = await import("../dist/create-command.js");
  assert.deepEqual(WINDOWS_WORDS.map(([path]) => [path, shellWord(path, true)]), WINDOWS_WORDS);
  // The commands themselves, as a Windows host prints them.
  const said = asPlatform("win32", () => [JSON.parse(sessionsEndNotice(0, 1, "C:\\$env\\gateway.json")).nextStep, grantCommand({ historyFile: "C:\\%TEMP%\\history.jsonl" }, { id: "g", to: "a", action: "x", resource: "s:x" })]);
  assert.ok(said[0].includes("renew --config 'C:\\$env\\gateway.json' where"), said[0]); assert.ok(said[1].startsWith("irontrellis --history 'C:\\%TEMP%\\history.jsonl' grant g "), said[1]);
  // POSIX: the form as it was, written out here.
  const before = (text) => /^[A-Za-z0-9_./:@%+=-]+$/.test(text) ? text : `'${text.replaceAll("'", "'\\''")}'`;
  for (const path of [...WINDOWS_WORDS.map(([p]) => p), "/tmp/a%b", "/tmp/it's $x", "/tmp/plain"]) assert.equal(shellWord(path, false), before(path));
});
test("WINDOWS VM: PowerShell gives back every printed path as it is, and cmd those that are not in single quotes", { skip: process.platform !== "win32" && "needs Windows: its shells read the words", timeout: 180_000 }, () => {
  const powershell = join(process.env.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), show = "function show($word) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($word)) }; ";
  for (const [path, word] of WINDOWS_WORDS) {
    const said = spawnSync(powershell, ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(show + "show " + word, "utf16le").toString("base64")], { encoding: "utf8", timeout: 60_000 });
    assert.equal(Buffer.from(said.stdout.trim(), "base64").toString("utf8"), path, word + said.stderr);
    if (word.startsWith("'")) continue;
    const cmd = spawnSync("cmd.exe", ["/d", "/s", "/c", `""${process.execPath}" -p "Buffer.from(process.argv[1]).toString('base64')" ${word}"`], { encoding: "utf8", timeout: 60_000, windowsVerbatimArguments: true });
    assert.equal(Buffer.from(cmd.stdout.trim(), "base64").toString("utf8"), path, word + cmd.stderr);
  }
});

test("with a history that is there, only new agents are used, and only a history made for a gateway is taken", async (t) => {
  const f = place(t), history = join(f.root, "shared.jsonl"), other = join(f.root, "hook.jsonl"), base = { domain: createLocalDomain(), owner: "owner", controller: "owner", now: Date.now };
  const owner = await createLocalAttemptOwner({ ...base, historyFile: history });
  await owner.createAgent({ id: "worker" });
  await owner.grant({ id: "old", to: "worker", actions: ["add_note"], resources: ["notes:add_note"], expiresAt: Date.now() + 3_600_000 });
  owner.close(); (await createLocalOwner({ ...base, historyFile: other })).close();
  const before = readFileSync(history, "utf8");
  refused(f.create(["--history", history]), /already has an agent named "worker", which may have rights/);
  const plain = refused(f.create(["--history", other]), /not made for a gateway/);
  assert.equal(plain.reason, "GATEWAY_CONFIGURATION_UNAVAILABLE", "the reason stays"); assert.match(plain.nextStep, /^Make a new history with irontrellis init --for gateway .*can still be read and checked/); assert.doesNotMatch(plain.nextStep, /gateway\.json/, "there is none yet");
  assert.equal(readFileSync(history, "utf8"), before); assert.ok(!existsSync(f.target)); assert.deepEqual(f.asked(), []);
  const r = f.create(["--history", history, "--agent", "notes"]); assert.equal(r.status, 0, r.stderr);
  assert.ok(!readdirSync(f.target).some((n) => n.startsWith("history")), "no second history and no copy of the owner key");
  const client = await connect(t, join(f.target, "gateway.json"));
  assert.equal((await client.callTool({ name: "add_note", arguments: { title: "x" } })).structuredContent.status, "DENIED", "the other agent's right is not this one's");
});

test("a history whose policy asks for more than this owner key alone can give is refused before the server is started and before anything is made or signed", async (t) => {
  for (const [ownerPolicy, says] of [[{ threshold: 2 }, /asks for 2 owner signatures, and this command can make only one/], [{ threshold: 1, keyClasses: { "owner:1": "AGENT" } }, /class AGENT, which never signs alone/]]) {
    const f = place(t), history = join(f.root, "shared.jsonl"), signer = createOwnerKeyFile(ownerKeyPathFor(history), "owner:1"), { keyId, scheme, credential } = createOwnerKeyFile(join(f.root, "second.json"), "owner:2");
    const owner = await createLocalAttemptOwner({ domain: createLocalDomain(), owner: "owner", controller: "owner", now: Date.now, historyFile: history, signer, reuseExistingKey: true, witness: false, coOwnerKeys: [{ keyId, scheme, credential }] });
    await owner.rotateOwnerPolicy({ ownerPolicy }); owner.close();
    const before = readFileSync(history, "utf8"), line = refused(f.create(["--history", history]), says);
    assert.equal(line.code, "CONTROL_AUTHORIZATION_INVALID"); assert.equal(line.nextStep, "Ask the owners to prepare the agents and sessions in this history with the required approvals. A new history would not carry over its restrictions.");
    assert.equal(readFileSync(history, "utf8"), before); assert.ok(!existsSync(f.target)); assert.deepEqual(f.asked(), []);
  }
});

test("--json prints one object with the server's whole texts; --record-calls records an allowed call; a named variable reaches the server", POSIX, async (t) => {
  const f = place(t), value = "synthetic-value-61c0", r = f.create(["--json", "--record-calls", "--env", "NOTES_TOKEN"], { more: { NOTES_TOKEN: value, UNNAMED_TOKEN: "x" } });
  assert.equal(r.status, 0, r.stderr); const made = JSON.parse(r.stdout);
  assert.match(r.stderr, /^This starts the program below once/); assert.equal(f.asked()[0], "start with NOTES_TOKEN; UNNAMED_TOKEN absent");
  assert.deepEqual([made.status, made.granted, made.environment, made.recordCalls], ["CREATED", [], ["NOTES_TOKEN"], true]);
  assert.equal(made.tools[0].serverDescription, NOTES[0].description); assert.ok(!(r.stdout + r.stderr).includes(value));
  assert.equal(paste(made.grantCommands[0]).status, 0);
  const client = await connect(t, made.config, { NOTES_TOKEN: value }), count = () => stateOf(made.history).events.length, events = count();
  assert.match(JSON.stringify(await client.callTool({ name: "add_note", arguments: { title: "Synthetic" } })), /synthetic reply of add_note/);
  assert.ok(count() > events, "the allowed call is in the history");
  for (const e of readdirSync(f.target, { recursive: true, withFileTypes: true })) if (e.isFile()) assert.ok(!readFileSync(join(e.parentPath, e.name), "utf8").includes(value), e.name);
});

test("a reviewed name is written as reviewed and the sentence on it is said first; a script given from this folder is shown and written with its full path", async (t) => {
  const f = place(t), more = { NOTES_CHANNELS: "synthetic" }; copyFileSync(SERVER, join(f.root, "server.mjs"));
  const r = f.create(["--env-reviewed", "NOTES_CHANNELS"], { more, program: [process.execPath, "server.mjs", "says.json"] }); assert.equal(r.status, 0, r.stderr);
  const folder = realpathSync(f.root), config = JSON.parse(readFileSync(join(f.target, "gateway.json"), "utf8")), up = config.upstreams[0];
  assert.deepEqual([up.env, up.envReviewed, up.args.map((a) => a.startsWith(folder) ? a : a.replace(f.root, folder)), realpathSync(up.cwd)], [undefined, ["NOTES_CHANNELS"], [join(folder, "server.mjs"), "says.json"], folder]);
  const said = r.stdout.slice(0, r.stdout.indexOf("offers 2 tools"));
  assert.match(said, /You gave NOTES_CHANNELS as reviewed\. A variable can decide which code the program loads/); assert.ok(said.includes(up.args[0])); assert.match(said, /records as the program's working folder/);
  const client = await connect(t, join(f.target, "gateway.json"), more); assert.equal((await client.listTools()).tools.length >= 2, true);
});

/** What a client gets, as "place value" for each value; written here a second time, without the product's own walk. */
const word = (key) => /^[A-Za-z_$][A-Za-z0-9_$-]*$/.test(key) ? "." + key : "[" + JSON.stringify(key) + "]";
const entries = (value, at = "") => value === null || typeof value !== "object" || Object.keys(value).length === 0 ? [at.replace(/^\./, "") + " " + JSON.stringify(value)]
  : Object.entries(value).flatMap(([key, inner]) => entries(inner, at + (Array.isArray(value) ? "[" + key + "]" : word(key))));
/** The same, read back from one tool's part of the screen: nothing but what is printed there is used. */
function readBack(part) {
  const found = [], VALUE = String.raw`"(?:[^"\\]|\\.)*"|\[(?:[^"\]]|"(?:[^"\\]|\\.)*")*\]|\{\}|-?[\d.eE+-]+|true|false|null`, PLACE = String.raw`(?:\.?[A-Za-z_$][\w$-]*|\[\d+\]|\["(?:[^"\\]|\\.)*"\])+`;
  let head = "";
  const under = (rest) => head + (rest.startsWith("[") ? "" : ".") + rest;
  for (const line of part.split("\n").slice(1)) {
    const own = new RegExp(`^ {8}(${PLACE}): (${VALUE})$`).exec(line), hints = /^ {6}hints (.*)$/.exec(line), group = new RegExp(`^ {6}(${PLACE}):(?: (.*))?$`).exec(line);
    if (own) found.push(...entries(JSON.parse(own[2]), under(own[1])));
    else if (hints) for (const [, hint, value] of hints[1].matchAll(/(\w+Hint) (true|false)/g)) found.push(`annotations.${hint} ${value}`);
    else if (group) {
      head = group[1]; let left = group[2] ?? "";
      while (left !== "") {
        const one = new RegExp(`^(?:(required)|(?:(${PLACE}) )?(${VALUE}))(?:, |$)`).exec(left); assert.ok(one, "a part of the line that cannot be read back: " + left);
        found.push(...(one[1] ? [head + " is required"] : entries(JSON.parse(one[3]), one[2] === undefined ? head : under(one[2])))); left = left.slice(one[0].length);
      }
    } else assert.fail("a line that cannot be read back: " + line);
  }
  return found.sort();
}
/** A name in "required" is said at the argument it names. */
const asSaid = (given) => { const all = entries(given), args = (at) => all.some((e) => e.startsWith(at + ".") || e.startsWith(at + "[") || e.startsWith(at + " "));
  return all.map((e) => { const m = /^(.*\.)required\[\d+\] (".*")$/.exec(e); if (!m) return e; const at = m[1] + "properties" + word(JSON.parse(m[2])); return args(at) ? at + " is required" : e; }).sort(); };
const partOf = (stdout, name) => stdout.split("\n\n").find((p) => p.startsWith("  " + name + ":"));

test("everything the agent is given about a tool can be read back from the screen, value by value, before anything is granted", async (t) => {
  const long = "Synthetic sentence number one of this description. ".repeat(19).trim(), many = Object.fromEntries(Array.from({ length: 25 }, (_, i) => ["field_" + i, { type: "string", description: "Synthetic text of field " + i }]));
  const inner = { type: "object", properties: { deep: { type: "string", description: "Deep, with \"quotes\": and a comma" }, properties: { type: "string", maxLength: 9 } }, required: ["deep"] };
  const f = place(t, { tools: [{ name: "add_note", description: long, annotations: { title: "Synthetic title" }, inputSchema: { ...schema({ ...many, "odd name, \"quoted\"": { type: "string", default: "synthetic default" },
    choice: { type: "string", enum: ["synthetic enum one", "two\nlines"] }, wide: { type: "string", enum: ["A long synthetic choice that is a sentence", "Another long synthetic choice"] }, fixed: { const: "synthetic const" }, sample: { type: "string", examples: ["synthetic example"] }, long: { type: "string", description: long },
    list: { type: "array", minItems: 1, items: inner }, count: { type: "integer", minimum: 0, maximum: 5, default: 1 } }), required: ["field_3", "list", "odd name, \"quoted\""], $comment: "synthetic comment" } }] });
  const r = f.create(); assert.equal(r.status, 0, r.stderr);
  const client = await connect(t, join(f.target, "gateway.json")), { name: _name, description, ...rest } = (await client.listTools()).tools.find((x) => x.name === "add_note");
  assert.ok(description.endsWith(" Description: " + long)); assert.equal(rest.annotations.title, "Synthetic title"); assert.equal(Object.keys(rest.annotations).length, 5);
  const given = asSaid({ description: long, ...rest }), part = partOf(r.stdout, "add_note"); assert.ok(given.length > 80, String(given.length)); assert.equal(given.filter((e) => e.endsWith(" is required")).length, 4);
  assert.deepEqual(readBack(part), given);
  const lines = part.split("\n"), descriptions = given.filter((e) => /(^|\.)description "/.test(e)); assert.equal(descriptions.length, 28);
  assert.equal(lines.filter((l) => /^ +(?:\S+\.)?description: "(?:[^"\\]|\\.)*"$/.test(l)).length, descriptions.length, "each description has a line of its own");
  assert.ok(part.includes('      inputSchema.properties.count: type "integer", default 1, maximum 5, minimum 0\n'), "type and limits stand at their argument"); assert.ok(part.includes('      inputSchema.properties.field_3: required, type "string"\n        description: "Synthetic text of field 3"\n'));
  const said = r.stdout.indexOf("The agent reads these texts as soon as the client is connected, also before you grant anything."); assert.ok(said > 0 && said < r.stdout.indexOf("  add_note:"));
});

test("a value the screen left out, or gave another place, would be noticed when it is read back", async () => {
  const { listingLines } = await import("../dist/listing-lines.js"), entry = { description: "Synthetic.", inputSchema: { ...schema({ a: { type: "string", description: "Of a" }, b: { type: "string", maxLength: 3 } }), required: ["a", "gone"] }, annotations: { readOnlyHint: false } };
  const part = ["  x:", ...listingLines(entry, {})].join("\n"); assert.deepEqual(readBack(part), asSaid(entry)); assert.ok(readBack(part).includes('inputSchema.required[1] "gone"'), "a required name that is no argument stays where it stands");
  for (const [from, to] of [[', maxLength 3', ""], ['required, type', "type"], ['        description: "Of a"\n', ""], ["properties.b", "properties.c"], ["readOnlyHint false", ""]]) { assert.ok(part.includes(from), from); assert.notDeepEqual(readBack(part.replace(from, to)), asSaid(entry), from); }
});

test("each hint a client is given is on the screen, with whose word it is; that a client may call a tool without asking is said in its first line", async (t) => {
  const f = place(t, { tools: [{ name: "wipe_notes", inputSchema: schema(), annotations: { destructiveHint: false, idempotentHint: true } }, { name: "read_notes", inputSchema: schema(), annotations: { readOnlyHint: true, destructiveHint: true } }, { name: "plain_tool", inputSchema: schema() }] });
  const r = f.create(); assert.equal(r.status, 0, r.stderr); const unasked = "so a client may call it without asking you first";
  assert.match(r.stdout, /\nThe server "notes" offers 3 tools the gateway can serve\. Left out: 0\. Said by the server to only read: 1\.\n/);
  for (const [name, first, hints] of [["wipe_notes", "changes things, but the server says it destroys nothing, " + unasked, "from the server: destructiveHint false, idempotentHint true; filled in by the gateway: readOnlyHint false, openWorldHint true"],
    ["read_notes", "the server says it only reads, " + unasked, "from the server: readOnlyHint true; filled in by the gateway: destructiveHint false, idempotentHint true, openWorldHint true"],
    ["plain_tool", "changes things (the server does not say it only reads)", "filled in by the gateway: readOnlyHint false, destructiveHint true, idempotentHint false, openWorldHint true"]]) {
    const lines = partOf(r.stdout, name).split("\n"); assert.equal(lines[0], `  ${name}: ${first}`); assert.deepEqual(lines.filter((l) => l.startsWith("      hints ")), ["      hints " + hints]);
  }
});

test("the owner is told what a refused call leaves in the history: the tool, not the arguments; and that is what it leaves", async (t) => {
  for (const options of [[], ["--record-calls"]]) {
    const f = place(t), r = f.create(options); assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /Of a refused call the history keeps which tool, when and why, not the arguments/); assert.doesNotMatch(r.stdout, /Every call will be recorded/);
    const client = await connect(t, join(f.target, "gateway.json"));
    for (const title of ["Refused one", "Refused two"]) assert.equal((await client.callTool({ name: "add_note", arguments: { title } })).structuredContent.status, "DENIED");
    await client.close();
    const refusals = stateOf(join(f.target, "history.jsonl")).events.filter((e) => e.type === "REQUEST_REFUSED");
    assert.equal(refusals.length, 1, "the same refusal again within a minute is not written");
    assert.equal(refusals[0].data.request.resource, "notes:add_note"); assert.doesNotMatch(readFileSync(join(f.target, "history.jsonl"), "utf8"), /Refused (one|two)/);
  }
});

test("with recorded calls the owner is told what a restart of the machine asks of them, with the whole command; without them, nothing of it", async (t) => {
  const f = place(t), r = f.create(["--record-calls"]); assert.equal(r.status, 0, r.stderr);
  const { shellWord } = await import("../dist/create-command.js"), command = `irontrellis-mcp-ops recover-dead-host --storage ${shellWord(join(realpathSync(f.target), "records"))}`; // the folder as the command prints it
  assert.match(r.stdout, /If this machine is started again while the gateway runs, this case does not start again before you have checked by hand/); assert.ok(r.stdout.includes("     " + command + "\n"), r.stdout);
  const without = f.create([], { folder: join(f.root, "second") }); assert.equal(without.status, 0, without.stderr); assert.doesNotMatch(without.stdout, /recover-dead-host|started again/);
});

test("a tool with a character nobody can see is left out, wherever it stands; so is one with more text than is shown", async (t) => {
  const odd = "Synthetic\u{200b} text", q = (more) => schema({ q: { type: "string", ...more } }), tool = (name, more) => ({ name, inputSchema: schema(), ...more });
  const f = place(t, { tools: [tool("in_description", { description: odd }), tool("in_title", { annotations: { title: odd } }), tool("in_default", { inputSchema: q({ default: odd }) }), tool("in_enum", { inputSchema: q({ enum: ["a", odd] }) }),
    tool("in_const", { inputSchema: q({ const: odd }) }), tool("in_examples", { inputSchema: q({ examples: [{ deep: [odd] }] }) }), tool("in_name", { inputSchema: schema({ ["q\u{202e}"]: { type: "string" } }) }), tool("in_field", { inputSchema: q({ description: odd }) }), tool("in_output", { outputSchema: schema({ q: { type: "string", description: odd } }) }),
    tool("too_long", { inputSchema: schema(Object.fromEntries(Array.from({ length: 10 }, (_, i) => ["f" + i, { type: "string", description: "Synthetic. ".repeat(80) }]))) }), ...NOTES] });
  const r = f.create(["--json"]); assert.equal(r.status, 0, r.stderr); const made = JSON.parse(r.stdout);
  assert.deepEqual(made.tools.map((x) => x.name), ["add_note", "list_notes"]);
  assert.deepEqual(made.leftOut.map((x) => [x.number, x.why]), [...Array.from({ length: 9 }, (_, i) => [i + 1, "DEFINITION"]), [10, "LENGTH"]]); assert.match(made.leftOut[0].reason, /nobody can see/); assert.match(made.leftOut[9].reason, /too long to be shown whole/);
  const file = readFileSync(join(f.target, "gateway.json"), "utf8"); assert.deepEqual(JSON.parse(file).tools.map((x) => x.name), ["add_note", "list_notes"]);
  for (const text of [r.stdout, file]) assert.doesNotMatch(text, /[\u{200b}\u{202e}]/u);
});

test("in the JSON it writes, a character nobody would see is an escape, and the value stays the same", () => {
  const value = { ["n\u{202e}"]: ["a\u{200b}b", "\x9b", "tag\u{e0041}", "Größe – fine", "日本", "line\nbreak", "\x7f"], n: 1 }, text = visibleJson(value);
  assert.deepEqual(JSON.parse(text), value); assert.doesNotMatch(text, /[\u{200b}\u{202e}\u{e0041}\x7f-\x9f]/u); assert.ok(text.includes("Größe – fine") && text.includes("日本") && text.includes("200b"));
});

test("an argument that looks like a credential is pointed out by its place; the folder the server starts in is named", async (t) => {
  const { planCase } = await import("../dist/create-case.js"), f = place(t);
  assert.deepEqual(secretLooking(["server.mjs", "--api-key", "abc", "--token=abc", "TOKEN=abc", "ghp_0123456789abcdef", "https://me:pw@host.example/x", "0123456789abcdef0123456789abcdef"]), [3, 4, 5, 6, 7, 8]);
  assert.deepEqual(secretLooking(["/srv/a/very/long/path/to/some/server/number/1.mjs", "--verbose", "notes.json", "--tokens-file=", "https://host.example/x", "stdio"]), []);
  const text = planText(planCase({ directory: f.target, server: "notes", command: process.execPath, args: [SERVER, "--api-key", "synthetic"] }, { cwd: f.root }));
  assert.match(text, /Argument 3 looks like a token or a password\. .*stored in gateway\.json/); assert.match(text, /name that with --env/); assert.ok(text.includes("in the folder " + f.root + ", which gateway.json does not record"));
  refused(f.create([], { program: [process.execPath, SERVER, f.file, "a\u{200b}b"] }), /has a character that nobody can see/);
});

test("on Windows, where no owner-only mode is set, the text says whose rights the folder has", async (t) => {
  const { planCase } = await import("../dist/create-case.js"), f = place(t), plan = planCase({ directory: f.target, server: "notes", command: process.execPath, args: [SERVER, f.file] });
  const made = { directory: f.target, historyFile: join(f.target, "history.jsonl"), ownHistory: true, configFile: join(f.target, "gateway.json"), keyFiles: ["worker-1.key", "gateway-1.key"], agent: "worker", expiresAt: Date.now(), grants: [] };
  assert.match(createdText(plan, made), /Allow what you want to allow[^]*npm install -g irontrellis@next[^]*Put this command into/, "the text names the package of the command it prints");
  assert.match(createdText(plan, made), /IronTrellis repository, read docs\/CUSTODY\.md\.\n$/, "the npm package has no such page, so the text says where it is");
  assert.doesNotMatch(createdText(plan, made, true), /only you can read it/); assert.match(createdText(plan, made, true), /access rights of the folder above it/); assert.match(createdText(plan, made, false), /\(only you can read it\)/);
});

test("a long answer arrives whole through a shell's pipe whose reader is slow, and so does the end of the plain text", { ...POSIX, timeout: 120_000 }, async (t) => {
  const words = (n) => "words ".repeat(n).trim();
  const tools = Array.from({ length: 60 }, (_, i) => ({ name: "tool_" + i, description: words(50) + " " + i, inputSchema: schema(Object.fromEntries(["one", "two", "three"].map((p) => [p, { type: "string", description: words(16) }]))) }));
  for (const json of [true, false]) {
    const f = place(t, { tools }), out = join(f.root, "out"), status = join(f.root, "status"), quote = (w) => "'" + w.replaceAll("'", "'\\''") + "'";
    const line = [process.execPath, CLI, "create", f.target, "--server", "notes", ...(json ? ["--json"] : []), "--", process.execPath, SERVER, f.file].map(quote).join(" ");
    const r = spawnSync("/bin/sh", ["-c", `{ ${line}; echo $? > ${quote(status)}; } | { sleep 3; cat > ${quote(out)}; }`], { encoding: "utf8", timeout: 60_000, env: env(), cwd: f.root });
    assert.equal(r.status, 0, r.stderr); assert.equal(readFileSync(status, "utf8").trim(), "0", r.stderr);
    const text = readFileSync(out, "utf8"); t.diagnostic(`${json ? "--json" : "text"}: ${Buffer.byteLength(text)} bytes arrived`);
    if (!json) { assert.match(text, /docs\/CUSTODY\.md\.\n$/, "the last line is there"); continue; }
    const made = JSON.parse(text); assert.equal(made.status, "CREATED"); assert.equal(made.tools.length, 60);
    assert.ok(Buffer.byteLength(text) > 2 * 65_536, "more than a shell's pipe holds");
  }
});

test("a reader that goes away doesn't stop a create in the middle: the case is whole, and the command doesn't report success", { ...POSIX, timeout: 60_000 }, async (t) => {
  const f = place(t), child = spawn(process.execPath, [CLI, "create", f.target, "--server", "notes", "--", process.execPath, SERVER, f.file], { stdio: ["ignore", "pipe", "pipe"], env: env(), cwd: f.root });
  let stderr = ""; child.stderr.on("data", (chunk) => { stderr += chunk; }); child.stdout.destroy();
  assert.equal(await new Promise((done) => child.once("close", done)), 1, stderr);
  assert.deepEqual(JSON.parse(stderr).notice, "OUTPUT_NOT_WRITTEN");
  assert.ok(existsSync(join(f.target, "gateway.json"))); const client = await connect(t, join(f.target, "gateway.json")); assert.ok((await client.listTools()).tools.length >= 2);
});
