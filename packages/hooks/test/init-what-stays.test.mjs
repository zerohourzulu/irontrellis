// What init leaves in the history for good: it names it, exactly, and --connector-name keeps the computer's name out.
// Every history here is made by init in a folder of its own; nothing is installed.
import "../../../scripts/test-runner-only.mjs"; import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { Readable, Writable } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { spawn, withTestCondition } from "./support/spawn-guard.mjs";
import { openHistoryStore } from "@ramex-labs/irontrellis";
import { configurationProblem, parse, str } from "../dist/argv.js";
import { main, staysText } from "../dist/cli.js";
import { renewConnector } from "../dist/connector-renewal.js";
import { admitSession, openOwner } from "../dist/hook.js";
import { connectorKeyFile } from "../dist/paths.js";
import { PROTOCOLS } from "../dist/protocols/index.js";
import { connectorAgentId, init } from "../dist/setup.js";

const COMPUTER = connectorAgentId("claude-code");
const STAYS = "These names stay in the history for good; no command changes or removes them later: ";

function place(t) {
  const root = mkdtempSync(join(realpathSync.native(tmpdir()), "it-stays-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const project = join(root, "app"), state = join(root, "state"), home = join(root, "home");
  for (const dir of [project, state, home]) mkdirSync(dir, { mode: 0o700 });
  // The library: what one init call wrote, with the names it announced and what existed at that moment.
  const make = (more = {}) => init({ protocol: PROTOCOLS["claude-code"], project, history: undefined, stateHome: state, owner: undefined, controller: undefined,
    agentId: undefined, roleId: undefined, allow: [], expiresAt: Date.now() + 86_400_000, force: false, acceptSameUserRisk: false, now: Date.now, ...more });
  // The command, in this process; `at` runs at each write to standard error.
  const run = async (args, at = () => {}, { stdin = Readable.from([]), terminal = false } = {}) => {
    const out = [], err = [];
    const stream = (chunks, seen) => new Writable({ write(chunk, _encoding, done) { seen(String(chunk)); chunks.push(String(chunk)); done(); } });
    const io = { stdin, stdout: stream(out, () => {}), stderr: stream(err, at) };
    if (terminal) for (const s of Object.values(io)) s.isTTY = true;
    const code = await main(["init", "--dir", project, ...args], { ...io, cwd: root,
      env: { HOME: home, USERPROFILE: home, IRONTRELLIS_HOME: state } });
    return { code, stdout: out.join(""), stderr: err.join("") };
  };
  return { root, project, state, home, make, run };
}
const eventsOf = (history) => readFileSync(history, "utf8").trim().split("\n").map((line) => JSON.parse(line));
const headOf = (history) => { const s = openHistoryStore(history, { inspect: true, witness: false }); try { return JSON.stringify(s.state().head); } finally { s.close(); } };
/** Every name of an owner, controller, agent or role and every grant resource in the records, read from the file itself. */
function namesIn(history) {
  const found = { owner: new Set(), controller: new Set(), agents: new Set(), role: new Set(), resources: new Set() };
  const walk = (value) => {
    if (value === null || typeof value !== "object") return;
    for (const [key, v] of Object.entries(value)) {
      if (typeof v === "string") {
        if (key === "principalId") found.owner.add(v);
        if (key === "controllerId") found.controller.add(v);
        if (key === "agentId") found.agents.add(v);
        if (key === "roleId") found.role.add(v);
      }
      if (key === "resources") for (const r of v) found.resources.add(r);
      walk(v);
    }
  };
  eventsOf(history).forEach(walk);
  return Object.fromEntries(Object.entries(found).map(([k, v]) => [k, [...v].sort()]));
}
const announced = (n) => ({ owner: [n.owner], controller: [n.controller], agents: [n.agent, n.connector].sort(), role: [n.role], resources: n.grantResource === null ? [] : [n.grantResource] });

test("init announces, before it writes anything, exactly the names and the path that the new history then holds", async (t) => {
  for (const more of [{ allow: ["write-file"] }, { owner: "principal:anna", controller: "controller:ops", agentId: "coder", roleId: "role:dev", connectorName: "desk-1" }]) {
    const p = place(t), calls = [];
    const result = await p.make({ ...more, beforeHistoryWrite: (names) => { calls.push({ names, state: readdirSync(p.state), project: readdirSync(p.project) }); } });
    assert.equal(calls.length, 1, "announced once");
    assert.deepEqual([calls[0].state, calls[0].project], [[], []], "nothing was written yet");
    assert.deepEqual(namesIn(result.history), announced(calls[0].names), "the records hold these names and no other");
    assert.deepEqual(result.staysInHistory, calls[0].names, "the result gives the same names");
    assert.equal(calls[0].names.connectorNameFrom, more.connectorName === undefined ? "computer" : "option");
  }
});

test("every mode says what stays on standard error before the history exists; --json has the same names as a field", async (t) => {
  for (const mode of ["", "--json", "--verbose"]) {
    const p = place(t);
    let first;
    const r = await p.run([...(mode ? [mode] : []), "--allow", "write-file"], (text) => { first ??= { text, state: readdirSync(p.state) }; });
    assert.equal(r.code, 0, r.stderr);
    assert.ok(first.text.startsWith(STAYS), mode + ": the paragraph comes first: " + first.text);
    assert.deepEqual(first.state, [], mode + ": nothing was written yet");
    assert.ok(first.text.includes(JSON.stringify(COMPUTER)), "the computer's name, as recorded");
    assert.ok(first.text.includes(JSON.stringify("repo:" + p.project)), "the project path, whole");
    assert.equal((r.stdout + r.stderr).split(STAYS).length, 2, mode + ": said once");
    if (mode !== "--json") continue;
    const doc = JSON.parse(r.stdout);
    assert.deepEqual(doc.staysInHistory, { owner: "principal:owner", controller: "controller:irontrellis-hook", agent: "claude-code", role: "role:coding-agent",
      connector: COMPUTER, connectorNameFrom: "computer", grantResource: "repo:" + p.project });
    assert.equal(staysText(doc.staysInHistory) + "\n", first.text, "the paragraph says what the field says");
  }
});

test("the default output: the paragraph, then the warnings on standard error; standard output as it was", async (t) => {
  const p = place(t);
  const r = await p.run(["--allow", "write-file"]);
  assert.equal(r.code, 0, r.stderr);
  const lines = r.stdout.split("\n");
  assert.ok(lines[1].startsWith("Its history and keys are in "), r.stdout);
  assert.deepEqual(lines.slice(2, 4), ["", "next:"], r.stdout);
  const [stays, blank, warnings] = r.stderr.split("\n");
  assert.ok(stays.startsWith(STAYS) && stays.includes(JSON.stringify(COMPUTER)) && stays.includes(JSON.stringify("repo:" + p.project)), r.stderr);
  assert.equal(blank, "");
  assert.ok(warnings.startsWith("Warnings (irontrellis doctor "), r.stderr);
  // Without a grant init records no path, and says when one can still come.
  const q = place(t), plain = await q.run([]);
  assert.equal(plain.code, 0, plain.stderr);
  assert.match(plain.stderr.split("\n")[0], /init records no project path without --allow; a later grant or a refused call can add it\.$/);
  const { history } = JSON.parse(readFileSync(join(q.project, "irontrellis-hook.json"), "utf8"));
  assert.ok(!readFileSync(history, "utf8").includes(q.project), "true: no record holds the path");
});

test("init prints the paragraph and never waits for an answer: standard input is not read, in every mode, with and without a terminal", { timeout: 120_000 }, async (t) => {
  for (const mode of [[], ["--json"], ["--verbose"]]) {
    for (const terminal of [false, true]) {
      let reads = 0;
      const p = place(t), r = await p.run(mode, () => {}, { stdin: new Readable({ read() { reads += 1; } }), terminal });
      assert.deepEqual([r.code, reads], [0, 0], mode + " terminal " + terminal + ": " + r.stderr);
    }
    // The command itself, its standard input a pipe that stays open and silent.
    const p = place(t);
    const child = spawn(process.execPath, [fileURLToPath(new URL("../bin/irontrellis-hook.mjs", import.meta.url)), "init", "--dir", p.project, ...mode], {
      cwd: p.root, stdio: ["pipe", "ignore", "pipe"], env: withTestCondition({ HOME: p.home, USERPROFILE: p.home, IRONTRELLIS_HOME: p.state, TMPDIR: p.root, TEMP: p.root, TMP: p.root,
        ...(process.platform === "win32" ? { SystemRoot: process.env.SystemRoot } : {}) }) });
    let stderr = "";
    child.stderr.setEncoding("utf8").on("data", (text) => { stderr += text; });
    const end = await new Promise((done) => {
      const timer = setTimeout(() => { child.kill("SIGKILL"); }, 30_000);
      child.on("close", (code, signal) => { clearTimeout(timer); done({ code, signal }); });
    });
    assert.deepEqual(end, { code: 0, signal: null }, mode + ": ended by itself: " + stderr);
    assert.ok(stderr.includes(STAYS), stderr);
  }
});

test("the paragraph stays one line and shows characters that could rewrite it", () => {
  const RLO = "\u202e", LS = "\u2028";
  const text = staysText({ owner: "o", controller: "c", agent: "a", role: "r", connector: "hooks:x", connectorNameFrom: "option", grantResource: "repo:/w/a\nb" + RLO + LS });
  assert.ok(text.endsWith('The grant adds the project path: "repo:/w/a\\nb\\u{202e}\\u{2028}".'), text);
  assert.doesNotMatch(text, /computer/, "a chosen name is not called the computer's");
});

test("--connector-name keeps the computer's name out of the history, and session, renewal and a second init find the connector", async (t) => {
  const p = place(t);
  const made = await p.run(["--connector-name", "desk-1", "--json"]);
  assert.equal(made.code, 0, made.stderr);
  const doc = JSON.parse(made.stdout), text = () => readFileSync(doc.history, "utf8");
  const clean = (when) => {
    assert.deepEqual(namesIn(doc.history).agents, ["claude-code", "hooks:desk-1"], when);
    assert.ok(!text().includes(COMPUTER), when + ": no hooks:<computer>");
    if (hostname().length >= 4) assert.ok(!text().toLowerCase().includes(hostname().toLowerCase()), when + ": nor the computer's name anywhere");
  };
  assert.equal(doc.staysInHistory.connector, "hooks:desk-1");
  assert.doesNotMatch(made.stderr, /computer's name/);
  clean("after init");
  const { config } = await p.make({ force: true, connectorName: "desk-1" });
  assert.equal(config.connector.agentId, "hooks:desk-1");
  const before = headOf(doc.history);
  assert.equal((await p.run(["--force", "--connector-name=desk-1"])).code, 0);
  assert.equal(headOf(doc.history), before, "the same name again adds nothing");
  const owner = openOwner(config, Date.now, "admin");
  try { await admitSession(owner, config, "s-1", Date.now()); } finally { owner.close?.(); }
  clean("after a session start");
  rmSync(connectorKeyFile(doc.history));
  const renew = ["init", "--renew-connector", "hooks:desk-1", "--history", doc.history, "--history-id", doc.publish.historyId];
  assert.equal(configurationProblem(parse(renew)), undefined, "the renewal command takes the name");
  assert.equal((await renewConnector({ agent: "hooks:desk-1", history: doc.history, historyId: doc.publish.historyId }, Date.now, () => {})).renewed, true);
  clean("after a renewal");
});

test("an agent that already has the connector's name: the connector stays another agent, and is found again", async (t) => {
  const p = place(t);
  const first = await p.make({ agentId: "hooks:desk-1", connectorName: "desk-1" });
  assert.equal(first.config.connector.agentId, "hooks:desk-1:connector");
  const head = headOf(first.history);
  // The refusal names the options to use, filled in: what it says is run as it stands, and adds nothing.
  const follow = async (more, options) => {
    const error = await p.make({ force: true, ...more }).then(() => assert.fail("not refused"), (e) => e);
    assert.ok(error.message.endsWith("nothing was added to the history: to keep it, run init again with " + options), error.message);
    const o = parse(["init", ...options.split(" ")]);
    assert.equal(configurationProblem(o), undefined);
    await p.make({ force: true, agentId: more.agentId, ...(str(o, "agent-id") === undefined ? {} : { agentId: str(o, "agent-id") }), connectorName: str(o, "connector-name") });
    assert.equal(headOf(first.history), head, options);
  };
  await follow({ agentId: "hooks:desk-1" }, "--connector-name=desk-1");
  // For another agent the same name alone would make hooks:desk-1: this connector stands only beside the agent hooks:desk-1.
  await follow({ agentId: "second", roleId: "role:second", connectorName: "desk-1" }, "--agent-id=hooks:desk-1 --connector-name=desk-1");
  const q = place(t), plain = await q.make({ connectorName: "desk-1" });
  await assert.rejects(q.make({ agentId: "hooks:desk-1", connectorName: "desk-1", force: true }), /to keep it, run init again with --connector-name=desk-1 and another --agent-id$/);
  // A record edited by hand to a name that no option gives.
  const key = connectorKeyFile(plain.history);
  writeFileSync(key, JSON.stringify({ ...JSON.parse(readFileSync(key, "utf8")), agentId: "my connector" }), { mode: 0o600 });
  await assert.rejects(q.make({ connectorName: "desk-1", force: true }), /is "my connector", not "hooks:desk-1"; nothing was added to the history: --connector-name cannot give that name, so have the owner review the connector$/);
});

test("init run again without the chosen name, or with another, is refused before the history gets a second name", async (t) => {
  const p = place(t);
  const { history } = await p.make({ connectorName: "desk-1" });
  const head = headOf(history), said = [];
  const refused = async (more, connector, what) => {
    await assert.rejects(p.make({ force: true, beforeHistoryWrite: (n) => said.push(n), ...more }), (error) => {
      assert.equal(error.message, "the connector of " + history + ' is "hooks:desk-1", not ' + JSON.stringify(connector) +
        "; nothing was added to the history: to keep it, run init again with --connector-name=desk-1", what);
      return true;
    }, what);
    assert.equal(headOf(history), head, what + ": the history is unchanged");
  };
  // Another agent too: ensureConnector's own refusal came only after that agent was in the history.
  await refused({ agentId: "second", roleId: "role:second" }, COMPUTER, "no name, another agent");
  await refused({ agentId: "second", roleId: "role:second", connectorName: "desk-2" }, "hooks:desk-2", "another name");
  // The key lost: the config that --force replaces still names the connector.
  rmSync(connectorKeyFile(history));
  await refused({}, COMPUTER, "no name, the key lost");
  assert.deepEqual(said, [], "a refused init announces nothing");
  assert.equal(existsSync(connectorKeyFile(history)), false);
});

test("--connector-name refuses an empty, reserved or unusable name, in the command and in the library, and writes nothing", async (t) => {
  const p = place(t);
  const problem = (value) => configurationProblem(parse(["init", "--connector-name=" + value]));
  for (const name of ["a", "desk-1", "build.host-2", "0", "a".repeat(64)]) assert.equal(problem(name), undefined, name);
  const RULE = "--connector-name needs 1 to 64 characters from a-z, 0-9, . and -", RESERVED = "reserved identifier prefix for --connector-name";
  for (const [name, reason, library = reason] of [["", "--connector-name needs a value", RULE], [" ", "--connector-name needs a value", RULE],
    ["grant-sha256:x", RESERVED], ["tenure-sha256:x", RESERVED], ["a".repeat(65), RULE], ["Desk", RULE], ["desk 1", RULE], ["desk_1", RULE],
    ["hooks:desk", RULE], ["desk:connector", RULE], ["desk/1", RULE], ["d\u00e9sk", RULE], ["desk\n", RULE]]) {
    assert.equal(problem(name), reason, JSON.stringify(name));
    await assert.rejects(p.make({ connectorName: name }), { message: library }, JSON.stringify(name));
  }
  assert.ok(configurationProblem(parse(["init", "--renew-connector", "hooks:desk-1", "--history", "/h", "--history-id", "0x" + "a".repeat(64), "--connector-name", "desk-1"])),
    "a renewal takes its connector from --renew-connector alone");
  assert.deepEqual([readdirSync(p.state), readdirSync(p.project)], [[], []], "nothing was written");
});
