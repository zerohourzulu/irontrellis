// What doctor could not look at, or what no longer holds, gets no OK line.
// Through the built CLI, as a client runs it. Build first (pnpm -r build).
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { createConnection, createServer } from "node:net";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { runBounded } from "./support/bounded-child.mjs";
import { SSH_AGENT, commandSignerScript, haveOpenSsh, localSocketPath, scratchDir, sshKeygen, startFakeAgent, startSshAgent } from "../../core/test/helpers/ssh-agent.mjs";
import { homeEnv } from "../../core/test/helpers/home-env.mjs";
import { startFakeWitness } from "../../core/test/helpers/fake-witness.mjs";

const core = await import("@ramex-labs/irontrellis");
const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
const AS_WIN32 = pathToFileURL(resolve(here, "support/as-win32.mjs")).href;
const WINDOWS = process.platform === "win32", isRoot = process.getuid?.() === 0;
const posixOnly = { skip: WINDOWS && "a POSIX socket file" };
const realAgent = { skip: WINDOWS || !haveOpenSsh ? "needs OpenSSH's ssh-agent on a socket file" : false };

const run = async (args, env, node = []) => {
  const r = await runBounded(process.execPath, [...node, BIN, ...args], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", VAULT_TOKEN: "", SSH_AUTH_SOCK: "", ...env } });
  return { ...r, value: r.stdout.startsWith("{") ? JSON.parse(r.stdout) : undefined };
};
const doctor = async (history, extra = [], env = {}, node = []) => {
  const r = await run(["doctor", history, "--json", ...extra], env, node);
  assert.ok(r.value?.findings, r.stdout + r.stderr);
  const lines = r.value.findings.map((f) => f.level + " " + f.code);
  return { ...r, lines: lines.join("\n"), find: (code) => r.value.findings.find((f) => f.code === code) };
};
/** A history whose owner key is a plain file, and an empty home: nothing in the environment but what a row sets. */
const place = async (t) => {
  const dir = realpathSync(scratchDir(t, "itnc-")), history = join(dir, "h.jsonl"), home = join(dir, "home"); // the folder as the commands print it
  mkdirSync(home);
  const made = await run(["init", "--history", history], homeEnv(home));
  assert.equal(made.code, 0, made.stdout + made.stderr);
  return { dir, history, home, asAgent: (env, node) => doctor(history, ["--as-agent"], { ...homeEnv(home), ...env }, node) };
};

// ---------------------------------------------------------------- the agent's environment

/** The agent was not heard: a WARN with the cause and a step that fits it, and never the all-clear line. */
const notChecked = (d, why, fix) => {
  assert.equal(d.find("NO_SIGNER_CREDENTIALS"), undefined, "no all-clear for an agent that was not heard:\n" + d.lines);
  const found = d.find("SSH_AUTH_SOCK_NOT_CHECKED");
  assert.equal(found?.level, "WARN", d.lines);
  assert.match(found.message, why);
  assert.match(found.message, /not known$/);
  assert.match(found.fix, fix);
  assert.doesNotMatch(found.fix, /--offline/, "this run was not offline");
};
/** A real ssh-agent whose process the row can stop or kill (startSshAgent keeps its own). */
const rawAgent = async (t, dir) => {
  const socket = join(dir, "raw.sock"), child = spawn(SSH_AGENT, ["-a", socket, "-D"], { stdio: "ignore" });
  const gone = new Promise((done) => child.once("exit", done));
  t.after(() => { child.kill("SIGKILL"); return gone; });
  const accepts = () => new Promise((done) => { const c = createConnection(socket); c.once("connect", () => { c.destroy(); done(true); }); c.once("error", () => done(false)); });
  for (const end = Date.now() + 5000; !(await accepts());) {
    assert.ok(Date.now() < end, "the ssh-agent listens within 5 s");
    await new Promise((done) => setTimeout(done, 20));
  }
  return { socket, child, gone };
};

test("doctor --as-agent: a real ssh-agent that was killed, one that is stopped, and a path with nothing at it are WARN SSH_AUTH_SOCK_NOT_CHECKED, never the OK that says no agent holds an owner key", realAgent, async (t) => {
  const { dir, asAgent } = await place(t);
  const { socket, child, gone } = await rawAgent(t, dir);
  assert.equal((await asAgent({ SSH_AUTH_SOCK: socket })).find("SSH_AGENT_NO_OWNER_KEY")?.level, "OK", "setup: while it runs, it answers");
  child.kill("SIGSTOP");
  notChecked(await asAgent({ SSH_AUTH_SOCK: socket }), /did not answer within 5 s/, /make that ssh-agent answer/);
  child.kill("SIGKILL");
  await gone;
  assert.ok(existsSync(socket), "setup: a killed ssh-agent leaves its socket file");
  notChecked(await asAgent({ SSH_AUTH_SOCK: socket }), /no ssh-agent accepts a connection \(ECONNREFUSED\)/, /make that ssh-agent answer/);
  notChecked(await asAgent({ SSH_AUTH_SOCK: join(dir, "none.sock") }), /nothing is at that path now \(ENOENT\); an ssh-agent started there later/, /start the ssh-agent that belongs there/);
});

test("doctor --as-agent: an agent that closes the connection, one that refuses the list, and a socket this user may not open are WARN SSH_AUTH_SOCK_NOT_CHECKED too", posixOnly, async (t) => {
  const { dir, asAgent } = await place(t);
  const serve = async (name, onData) => {
    const socket = localSocketPath(dir, name), server = createServer((c) => { c.on("error", () => {}); c.once("data", () => onData(c)); });
    await new Promise((done) => server.listen(socket, done));
    t.after(() => new Promise((done) => server.close(done)));
    return socket;
  };
  notChecked(await asAgent({ SSH_AUTH_SOCK: await serve("closes.sock", (c) => c.destroy()) }), /closed the connection without an answer/, /^start the agent without SSH_AUTH_SOCK; or, if it is this user's own/);
  const refuses = await serve("refuses.sock", (c) => c.write(Buffer.from([0, 0, 0, 1, 5])));
  notChecked(await asAgent({ SSH_AUTH_SOCK: refuses }), /refused to list its keys/, /make that ssh-agent answer/);
  if (isRoot) return t.diagnostic("root opens every socket: the closed one is not tried");
  chmodSync(refuses, 0o000);
  notChecked(await asAgent({ SSH_AUTH_SOCK: refuses }), /this user may not open the socket now \(EACCES\)/, /^start the agent without SSH_AUTH_SOCK: /);
});

test("doctor --as-agent with a normal ssh-agent, and with none, says word for word what it said before", realAgent, async (t) => {
  const { dir, history, asAgent } = await place(t);
  const agent = await startSshAgent(t, dir), other = sshKeygen(dir, "other");
  agent.add(other.file);
  const env = { SSH_AUTH_SOCK: agent.socket };
  assert.equal((await asAgent(env)).find("SSH_AGENT_NO_OWNER_KEY")?.message, `the ssh-agent at SSH_AUTH_SOCK (${agent.socket}) holds no owner or committed next key of this history (1 keys listed)`);
  const status = await run(["owner", "status", "--history", history, "--json"], env);
  const owner = await startFakeAgent(t, dir, { keys: [{ publicKey: Buffer.from(status.value.ownerKeys[0].credential.slice(2), "hex") }] }); // it only lists the key
  assert.equal((await asAgent({ SSH_AUTH_SOCK: owner.socket })).find("SSH_AGENT_HOLDS_OWNER_KEY")?.level, "FAIL");
  const none = await asAgent({});
  assert.equal(none.find("NO_SIGNER_CREDENTIALS")?.message, "no VAULT_TOKEN, no readable ~/.vault-token, no SSH_AUTH_SOCK with an owner key in this user's environment");
  assert.equal(none.find("SSH_AUTH_SOCK_NOT_CHECKED"), undefined, none.lines);
});

test("doctor --as-agent: a ~/.vault-token that cannot be examined is a WARN and no all-clear; one that is closed to this user stays an OK", posixOnly, async (t) => {
  const { home, asAgent } = await place(t), token = join(home, ".vault-token");
  symlinkSync(".vault-token", token); // a link to itself: the system gives no answer about the file (ELOOP)
  const d = await asAgent({});
  assert.equal(d.find("NO_SIGNER_CREDENTIALS"), undefined, d.lines);
  assert.equal(d.find("VAULT_TOKEN_FILE_NOT_CHECKED")?.level, "WARN", d.lines);
  assert.match(d.find("VAULT_TOKEN_FILE_NOT_CHECKED").message, /could not be examined \(ELOOP\)/);
  if (isRoot) return t.diagnostic("root reads every file: the closed one is not tried");
  const closed = join(home, "closed");
  mkdirSync(closed);
  writeFileSync(join(closed, ".vault-token"), "hvs.synthetic", { mode: 0o000 });
  const e = await asAgent({ HOME: closed });
  assert.equal(e.find("NO_SIGNER_CREDENTIALS")?.level, "OK", e.lines);
  assert.equal(e.find("VAULT_TOKEN_FILE_NOT_CHECKED"), undefined, e.lines);
});

// ---------------------------------------------------------------- the witness policy on Windows

test("doctor on Windows says of the witness policy that it is present and that its permissions were not checked; on POSIX the words stay", async (t) => {
  const { dir, history, home } = await place(t), policy = join(dir, "witness-policy.json");
  writeFileSync(policy, "{}\n", { mode: 0o644 });
  const env = { ...homeEnv(home), IRONTRELLIS_WITNESS_POLICY: policy };
  // On a POSIX host the process reports win32 (support/as-win32.mjs): the choice of words, not a Windows access list.
  const win = await doctor(history, ["--offline"], env, WINDOWS ? [] : ["--import", AS_WIN32]);
  assert.equal(win.find("WITNESS_POLICY")?.message, `IRONTRELLIS_WITNESS_POLICY ${policy} is present`);
  assert.equal(win.find("WITNESS_POLICY")?.level, "OK");
  assert.equal(win.find("WITNESS_POLICY_NOT_CHECKED")?.level, "WARN", win.lines);
  assert.match(win.find("WITNESS_POLICY_NOT_CHECKED").fix, /icacls .*only administrators may write/);
  if (WINDOWS) return;
  const posix = await doctor(history, ["--offline"], env);
  assert.equal(posix.find("WITNESS_POLICY")?.message, `IRONTRELLIS_WITNESS_POLICY ${policy} is present and not writable by group or others`);
  assert.equal(posix.find("WITNESS_POLICY_NOT_CHECKED"), undefined, posix.lines);
});

// ---------------------------------------------------------------- a witness that no longer knows the history

const witnessed = async (t, name) => {
  const { dir, home } = await place(t), history = join(dir, "w.jsonl"), env = homeEnv(home);
  const w = await startFakeWitness({ name });
  t.after(() => w.close());
  const cli = async (...args) => { const r = await run([...args, "--history", history], env); assert.equal(r.code, 0, r.stdout + r.stderr); };
  await cli("init", "--witness", w.url, "--verifier-key", w.verifierKey, "--mode", "sync");
  await cli("agent", "create", "bea");
  return { w, history, env };
};

test("doctor FAILs a bound witness that no longer knows the history or holds no head of it, and WARNs one that holds a lower head than before; no all-clear line beside it", async (t) => {
  const { w, history, env } = await witnessed(t, "nc-lost");
  const [[id, record]] = [...w.histories], latest = record.latest, at = latest.position;
  const lower = Math.max(...[...record.heads.keys()].filter((position) => position < at));
  // What a restored or emptied database of the witness answers, signed with the same key.
  const cases = [
    ["history unknown", () => w.histories.delete(id), "FAIL", "WITNESS_LOST_HISTORY", `does not know this history, although it held its head at position ${at}:`],
    ["no head", () => { w.histories.set(id, record); record.latest = undefined; }, "FAIL", "WITNESS_LOST_HISTORY", `knows this history but holds no head of it, although it held its head at position ${at}:`],
    ["a lower head", () => { record.latest = { position: lower, index: record.heads.get(lower).index }; }, "WARN", "WITNESS_HOLDS_LOWER_HEAD", `holds the head at position ${lower}, although it held the one at position ${at} before:`],
  ];
  const seen = [];
  for (const [what, arrange] of cases) {
    arrange();
    const d = await doctor(history, [], env), verify = await run(["verify", "--history", history], env);
    t.diagnostic(`${what}: doctor exit ${d.code}, verify exit ${verify.code}; ${d.value.findings.filter((f) => f.code.startsWith("WITNESS_") && f.code !== "WITNESS_POLICY_NOT_SET").map((f) => `${f.level} ${f.code} ${f.message}`).join(" | ")}`);
    seen.push(d);
  }
  for (const [i, [what, , level, code, words]] of cases.entries()) {
    const d = seen[i];
    assert.equal(d.find(code)?.level, level, what + "\n" + d.lines);
    assert.ok(d.find(code).message.includes(words), d.find(code).message);
    assert.equal(d.code, level === "FAIL" ? 1 : 0, what);
    assert.equal(d.find("WITNESS_BOUND"), undefined, what + ": no all-clear line beside it");
  }
});

test("doctor beside a witness that lost records says to keep the evidence first, and gives no advice to sync or to finish a key change; without the loss that advice stays", async (t) => {
  const { w, history, env } = await witnessed(t, "nc-evidence"), [[id, record]] = [...w.histories], latest = record.latest;
  w.down = true;
  const rotated = await run(["owner", "rotate-key", "--emergency", "--reason", "the witness is down", "--history", history], env);
  assert.equal(rotated.code, 0, rotated.stdout + rotated.stderr);
  w.down = false;
  const outstanding = ["ROTATION_INCOMPLETE", "UNWITNESSED_EVENTS"];
  const before = await doctor(history, [], env);
  for (const code of outstanding) assert.match(before.find(code)?.fix ?? "", /irontrellis witness sync/, before.lines);
  for (const [code, arrange] of [
    ["WITNESS_HOLDS_LOWER_HEAD", () => { const position = Math.max(...[...record.heads.keys()].filter((at) => at < latest.position)); record.latest = { position, index: record.heads.get(position).index }; }],
    ["WITNESS_LOST_HISTORY", () => w.histories.delete(id)],
  ]) {
    arrange();
    const d = await doctor(history, [], env);
    assert.match(d.find(code)?.fix ?? "", /^first keep the evidence: no witness sync and no key change yet; .* compare them with the witness operator/, d.lines);
    for (const other of outstanding) assert.equal(d.find(other)?.fix, `not now: see ${code} first (keep the evidence and compare with the witness operator)`, d.lines);
    assert.deepEqual(d.value.findings.filter((f) => f.area === "witness" && f.code !== code && /witness sync|rotate-key/.test(f.fix ?? "")), []);
  }
});

test("doctor on an older copy whose witness holds a later head says not to write from it, and no line of the same report advises a sync, a key change or another write", async (t) => {
  const { w, history, env } = await witnessed(t, "nc-older"), copy = scratchDir(t, "itnc-copy-");
  const cli = async (...args) => { const r = await run([...args, "--history", history], env); assert.equal(r.code, 0, r.stdout + r.stderr); };
  w.down = true;
  await cli("owner", "rotate-key", "--emergency", "--reason", "the witness is down");
  w.down = false;
  cpSync(resolve(history, ".."), copy, { recursive: true }); // it still has the key change to send
  const older = join(copy, "w.jsonl");
  cpSync(`${(await place(t)).history}.owner-next-key.json`, `${older}.owner-next-key.json`); // a next key that nobody committed
  const alone = await doctor(older, [], env), writing = ["ROTATION_INCOMPLETE", "NEXT_KEY_UNCOMMITTED"];
  assert.match(alone.find("ROTATION_INCOMPLETE")?.fix ?? "", /irontrellis witness sync/, alone.lines);
  assert.match(alone.find("NEXT_KEY_UNCOMMITTED")?.fix ?? "", /commit-next-key/, alone.lines);
  await cli("witness", "sync");
  await cli("agent", "create", "cora");
  const d = await doctor(older, [], env);
  assert.equal(d.code, 1, d.lines);
  assert.match(d.find("WITNESS_HOLDS_ANOTHER_HEAD")?.fix ?? "", /^do not write from this copy/, d.lines);
  t.diagnostic(writing.map((code) => `${code}: ${d.find(code)?.fix}`).join(" | "));
  for (const code of writing) assert.equal(d.find(code)?.fix, "not now: see WITNESS_HOLDS_ANOTHER_HEAD first (do not write from this copy)", d.lines);
});

test("doctor beside a witness with another head, or one that lost the history: no line of the report names a command that writes the history or its disposition log or sends to a witness; before that those lines do", async (t) => {
  const { w, history, env: plain } = await witnessed(t, "nc-write"), copy = scratchDir(t, "itnc-copy-"), policy = join(scratchDir(t, "itnc-policy-"), "minimum.json");
  writeFileSync(policy, JSON.stringify({ witnesses: [], quorum: 2 }), { mode: 0o600 }); // this history has one witness
  const env = { ...plain, IRONTRELLIS_WITNESS_POLICY: policy };
  const override = await run(["verify", "--allow-unpinned", "--reason", "row: an override that only the log holds", "--history", history], plain);
  assert.equal(override.code, 0, override.stdout + override.stderr);
  cpSync(resolve(history, ".."), copy, { recursive: true });
  const older = join(copy, "w.jsonl"), log = (of) => of + ".dispositions.jsonl";
  const writes = /irontrellis (?:--history \S+ )?(?:witness (?:add|remove|sync)|owner (?!status)|dispositions (?:record|repair)|agent|grant|revoke|repin|upgrade|migrate|init)\b|the next override|any owner write/;
  const naming = (d) => d.value.findings.filter((f) => writes.test(f.fix ?? "")).map((f) => f.code);
  const open = ["WITNESS_POLICY", "DISPOSITIONS_NOT_IMPORTED"], damaged = ["WITNESS_POLICY", "DISPOSITION_LOG_DAMAGED"];
  const look = async (file, codes, first) => {
    const d = await doctor(file, [], env);
    if (first === undefined) { for (const code of codes) assert.ok(naming(d).includes(code), code + "\n" + JSON.stringify(d.value.findings, null, 1)); return; }
    assert.equal(d.find(first[0])?.level, "FAIL", d.lines);
    for (const code of codes) assert.deepEqual([...new Set(d.value.findings.filter((f) => f.code === code && f.level !== "OK").map((f) => f.fix))], [`not now: see ${first[0]} first (${first[1]})`], code + "\n" + d.lines);
    assert.deepEqual(naming(d), [], first[0]);
  };
  await look(older, open);
  const more = await run(["agent", "create", "cora", "--history", history], plain);
  assert.equal(more.code, 0, more.stdout + more.stderr);
  const another = ["WITNESS_HOLDS_ANOTHER_HEAD", "do not write from this copy"], lost = ["WITNESS_LOST_HISTORY", "keep the evidence and compare with the witness operator"];
  await look(older, open, another);
  for (const file of [older, history]) writeFileSync(log(file), readFileSync(log(file), "utf8") + '{"half a line');
  await look(older, damaged, another);
  await look(history, damaged);
  w.histories.clear();
  await look(history, damaged, lost);
});

test("doctor with another witness at the bound URL says to check that first, and gives no advice to sync or to change a key; before that the advice stands", async (t) => {
  const { w, history, env } = await witnessed(t, "nc-mismatch"), outstanding = ["ROTATION_INCOMPLETE", "UNWITNESSED_EVENTS"];
  w.down = true;
  const rotated = await run(["owner", "rotate-key", "--emergency", "--reason", "the witness is down", "--history", history], env);
  assert.equal(rotated.code, 0, rotated.stdout + rotated.stderr);
  w.down = false;
  const before = await doctor(history, [], env);
  for (const code of outstanding) assert.match(before.find(code)?.fix ?? "", /irontrellis witness sync/, before.lines);
  const port = Number(new URL(w.url).port);
  await w.close();
  const other = createHttpServer((_request, response) => { response.writeHead(200, { "content-type": "application/json" }); response.end(JSON.stringify({ version: "irontrellis-witness/1", origin: "other", verifierKey: "other+00000000+AAAA" })); });
  await new Promise((done) => other.listen(port, "127.0.0.1", done));
  t.after(() => new Promise((done) => other.close(done)));
  const d = await doctor(history, [], env);
  assert.equal(d.find("WITNESS_KEY_MISMATCH")?.level, "FAIL", d.lines);
  for (const code of outstanding) assert.equal(d.find(code)?.fix, "not now: see WITNESS_KEY_MISMATCH first (check the witness with its operator before writing)", d.lines);
});

test("doctor with one witness that lost the history and another one that holds another head: the advice not to write from this copy wins", async (t) => {
  const { w, history, env } = await witnessed(t, "nc-first"), second = await startFakeWitness({ name: "nc-second" }), copy = scratchDir(t, "itnc-copy-");
  t.after(() => second.close());
  const cli = async (...args) => { const r = await run([...args, "--history", history], env); assert.equal(r.code, 0, r.stdout + r.stderr); };
  await cli("witness", "add", second.url, "--verifier-key", second.verifierKey, "--mode", "sync");
  w.down = second.down = true;
  await cli("owner", "rotate-key", "--emergency", "--reason", "the witnesses are down");
  w.down = second.down = false;
  cpSync(resolve(history, ".."), copy, { recursive: true }); // it still has the key change to send
  const older = join(copy, "w.jsonl"), alone = await doctor(older, [], env);
  assert.match(alone.find("ROTATION_INCOMPLETE")?.fix ?? "", /irontrellis witness sync/, alone.lines);
  await cli("witness", "sync");
  await cli("agent", "create", "cora");
  // The witness that doctor asks first loses the history, so that its finding stands before the one about another head.
  const asked = alone.value.findings.find((f) => f.code === "WITNESS_REACHABLE").message;
  (asked.startsWith(w.url + " ") ? w : second).histories.clear();
  const d = await doctor(older, [], env), codes = d.value.findings.map((f) => f.code);
  assert.ok(codes.includes("WITNESS_LOST_HISTORY") && codes.indexOf("WITNESS_LOST_HISTORY") < codes.indexOf("WITNESS_HOLDS_ANOTHER_HEAD"), d.lines);
  assert.equal(d.find("ROTATION_INCOMPLETE")?.fix, "not now: see WITNESS_HOLDS_ANOTHER_HEAD first (do not write from this copy)", d.lines);
});

test("doctor's WITNESS_BOUND names each witness with the position it gave just now, and WITNESS_REACHABLE says that it was only read; with --offline it says that the side file is the source", async (t) => {
  const { w, history, env } = await witnessed(t, "nc-bound"), at = [...w.histories.values()][0].latest.position;
  const bound = async (...extra) => (await doctor(history, extra, env)).find("WITNESS_BOUND")?.message;
  assert.equal(await bound(), `1 bound witness(es), quorum 1, mode sync; head held just now: ${w.url} position ${at}`);
  assert.match((await doctor(history, [], env)).find("WITNESS_REACHABLE")?.message, /can be read: .* Whether it takes new statements was not tried$/);
  assert.equal(await bound("--offline"), `1 bound witness(es), quorum 1, mode sync; witnessed up to position ${at} by the side file`);
  w.down = true;
  assert.match((await doctor(history, [], env)).find("WITNESS_UNREACHABLE")?.message, /can stay unconfirmed; readers that must ask the witnesses first \(requireOnOpen\) fail when their last answers are too old and too few other witnesses answer$/);
});

// ---------------------------------------------------------------- Claude Code's switch for every hook

test("doctor WARNs HOOKS_DISABLED and names the file when a Claude Code settings file switches every hook off; the last file that sets the switch counts", async (t) => {
  const { dir, history, home } = await place(t), project = join(dir, "project"), claude = join(project, ".claude");
  mkdirSync(claude, { recursive: true });
  mkdirSync(join(home, ".claude"));
  writeFileSync(join(project, "irontrellis-hook.json"), JSON.stringify({ version: "irontrellis-hook-config/1", history }));
  const entry = { hooks: { PreToolUse: [{ hooks: [{ type: "command", command: "irontrellis-hook claude-code PreToolUse" }] }] } };
  const user = join(home, ".claude", "settings.json"), local = join(claude, "settings.local.json");
  writeFileSync(join(claude, "settings.json"), JSON.stringify(entry));
  const look = () => doctor(history, ["--offline", "--hook-config", join(project, "irontrellis-hook.json")], { ...homeEnv(home), CLAUDE_CONFIG_DIR: "" });
  assert.equal((await look()).find("HOOKS_DISABLED"), undefined, "no switch set");
  for (const file of [user, local]) {
    writeFileSync(file, JSON.stringify({ disableAllHooks: true }));
    const d = await look();
    assert.equal(d.find("HOOKS_DISABLED")?.level, "WARN", d.lines);
    assert.ok(d.find("HOOKS_DISABLED").message.startsWith(`${file} sets "disableAllHooks": true: Claude Code runs no hooks`), d.find("HOOKS_DISABLED").message);
  }
  writeFileSync(local, JSON.stringify({ disableAllHooks: false }));
  assert.equal((await look()).find("HOOKS_DISABLED"), undefined, "the project's own file turns them back on");
  writeFileSync(join(claude, "settings.json"), "{}");
  writeFileSync(local, JSON.stringify({ disableAllHooks: true }));
  assert.equal((await look()).find("HOOKS_DISABLED"), undefined, "no IronTrellis entry for Claude Code: HOOKS_NOT_INSTALLED says it");
});

// ---------------------------------------------------------------- the agent's account and a history it may not read

test("doctor --as-agent on a history that this account may not read says first that this is right beside a gateway in an account of its own; without --as-agent the words stay", { skip: isRoot || WINDOWS ? "file modes do not stop root or Windows" : false }, async (t) => {
  const { dir, history, home } = await place(t), env = homeEnv(home);
  const right = /^with the gateway in an account of its own this is right: the agent's account needs no access to this history, change nothing\. Only a hook that uses this history needs read access: the hooks run as the agent's OS user/;
  const closed = async (path) => {
    chmodSync(path, 0o000);
    try {
      const asAgent = await doctor(history, ["--as-agent", "--offline"], env), owner = await doctor(history, ["--offline"], env);
      for (const d of [asAgent, owner]) { assert.equal(d.find("HISTORY_UNREADABLE")?.level, "FAIL", d.lines); assert.equal(d.code, 1); }
      assert.match(asAgent.find("HISTORY_UNREADABLE").fix, right);
      assert.match(owner.find("HISTORY_UNREADABLE").fix, /^the hooks run as the agent's OS user/);
    } finally { chmodSync(path, path === dir ? 0o700 : 0o600); }
  };
  await closed(history); // the file
  await closed(dir); // its folder
});

// ---------------------------------------------------------------- the protect list of hooks that do not run

test("doctor's HOOKS_PROTECT_COVERS claims no protection by hooks that are not installed or switched off, and is absent when the hooks cannot load", async (t) => {
  const { dir, history, home } = await place(t), project = join(dir, "project"), claude = join(project, ".claude"), config = join(project, "irontrellis-hook.json");
  mkdirSync(claude, { recursive: true });
  writeFileSync(config, JSON.stringify({ version: "irontrellis-hook-config/1", history }));
  const env = { ...homeEnv(home), CLAUDE_CONFIG_DIR: "" }, args = ["--offline", "--hook-config", config];
  const covers = async () => (await doctor(history, args, env)).find("HOOKS_PROTECT_COVERS");
  assert.match((await covers()).message, /^where a hook is installed and runs, its protect list covers the history/);
  const hooks = { PreToolUse: [{ hooks: [{ type: "command", command: "irontrellis-hook claude-code PreToolUse" }] }] };
  writeFileSync(join(claude, "settings.json"), JSON.stringify({ hooks }));
  assert.match((await covers()).message, /^the hooks' protect list covers the history/);
  writeFileSync(join(claude, "settings.json"), JSON.stringify({ hooks, disableAllHooks: true }));
  assert.match((await covers()).message, /^where a hook is installed and runs, its/);
  // An installation whose Hooks package has no program folder (as in doctor-earlier-entries.test.mjs).
  const source = resolve(here, ".."), modules = join(dir, "node_modules"), cli = join(modules, "irontrellis"), scope = join(modules, "@ramex-labs"), broken = join(scope, "irontrellis-hooks");
  mkdirSync(broken, { recursive: true });
  for (const name of ["bin", "dist", "package.json", "known-issues.json"]) cpSync(join(source, name), join(cli, name), { recursive: true });
  symlinkSync(realpathSync(join(source, "node_modules", "@ramex-labs", "irontrellis")), join(scope, "irontrellis"), WINDOWS ? "junction" : "dir");
  writeFileSync(join(broken, "package.json"), JSON.stringify({ name: "@ramex-labs/irontrellis-hooks", version: JSON.parse(readFileSync(join(source, "package.json"), "utf8")).version }));
  const r = await runBounded(process.execPath, [join(cli, "bin", "irontrellis.mjs"), "doctor", history, "--json", ...args], { env: { ...process.env, ...env, NODE_OPTIONS: "", VAULT_TOKEN: "", SSH_AUTH_SOCK: "" } });
  const codes = JSON.parse(r.stdout).findings.map((f) => f.code);
  assert.ok(codes.includes("HOOKS_LOAD_FAILED"), codes.join(" "));
  assert.equal(codes.includes("HOOKS_PROTECT_COVERS"), false, codes.join(" "));
});

// ---------------------------------------------------------------- a history file named through a link

test("through a link to the history file doctor finds what it finds by the file's own name: keys, their modes, secrets, waiting refusals; the same exit code", async (t) => {
  const { dir, history, home } = await place(t), env = homeEnv(home), folder = join(dir, "links"), link = join(folder, "h.jsonl");
  mkdirSync(folder, { mode: 0o700 });
  try { symlinkSync(history, link, "file"); } catch (error) {
    if (WINDOWS && error.code === "EPERM") return t.skip("this Windows account may not make a link to a file (EPERM)");
    throw error;
  }
  // The operator records are one store for all test files that run now: its size can grow between the two answers.
  const sized = (findings) => findings.map((f) => ({ ...f, message: f.message.replace(/, \d+ bytes\. They are advisory/, ", N bytes. They are advisory") }));
  const same = async (expected, args = ["--offline"]) => {
    const own = await doctor(history, args, env), through = await doctor(link, args, env);
    for (const line of expected) assert.ok(own.lines.split("\n").includes(line), "premise, by its own name: " + line + "\n" + own.lines);
    assert.deepEqual([through.lines, through.code, through.value.history], [own.lines, own.code, history]);
    assert.deepEqual(sized(through.value.findings), sized(own.value.findings));
  };
  await same(["WARN NEXT_KEY_ON_HOST", "WARN KEY_MATERIAL_READABLE"]);
  // Judged as the agent's user, the link's folder is one line more: this user can write it (the row below).
  const own = await doctor(history, ["--offline", "--as-agent"], env), agent = await doctor(link, ["--offline", "--as-agent"], env);
  assert.ok(own.lines.includes("FAIL KEY_MATERIAL_READABLE"), own.lines);
  if (!isRoot) assert.deepEqual([agent.code, sized(agent.value.findings.filter((f) => !f.message.includes(link)))], [own.code, sized(own.value.findings)]);
  writeFileSync(history + ".refusals.spool", JSON.stringify({ version: "irontrellis-refusal-spool/1" }) + "\n", { mode: 0o600 });
  await same(["WARN REFUSALS_SPOOLED"]);
  if (!WINDOWS) {
    writeFileSync(history + ".connector.json", JSON.stringify({ privateKey: "0x00" }), { mode: 0o644 });
    chmodSync(history + ".connector.json", 0o644);
    const session = join(history + ".sessions", "a".repeat(64) + ".json");
    mkdirSync(history + ".sessions", { mode: 0o700 });
    writeFileSync(session, JSON.stringify({ privateKey: "0x00" }), { mode: 0o644 });
    chmodSync(session, 0o644);
    await same(["WARN SECRET_FILE_MODE"]);
    const { message } = (await doctor(link, ["--offline"], env)).find("SECRET_FILE_MODE");
    assert.ok(message.includes(session) && message.includes(history + ".connector.json"), message);
    for (const file of [history + ".owner-key.json", history + ".owner-next-key.json"]) {
      chmodSync(file, 0o644);
      await same(["FAIL KEY_FILE_MODE"]);
      chmodSync(file, 0o600);
    }
  }
  assert.ok((await run(["doctor", link, "--offline"], env)).stdout.includes("DOCTOR  " + history + " · as "), "the report names the file that was looked at");
  // Nothing to look beside: the path as it was given, and the answer as before.
  const none = join(folder, "none.jsonl"), dangling = join(folder, "dangling.jsonl");
  symlinkSync(join(dir, "gone.jsonl"), dangling, "file");
  for (const path of [none, dangling]) {
    const d = await doctor(path, ["--offline"], env);
    assert.deepEqual([d.code, d.value.history, d.find("HISTORY_NOT_FOUND")?.message], [1, path, "no history at " + path], d.lines);
  }
  const asFile = await doctor(folder, ["--offline"], env);
  assert.deepEqual([asFile.code, asFile.value.history, asFile.find("HISTORY_UNREADABLE")?.level], [1, folder, "FAIL"], asFile.lines);
});

/** The folders that a finding of this code names, by the start of its message. */
const named = (d, code) => d.value.findings.filter((f) => f.code === code).map((f) => f.level + " " + f.message);

test("who can write the folder of a link to the history can point the name at another history: doctor names that folder too, for each link on the way", { skip: WINDOWS ? "file modes prove nothing on Windows" : false }, async (t) => {
  const { dir, history, home } = await place(t), env = homeEnv(home), out = realpathSync(scratchDir(t, "itnl-"));
  const [first, second] = ["a", "b"].map((name) => join(out, name)), link = join(first, "h.jsonl"), next = join(second, "next.jsonl");
  for (const folder of [first, second]) mkdirSync(folder, { mode: 0o700 });
  symlinkSync(next, link, "file"); symlinkSync(history, next, "file");
  const sentence = (at) => `the folder of the link ${at}: it can point that name at another history`;
  // The agent's user cannot write the history's own folder, only those of the links.
  if (!isRoot) {
    chmodSync(dir, 0o500);
    try {
      const agent = await doctor(link, ["--offline", "--as-agent"], env);
      assert.equal(agent.code, 1);
      assert.deepEqual(named(agent, "HISTORY_DIR_WRITABLE"), [`FAIL this user can write ${first}, ${sentence(link)}`, `FAIL this user can write ${second}, ${sentence(next)}`]);
      chmodSync(second, 0o500);
      assert.deepEqual(named(await doctor(link, ["--offline", "--as-agent"], env), "HISTORY_DIR_WRITABLE"), [`FAIL this user can write ${first}, ${sentence(link)}`]);
      chmodSync(first, 0o500); chmodSync(second, 0o700);
      assert.deepEqual(named(await doctor(link, ["--offline", "--as-agent"], env), "HISTORY_DIR_WRITABLE"), [`FAIL this user can write ${second}, ${sentence(next)}`]);
      chmodSync(second, 0o500);
      // Only the real file's folder, as by its own name.
      chmodSync(first, 0o500); chmodSync(dir, 0o700);
      const real = named(await doctor(link, ["--offline", "--as-agent"], env), "HISTORY_DIR_WRITABLE");
      assert.ok(real.length === 1 && real[0].startsWith(`FAIL this user can write ${dir}: `), real.join("\n"));
    } finally { for (const folder of [dir, first, second]) chmodSync(folder, 0o700); }
  }
  // The owner's own run: a folder that others can write.
  chmodSync(first, 0o777);
  const loose = named(await doctor(link, ["--offline"], env), "HISTORY_DIR_LOOSE");
  assert.equal(loose.length, 1, loose.join("\n"));
  assert.ok(loose[0].startsWith(`WARN ${first} is writable by group or others (mode 0777)`) && loose[0].endsWith(`they can point the link ${link} at another history`), loose[0]);
  chmodSync(first, 0o700);
  assert.deepEqual(named(await doctor(link, ["--offline"], env), "HISTORY_DIR_LOOSE"), []);
  // A hook whose configuration names the link keeps its keys beside the link.
  writeFileSync(link + ".connector.json", JSON.stringify({ privateKey: "0x00" }), { mode: 0o600 });
  chmodSync(link + ".connector.json", 0o644);
  const secret = named(await doctor(link, ["--offline"], env), "SECRET_FILE_MODE");
  assert.ok(secret.length === 1 && secret[0].includes(link + ".connector.json"), secret.join("\n"));
});

test("a history that goes away while doctor follows its link is reported as one that is not there", async (t) => {
  const { dir, history, home } = await place(t), link = join(dir, "link.jsonl"), preload = join(dir, "gone.mjs");
  try { symlinkSync(history, link, "file"); } catch (error) {
    if (WINDOWS && error.code === "EPERM") return t.skip("this Windows account may not make a link to a file (EPERM)");
    throw error;
  }
  writeFileSync(preload, `import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
const real = fs.realpathSync;
fs.realpathSync = Object.assign((path, ...rest) => { if (path === ${JSON.stringify(link)}) fs.rmSync(${JSON.stringify(history)}, { force: true }); return real(path, ...rest); }, real);
syncBuiltinESMExports();
`);
  const d = await doctor(link, ["--offline"], homeEnv(home), ["--import", pathToFileURL(preload).href]);
  assert.equal(existsSync(history), false, "premise: the file went away on the way");
  assert.deepEqual([d.code, d.find("HISTORY_NOT_FOUND")?.message], [1, "no history at " + link], d.lines);
});

// ---------------------------------------------------------------- a key file that is here and refused

test("a next key or a retired key whose file is here but refused (mode 0644, as after a plain copy) is named with the step by owner status and doctor, never as off this host", { skip: WINDOWS ? "file modes prove nothing on Windows" : false }, async (t) => {
  const { dir, history, home } = await place(t), env = homeEnv(home), next = `${history}.owner-next-key.json`;
  const status = async () => { const r = await run(["owner", "status", "--history", history, "--json"], env); assert.equal(r.code, 0, r.stdout + r.stderr); return r.value; };
  const refused = (entry, path) => {
    assert.deepEqual([entry.level, entry.holder, entry.path], ["WARN", "unreadable", path]);
    assert.ok(entry.message.startsWith(`${path} is on this host, but it was refused: `) && entry.message.includes(`chmod 600 ${path}`), entry.message);
  };
  chmodSync(next, 0o644);
  const seen = await status();
  assert.equal(seen.nextKeyOnHost, true);
  assert.equal(seen.custody.find((c) => c.role === "next").code, "NEXT_KEY_UNREADABLE");
  refused(seen.custody.find((c) => c.role === "next"), next);
  assert.match((await run(["owner", "status", "--history", history], env)).stdout, /OWNER KEYS {2}a next-key file is on this host and was refused\n/);
  const d = await doctor(history, ["--offline"], env);
  assert.equal(d.find("NEXT_KEY_OFF_HOST"), undefined, d.lines);
  assert.equal(d.value.findings.filter((f) => f.code === "NEXT_KEY_UNREADABLE").length, 1, d.lines);
  if (!isRoot) { // as the agent's account, which cannot open the file, there is nothing to repair and nothing to call off this host
    chmodSync(next, 0o000);
    const agent = await doctor(history, ["--offline", "--as-agent"], env);
    assert.deepEqual([agent.find("NEXT_KEY_OFF_HOST"), agent.find("NEXT_KEY_UNREADABLE")], [undefined, undefined], agent.lines);
    assert.equal(agent.find("KEY_FILES_NOT_READABLE")?.level, "OK", agent.lines);
  }
  chmodSync(next, 0o600);
  assert.equal((await status()).custody.find((c) => c.role === "next").code, "NEXT_KEY_ON_HOST");
  const rotated = await run(["owner", "rotate-key", "--history", history], env);
  assert.equal(rotated.code, 0, rotated.stdout + rotated.stderr);
  const retired = (await status()).custody.find((c) => c.code === "RETIRED_KEY_FILE").path;
  assert.ok(readdirSync(dir).some((name) => join(dir, name) === retired), retired);
  chmodSync(retired, 0o644);
  const after = (await status()).custody.find((c) => c.role === "retired");
  assert.equal(after?.code, "RETIRED_KEY_UNREADABLE");
  refused(after, retired);
  assert.equal((await doctor(history, ["--offline"], env)).find("RETIRED_KEY_UNREADABLE")?.level, "WARN");
});

// ---------------------------------------------------------------- what was not looked at is no OK

test("doctor counts what it did not look at as no OK: a command signer is NOT_CHECKED in every run and in no count, --offline makes the signer and the witness a WARN; the exit status stays 0", { skip: WINDOWS ? "runs a #! script as the signer program" : false }, async (t) => {
  const { dir, home } = await place(t), env = homeEnv(home), history = join(dir, "c.jsonl"), pair = core.generateKeyPair("ed25519", "owner:1");
  const w = await startFakeWitness({ name: "nc-level" });
  t.after(() => w.close());
  const ref = join(dir, "owner.ref.json"), program = commandSignerScript(dir, pair.privateKey, "ok");
  for (const args of [
    ["signer", "ref", "--out", ref, "--signer", "command", "--signer-command", JSON.stringify([process.execPath, program]), "--key-id", "owner:1", "--public-key", pair.credential],
    ["init", "--history", history, "--owner-key-ref", ref, "--witness", w.url, "--verifier-key", w.verifierKey, "--mode", "sync"],
  ]) { const r = await run(args, env); assert.equal(r.code, 0, args[0] + ": " + r.stdout + r.stderr); }
  const plain = await doctor(history, [], env), offline = await doctor(history, ["--offline"], env);
  assert.equal(plain.find("SIGNER_NOT_CHECKED")?.level, "NOT_CHECKED", plain.lines);
  assert.equal(plain.find("SIGNER_NOT_CHECKED").fix, "irontrellis signer test --key current runs it once");
  assert.deepEqual([offline.find("SIGNER_NOT_CHECKED"), offline.find("WITNESS_NOT_CHECKED")].map((f) => [f?.level, f?.fix]), [["WARN", "run without --offline"], ["WARN", "run without --offline"]]);
  for (const d of [plain, offline]) {
    const { ok, warn, fail } = d.value.summary, silent = d.value.findings.filter((f) => f.level === "NOT_CHECKED").length;
    assert.deepEqual([d.code, fail, ok + warn + silent], [0, 0, d.value.findings.length], d.lines);
  }
  assert.match((await run(["doctor", history], env)).stdout, /\n {2}NOT CHECKED {2}SIGNER_NOT_CHECKED {2}current key owner:1 /);
  const note = await run(["doctor", history, "--offline", "--support", "--phase", "tool", "--refusal", "UNKNOWN"], env);
  assert.deepEqual(JSON.parse(note.stdout).doctor.summary, offline.value.summary, note.stderr);
});
