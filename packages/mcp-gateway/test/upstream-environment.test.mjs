// What an upstream server gets beside the standard environment: only the variables gateway.json names, only for the server that
// names them, and their values stay out of every file, line and reply of the gateway. Build first (pnpm -r build).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { inspect } from "node:util";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/client/stdio";
import { createDemoCase } from "../dist/demo.js";
import * as upstream from "../dist/upstream.js";
import { homeEnv } from "./support/home-env.mjs";
import { tracked } from "./support/tmp.mjs";

const CLI = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const HOME = tracked(mkdtempSync(join(tmpdir(), "it-envhome-")));
const VALUE = "synthetic-value-7f3a91c2", OTHER = "synthetic-other-5d20be44", digest = (text) => createHash("sha256").update(text).digest("hex");
const base = () => ({ ...getDefaultEnvironment(), ...homeEnv(HOME) });

/** Starts the demo server with the digests of the named variables written beside it: the values themselves are never written. */
const WRAPPER = `import { writeFileSync } from "node:fs"; import { createHash } from "node:crypto"; import { pathToFileURL } from "node:url";
const [server, directory, kind] = process.argv.slice(2), seen = {};
for (const name of ["NOTES_TOKEN", "NOTES_CHANNELS", "UNNAMED_TOKEN"]) seen[name] = process.env[name] === undefined ? null : createHash("sha256").update(process.env[name]).digest("hex");
writeFileSync(directory + "/" + kind + ".seen.json", JSON.stringify(seen)); process.argv = [process.argv[0], server, directory, kind]; await import(pathToFileURL(server).href);`;
async function demo(t, named = {}, options = { mode: "per-call", recordCalls: true }) {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-env-")));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const made = await createDemoCase(join(root, "case"), options), config = JSON.parse(readFileSync(made.configFile, "utf8")), wrapper = join(root, "server.mjs");
  writeFileSync(wrapper, WRAPPER);
  config.upstreams = config.upstreams.map((u) => ({ ...u, args: [wrapper, ...u.args], ...(named[u.id] ?? {}) }));
  writeFileSync(made.configFile, JSON.stringify(config) + "\n", { mode: 0o600 });
  return { root, directory: join(root, "case"), configFile: made.configFile, seen: (id) => JSON.parse(readFileSync(join(root, "case", id + ".seen.json"), "utf8")) };
}
async function connect(t, file, env) {
  const client = new Client({ name: "test-host", version: "1" }), transport = new StdioClientTransport({ command: process.execPath, args: [CLI, "--config", file], stderr: "pipe", env: { ...base(), ...env } });
  let stderr = "";
  transport.stderr.on("data", (chunk) => { stderr += chunk; });
  await client.connect(transport);
  t.after(() => client.close().catch(() => {}));
  return { client, stderr: () => stderr };
}
const start = (file, env) => spawnSync(process.execPath, [CLI, "--config", file], { encoding: "utf8", timeout: 30_000, input: "", env: { ...base(), ...env } });
const files = (directory) => readdirSync(directory, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => join(e.parentPath, e.name));

test("a server gets the variables it names and no other; another server of the same gateway gets none; no value is kept or shown", async (t) => {
  const f = await demo(t, { documents: { env: ["NOTES_TOKEN"], envReviewed: ["NOTES_CHANNELS"] } });
  const c = await connect(t, f.configFile, { NOTES_TOKEN: VALUE, NOTES_CHANNELS: OTHER, UNNAMED_TOKEN: "synthetic-unnamed-3b9e" });
  const replies = [await c.client.listTools(), await c.client.callTool({ name: "read_incident", arguments: { document: "incident" } }), await c.client.callTool({ name: "create_incident_ticket", arguments: { title: "Synthetic" } }),
    await c.client.callTool({ name: "read_incident", arguments: { document: "elsewhere" } })];
  await c.client.close();
  assert.deepEqual(f.seen("documents"), { NOTES_TOKEN: digest(VALUE), NOTES_CHANNELS: digest(OTHER), UNNAMED_TOKEN: null });
  assert.deepEqual(f.seen("tickets"), { NOTES_TOKEN: null, NOTES_CHANNELS: null, UNNAMED_TOKEN: null });
  const kept = files(f.directory).map((path) => [path, readFileSync(path, "utf8")]);
  assert.ok(kept.some(([path, text]) => path !== f.configFile && text.includes("NOTES_TOKEN")), "the name is recorded with the call, as the server's arguments are");
  for (const value of [VALUE, OTHER]) {
    for (const [path, text] of kept) assert.ok(!text.includes(value), "the value is in " + path);
    assert.ok(!JSON.stringify(replies).includes(value) && !c.stderr().includes(value), "the value is in a reply or on stderr");
  }
});

test("a variable that is missing or empty refuses the start, by name, before anything is served", async (t) => {
  const f = await demo(t, { documents: { env: ["NOTES_TOKEN", "NOTES_KEY"] } });
  for (const env of [{ NOTES_KEY: VALUE }, { NOTES_KEY: VALUE, NOTES_TOKEN: "" }]) {
    const r = start(f.configFile, env), line = JSON.parse(r.stderr);
    assert.equal(r.status, 2); assert.equal(r.stdout, ""); assert.match(r.stderr, /"status":"REFUSED"/); assert.equal(line.code, "INVALID_INPUT");
    assert.match(line.detail, /the server "documents" needs the environment variable NOTES_TOKEN, and it is not set where the gateway was started/);
    assert.ok(!r.stderr.includes(VALUE));
  }
  assert.equal(start(f.configFile, { NOTES_KEY: VALUE, NOTES_TOKEN: OTHER }).status, 0, "contrast: with both set the gateway starts");
});

test("a name that can steer how a program loads is always refused; an unknown one is taken only in envReviewed; a refused entry is not repeated", () => {
  const entry = (more) => upstream.captureUpstream({ id: "notes", command: process.execPath, args: [], ...more });
  const refused = (more) => { try { entry(more); } catch (e) { return e; } return assert.fail("taken: " + JSON.stringify(more)); };
  for (const name of ["NODE_OPTIONS", "NODE_AUTH_TOKEN", "NPM_CONFIG_KEY", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PYTHONPATH", "PYTHONHOME", "PIP_INDEX_URL", "RUBYOPT", "RUBYLIB", "PERL5LIB", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS",
    "DOTNET_STARTUP_HOOKS", "DOTNET_RUNTIME_ID", "CORECLR_PROFILER", "GIT_SSH_COMMAND", "BASH_ENV", "ENV", "OPENSSL_CONF", "IRONTRELLIS_KEY", "CLASSPATH", "PATH", "HOME", "TOOL_OPTIONS", "MY_PRELOAD", "KEY_PATH", "HTTPS_PROXY", "NO_PROXY",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE", "EXTRA_CA_CERTS", "SSLKEYLOGFILE",
    "R_PROFILE_USER", "R_ENVIRON_USER", "R_LIBS_USER", "TS_NODE_PROJECT", "JULIA_PROJECT", "ZDOTDIR", "PHPRC", "LUA_INIT", "ERL_FLAGS", "MAVEN_OPTS", "GRADLE_OPTS", "LESSOPEN", "ELECTRON_RUN_AS_NODE", "RUSTC_WRAPPER"]) {
    for (const field of ["env", "envReviewed"]) { const e = refused({ [field]: [name] }); assert.equal(e.code, "INVALID_INPUT", name); assert.match(e.detail, /entry 1 of "env(Reviewed)?" names a variable that can decide/, name); }
  }
  for (const name of ["ALLOWED_DIRECTORIES", "AWS_PROFILE", "SLACK_CHANNELS", "DEBUG", "DOCKER_HOST", "CONTAINER_HOST", "KUBECONFIG", "BROWSER", "AWS_ENDPOINT_URL"]) {
    const e = refused({ env: [name] }); assert.match(e.detail, /which code the approved program loads/, name); assert.match(e.detail, /"envReviewed"/, name); assert.ok(!e.detail.includes(name));
    assert.deepEqual(entry({ envReviewed: [name] }).envReviewed, [name]);
  }
  for (const text of ["NOTES_TOKEN=" + VALUE, VALUE, "notes_token", "", 5, null]) for (const field of ["env", "envReviewed"]) {
    const e = refused({ [field]: ["NOTES_ID", text] }); assert.match(e.detail, /entry 2 of .* is not the name of a variable/); assert.ok(!e.detail.includes(VALUE), "what may be a value is not repeated");
  }
  for (const more of [{ env: [] }, { env: "NOTES_TOKEN" }, { env: { NOTES_TOKEN: VALUE } }, { env: ["NOTES_ID", "NOTES_ID"] }, { env: ["NOTES_ID"], envReviewed: ["NOTES_ID"] }, { env: Array.from({ length: 17 }, (_, i) => `N${i}_ID`) }]) {
    const e = refused(more); assert.equal(e.code, "INVALID_INPUT"); assert.ok(!e.detail.includes(VALUE));
  }
  for (const name of ["NOTES_TOKEN", "API_KEY", "CLIENT_SECRET", "DB_PASSWORD", "DATABASE_URL", "AWS_ACCESS_KEY_ID", "AWS_REGION", "TOKEN", "NOTES_HOST", "NOTES_ENDPOINT_URL"]) assert.deepEqual(entry({ env: [name] }).env, [name]);
  assert.deepEqual(entry({}), { id: "notes", command: process.execPath, args: [] }, "an entry without the fields is kept, and recorded, as before");
});

test("the object that holds the values shows none when it is printed or serialized", async () => {
  const { readUpstreamEnvironment } = await import("../dist/upstream-environment.js");
  const held = readUpstreamEnvironment({ id: "notes", env: ["NOTES_TOKEN"] }, { NOTES_TOKEN: VALUE });
  assert.equal(held.over({ HOME: "/h" }).NOTES_TOKEN, VALUE);
  assert.ok(![JSON.stringify(held), inspect(held, { depth: 9, showHidden: true }), String(held)].some((text) => text.includes(VALUE)));
  assert.throws(() => readUpstreamEnvironment({ id: "notes", env: ["NOTES_TOKEN"] }, { NOTES_TOKEN: "() { :; }; echo x" }), (e) => /holds a shell function/.test(e.detail) && !e.detail.includes("echo"));
});
