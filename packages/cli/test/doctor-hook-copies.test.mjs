/**
 * doctor's copies of the hooks package's wrapper and settings code. The CLI does not depend on the hooks package, so
 * src/doctor.ts holds these parts a second time. If one side changes alone, doctor calls a good installation unknown, or
 * reports the wrong state of a bad one. Other tests hold the rest: f-c-win32-doctor-hook.test.mjs the hook-entry rule between
 * the markers and the entries install writes on Windows, item17-timeout-rows.test.mjs the Codex and Cursor timeouts,
 * account-command-form.test.mjs and doctor-earlier-entries.test.mjs the complete account entries of this release.
 * hookSignerPaths follows custodyOf in custody-paths.ts but is written differently, so its row compares the answers, not the text.
 */
import "../../../scripts/test-runner-only.mjs"; import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { OWNER_KEY_REF_VERSION, generateKeyPair, parseKeyReference } from "@ramex-labs/irontrellis";
import { hookCustodyInventory, hookRoute, hookSignerPaths } from "../src/doctor.ts";
import { custodyOf } from "../../hooks/src/custody-paths.ts";
import { EARLIER_HOOK_WRAPPERS, HOOK_WRAPPERS, SHELL_TOOLS, hookEntryProgram } from "../../hooks/src/protect.ts";
import { protocolFor } from "../../hooks/src/protocols/index.ts";
import { GUARD_EXEC_PREFIX } from "../../hooks/src/guard-entry.ts";
import { GUARD_EVENTS, HOOK_TIMEOUTS } from "../../hooks/bin/guard-events.mjs";

const read = (rel) => readFileSync(new URL(rel, import.meta.url), "utf8");
const doctor = read("../src/doctor.ts"), setup = read("../../hooks/src/setup.ts"), wrappers = read("../../hooks/src/hook-wrappers.ts"), quote = read("../../hooks/src/shell-quote.ts");
const POSIX = process.platform === "darwin" || process.platform === "linux";

/** The one top-level function of this name, without "export" and without its whole-line comments. */
function functionText(source, name) {
  const lines = source.split("\n");
  const starts = lines.flatMap((l, i) => l.startsWith("function " + name + "(") || l.startsWith("export function " + name + "(") ? [i] : []);
  assert.equal(starts.length, 1, name + ": one top-level function");
  const end = lines.indexOf("}", starts[0]);
  assert.ok(end > starts[0] + 1, name + ": has a body");
  return lines.slice(starts[0], end + 1).filter((l) => !l.trimStart().startsWith("//")).join("\n").replace(/^export /, "");
}
/** The value text of the one top-level constant of this name, up to the first line that ends with ";", without its type. */
function constantText(source, name) {
  const found = [...source.matchAll(new RegExp("^(?:export )?const " + name + "(?:: [^=]+)? = ([\\s\\S]*?);$", "gm"))];
  assert.equal(found.length, 1, name + ": one top-level constant");
  return found[0][1].replace(/ as const$/, "");
}
/** A regular expression declared as name = /.../, on its own or in a list of constants. */
function patternText(source, name) {
  const found = [...source.matchAll(new RegExp("\\b" + name + " = (/(?:\\[(?:\\\\.|[^\\]\\n])*\\]|\\\\.|[^/\\n])+/[a-z]*)", "g"))];
  assert.equal(found.length, 1, name + ": one declaration");
  return found[0][1];
}
const value = (text) => new Function("return (" + text + ");")();

test("doctor's copied functions are the hooks package's, comments apart", () => {
  assert.equal(functionText(doctor, "codexHooksSetting"), functionText(setup, "codexHooksSetting"), "codexHooksSetting (setup.ts)");
  assert.equal(functionText(doctor, "shellHasPrintf"), functionText(setup, "shellHasPrintf"), "shellHasPrintf (setup.ts)");
  assert.equal(functionText(doctor, "previousWrapper"), functionText(wrappers, "previousWrapper"), "previousWrapper (hook-wrappers.ts)");
  // The two sides name the fixed start of an entry differently; its value is compared in the next test.
  const installed = functionText(wrappers, "installedWrapper");
  assert.equal(installed.split("GUARD_EXEC_PREFIX").length, 2, "installedWrapper uses the fixed start once");
  assert.equal(functionText(doctor, "installedWrapper"), installed.replace("GUARD_EXEC_PREFIX", "entryPrefix"), "installedWrapper (hook-wrappers.ts)");
});

test("doctor's copied constants have the hooks package's values", () => {
  assert.deepEqual(value(constantText(doctor, "entryPrefix")), [...GUARD_EXEC_PREFIX], "entryPrefix (guard-entry.ts GUARD_EXEC_PREFIX)");
  assert.deepEqual(value(constantText(doctor, "clientTools")), JSON.parse(JSON.stringify(GUARD_EVENTS)), "clientTools (guard-events.mjs GUARD_EVENTS)");
  assert.deepEqual(value(constantText(doctor, "claudeTimeouts")), { ...HOOK_TIMEOUTS["claude-code"] }, "claudeTimeouts (guard-events.mjs HOOK_TIMEOUTS)");
  assert.equal(constantText(doctor, "oldClaudeWrapper"), constantText(wrappers, "oldClaudeWrapper"), "oldClaudeWrapper (hook-wrappers.ts)");
  // The same quoting rule; shell-quote.ts writes it in parentheses.
  assert.equal("(" + constantText(doctor, "quoteHookPath").replace("(s: string): string => ", "") + ")",
    constantText(quote, "shellQuote").replace("(s: string): string => ", ""), "quoteHookPath (shell-quote.ts shellQuote)");
  for (const name of ["HOOK_PATH_UNSAFE", "HOOK_PATH_UNSAFE_DRIVE", "WIN32_DRIVE_PATH"]) assert.equal(patternText(doctor, name), patternText(wrappers, name), name + " (hook-wrappers.ts)");
});

test("doctor knows the shell tools of each host as the hooks package does", () => {
  const tools = value(constantText(doctor, "HOST_SHELL_TOOLS"));
  assert.deepEqual(Object.keys(tools).sort(), Object.keys(HOOK_WRAPPERS).sort(), "the same hosts");
  for (const [host, names] of Object.entries(tools)) {
    const mapped = protocolFor(host).defaultPolicy().sideEffecting.filter((rule) => rule.action === "run-shell").map((rule) => rule.tool);
    assert.deepEqual([...names].sort(), mapped.sort(), host + ": the tools its default policy maps to run-shell");
  }
  assert.deepEqual([...new Set(Object.values(tools).flat())].sort(), [...SHELL_TOOLS].sort(), "together: SHELL_TOOLS (shell-words.ts)");
});

test("doctor names the signer paths of an owner key reference that the hook protects", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "signer-paths-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const history = join(dir, "history.jsonl"), at = (name) => join(dir, name), HOME = at("home");
  const vault = { kind: "vault-transit", address: "https://vault.invalid:8200", key: "owner", keyVersion: 1 };
  const { credential } = generateKeyPair("ed25519", "owner");
  /** What each side answers for this signer: the hook from the key file beside the history, doctor from the parsed reference. */
  const answers = (signer, env) => {
    const reference = { version: OWNER_KEY_REF_VERSION, keyId: "owner", scheme: "ed25519", publicKey: credential, signer };
    writeFileSync(history + ".owner-key.json", JSON.stringify(reference), { mode: 0o600 });
    const hook = custodyOf({ history }, env);
    assert.equal(hook.incomplete, undefined, "premise: the hook accepts the reference");
    return { hook: [...hook.paths].sort(), doctor: [...new Set(hookSignerPaths(parseKeyReference(reference), env))].sort() };
  };
  for (const [name, signer, env, expected] of [
    ["an ssh-agent with its own socket", { kind: "ssh-agent", socket: at("own.sock") }, { HOME, SSH_AUTH_SOCK: at("env.sock") }, [at("own.sock")]],
    ["an ssh-agent at SSH_AUTH_SOCK", { kind: "ssh-agent" }, { HOME, SSH_AUTH_SOCK: at("env.sock") }, [at("env.sock")]],
    ["an ssh-agent, SSH_AUTH_SOCK not set", { kind: "ssh-agent" }, { HOME }, []],
    ["an ssh-agent, SSH_AUTH_SOCK empty", { kind: "ssh-agent" }, { HOME, SSH_AUTH_SOCK: "" }, []],
    ["an ssh-agent, SSH_AUTH_SOCK relative", { kind: "ssh-agent" }, { HOME, SSH_AUTH_SOCK: "env.sock" }, []],
    ["an ssh-agent with a relative socket", { kind: "ssh-agent", socket: "own.sock" }, { HOME, SSH_AUTH_SOCK: at("env.sock") }, []],
    ["a command: every absolute argument", { kind: "command", argv: [at("sign"), "--slot", "9c", at("key.pem")] }, { HOME }, [at("key.pem"), at("sign")]],
    ["Vault with a token file and a CA file", { ...vault, tokenFile: at("token"), caFile: at("ca.pem") }, { HOME }, [at("ca.pem"), at("token")]],
    ["Vault with a token file, VAULT_TOKEN set", { ...vault, tokenFile: at("token") }, { HOME, VAULT_TOKEN: "t" }, [at("token")]],
    ["Vault with the token in the home folder", vault, { HOME }, [join(HOME, ".vault-token")]],
    ["Vault, VAULT_TOKEN empty", vault, { HOME, VAULT_TOKEN: "" }, [join(HOME, ".vault-token")]],
    ["Vault, HOME empty: the account's home folder", vault, { HOME: "" }, [join(homedir(), ".vault-token")]],
  ]) assert.deepEqual(answers(signer, env), { hook: expected, doctor: expected }, name);
  // The one difference known today. With VAULT_TOKEN set and no token file, the owner's commands don't read ~/.vault-token. The hook
  // protects it all the same; doctor leaves it out of the paths it names.
  assert.deepEqual(answers({ ...vault, caFile: at("ca.pem") }, { HOME, VAULT_TOKEN: "t" }),
    { hook: [at("ca.pem"), join(HOME, ".vault-token")].sort(), doctor: [at("ca.pem")] }, "Vault with VAULT_TOKEN and no token file");
});

test("a history named through a link: the hook protects the signer paths that doctor names for the real file", (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "signer-link-"))), at = (name) => join(dir, name), env = { HOME: at("home") };
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(at("links"));
  const history = at("history.jsonl"), link = join(dir, "links", "named.jsonl"), { credential } = generateKeyPair("ed25519", "owner");
  writeFileSync(history, "", { mode: 0o600 });
  writeFileSync(history + ".owner-key.json", JSON.stringify({ version: OWNER_KEY_REF_VERSION, keyId: "owner", scheme: "ed25519", publicKey: credential, signer: { kind: "command", argv: [at("sign")] } }), { mode: 0o600 });
  try { symlinkSync(history, link, "file"); } catch (error) {
    if (process.platform === "win32" && error.code === "EPERM") return t.skip("this Windows account may not make a link to a file (EPERM)");
    throw error;
  }
  assert.deepEqual([...hookCustodyInventory(history, env).paths], [at("sign")]);
  assert.deepEqual([...custodyOf({ history: link }, env).paths], [at("sign")]);
});

const NODE = "/opt/Node Runtime/bin/node", LAUNCHER = "/opt/IronTrellis Hooks/bin/irontrellis-hook.mjs";
const TOOL_EVENT = { "claude-code": "PreToolUse", codex: "PreToolUse", cursor: "preToolUse" };
/** Whether doctor takes the hooks package's own rendering of this wrapper as an entry of an earlier release for the host. */
function recognized(host, wrapper) {
  const event = TOOL_EVENT[host], command = hookEntryProgram(NODE, LAUNCHER, wrapper) + " " + host + " " + event, timeout = HOOK_TIMEOUTS[host][event];
  const entry = host === "cursor" ? { command, timeout, failClosed: true } : { type: "command", command, timeout, ...(host === "claude-code" ? { onFailure: "block" } : {}) };
  const route = hookRoute("settings.json", host, event, entry, host === "cursor" ? entry : { hooks: [entry] });
  assert.equal(route?.launcher, LAUNCHER, host + ": the entry names the launcher");
  return route.supported && route.obsolete;
}

test("doctor recognizes the hooks package's shell wrappers for the host each was written for, all but the oldest", { skip: POSIX ? false : "the shell form is a POSIX entry" }, () => {
  const hosts = Object.keys(TOOL_EVENT);
  assert.deepEqual(Object.keys(HOOK_WRAPPERS).sort(), [...hosts].sort());
  for (const host of hosts) assert.equal(recognized(host, HOOK_WRAPPERS[host]), true, host + ": HOOK_WRAPPERS");
  assert.deepEqual(EARLIER_HOOK_WRAPPERS.map((wrapper) => hosts.filter((host) => recognized(host, wrapper))), [
    ["claude-code", "codex"], ["cursor"], ["claude-code", "codex"], ["cursor"], ["claude-code"], ["codex"], ["cursor"],
    // The oldest wrapper is in the installer's list only: doctor has no copy of it. This row records the difference as it is.
    [],
  ]);
});
