// A hook configuration can name the history through a link. The owner's commands resolve the link, so the key files and a prepared
// key rotation lie beside the real file. The hook looked beside the link only: it did not know the signers, and its
// own look for a pending key rotation missed the record (core looks again at the append). Tried on Linux: `irontrellis-hook check` had the fault, the
// hook itself refuses an entry without an approval before. An approved entry must name the real path (guard-account-policy.ts). For the
// hook on Windows, which knows no approval, this is read and not run.
import "../../../scripts/test-runner-only.mjs"; import { test } from "node:test";
import assert from "node:assert/strict";
import fs, { copyFileSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tracked } from "./support/tmp.mjs";
const { generateKeyPair, openHistoryStore } = await import("@ramex-labs/irontrellis");
const { custodyOf } = await import("../dist/protect.js");
const { historyNames } = await import("../dist/paths.js");
const { recordToolRefusal } = await import("../dist/refusals.js");
const setup = await import("../dist/setup.js");
const { PROTOCOLS } = await import("../dist/protocols/index.js");

/** A folder with a history's place in "real" and a link to it in "links". */
function place(t) {
  const root = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-linked-history-"))));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const name of ["real", "links"]) mkdirSync(join(root, name), { mode: 0o700 });
  return { root, history: join(root, "real", "h.jsonl"), link: join(root, "links", "named.jsonl") };
}
/** Makes the link, or skips the row where this account may not. */
function linked(t, target, path) {
  try { symlinkSync(target, path, "file"); return true; } catch (error) {
    if (process.platform !== "win32" || error.code !== "EPERM") throw error;
    t.skip("this Windows account may not make a link to a file (EPERM)");
    return false;
  }
}
const { credential } = generateKeyPair("ed25519", "owner");
const reference = (signer, next = false) => JSON.stringify({ version: next ? "irontrellis-owner-next-key-ref/1" : "irontrellis-owner-key-ref/1", keyId: "owner", scheme: "ed25519", publicKey: credential, signer });
const OWNER = ".owner-key.json", NEXT = ".owner-next-key.json", RETIRED = ".owner-key.owner-old.retired.json";

for (const [name, suffix, signer] of [
  ["the current key's command signer", OWNER, "command"],
  ["the next key's command signer", NEXT, "command"],
  ["a retired key's command signer", RETIRED, "command"],
  ["the current key's ssh-agent socket", OWNER, "ssh-agent"],
]) {
  test("a history named through a link: the hook knows " + name, (t) => {
    const { root, history, link } = place(t), program = join(root, "sign-owner"), socket = join(root, "agent.sock"), env = { HOME: join(root, "home") };
    writeFileSync(history, "", { mode: 0o600 });
    if (!linked(t, history, link)) return;
    writeFileSync(history + suffix, reference(signer === "command" ? { kind: "command", argv: [program] } : { kind: "ssh-agent", socket }, suffix === NEXT), { mode: 0o600 });
    const own = custodyOf({ history }, env), through = custodyOf({ history: link }, env);
    assert.deepEqual(own, { sshAgent: signer === "ssh-agent", vault: false, paths: [signer === "command" ? program : socket] }, "premise: by the file's own name");
    assert.deepEqual(through, own);
  });
}

test("a history named through a link: key files beside the link count as before, each path once", (t) => {
  const { root, history, link } = place(t), env = { HOME: join(root, "home") }, at = (name) => join(root, name);
  writeFileSync(history, "", { mode: 0o600 });
  if (!linked(t, history, link)) return;
  writeFileSync(link + OWNER, reference({ kind: "command", argv: [at("by-link"), at("both")] }), { mode: 0o600 });
  writeFileSync(history + OWNER, reference({ kind: "command", argv: [at("by-file"), at("both")] }), { mode: 0o600 });
  assert.deepEqual([...custodyOf({ history: link }, env).paths].sort(), [at("both"), at("by-file"), at("by-link")]);
  // By its own name nothing beside the link is looked at.
  assert.deepEqual(custodyOf({ history }, env).paths, [at("by-file"), at("both")]);
  // There and not readable as a key, at either name: the inventory is incomplete.
  for (const file of [link + OWNER, history + OWNER]) {
    writeFileSync(link + OWNER, reference({ kind: "command", argv: [at("by-link")] }), { mode: 0o600 });
    writeFileSync(history + OWNER, reference({ kind: "command", argv: [at("by-file")] }), { mode: 0o600 });
    writeFileSync(file, "{", { mode: 0o600 });
    const custody = custodyOf({ history: link }, env);
    assert.ok(custody.incomplete?.includes(file), custody.incomplete);
    assert.deepEqual([custody.sshAgent, custody.vault], [true, true], "every custody rule applies");
  }
});

test("a history named through a link that leads nowhere: nothing there declares nothing, a link that cannot be followed is incomplete", (t) => {
  const { root, history, link } = place(t), env = { HOME: join(root, "home") }, nothing = { sshAgent: false, vault: false, paths: [] };
  assert.deepEqual(custodyOf({ history }, env), nothing, "a missing file");
  if (!linked(t, history, link)) return;
  assert.deepEqual(custodyOf({ history: link }, env), nothing, "a link to nothing");
  const circle = join(root, "links", "circle.jsonl");
  symlinkSync(circle, circle, "file");
  const custody = custodyOf({ history: circle }, env);
  assert.match(custody.incomplete ?? "", /^where the history .*circle\.jsonl leads cannot be determined/);
  assert.deepEqual([custody.sshAgent, custody.vault], [true, true], "every custody rule applies");
});

test("a history named by its own path gives the same signer paths, in the same order, as before", (t) => {
  const { root, history } = place(t), at = (name) => join(root, name), env = { HOME: join(root, "home") };
  writeFileSync(history, "", { mode: 0o600 });
  writeFileSync(history + OWNER, reference({ kind: "command", argv: [at("one"), "--slot", at("two")] }), { mode: 0o600 });
  writeFileSync(history + NEXT, reference({ kind: "ssh-agent", socket: at("three.sock") }, true), { mode: 0o600 });
  writeFileSync(history + RETIRED, reference({ kind: "vault-transit", address: "https://vault.invalid:8200", key: "owner", keyVersion: 1, tokenFile: at("four"), caFile: at("five.pem") }), { mode: 0o600 });
  assert.deepEqual(custodyOf({ history }, env), { sshAgent: true, vault: true, paths: [at("one"), at("two"), at("three.sock"), at("four"), at("five.pem")] });
});

test("a history that is no link: its real name counts too when it differs, and without one the configured name is enough", (t) => {
  const { root, history, link } = place(t), env = { HOME: join(root, "home") }, program = join(root, "sign-owner"), expected = { sshAgent: false, vault: false, paths: [program] };
  writeFileSync(history, "", { mode: 0o600 });
  writeFileSync(history + OWNER, reference({ kind: "command", argv: [program] }), { mode: 0o600 });
  const folder = join(root, "folder");
  symlinkSync(join(root, "real"), folder, process.platform === "win32" ? "junction" : "dir");
  assert.deepEqual(historyNames(join(folder, "h.jsonl")), { names: [join(folder, "h.jsonl"), fs.realpathSync.native(history)], unresolved: false }, "below a linked folder");
  assert.deepEqual(custodyOf({ history: join(folder, "h.jsonl") }, env), expected);
  const canLink = linked(t, history, link);
  if (canLink) assert.deepEqual(historyNames(link), { names: [link, history], unresolved: false });
  // A stand-in for a disk on which the system gives no real path although the file is there.
  const real = fs.realpathSync;
  const fails = () => { throw Object.assign(new Error("EISDIR: stand-in, realpath"), { code: "EISDIR", syscall: "realpath" }); };
  fs.realpathSync = Object.assign(fails, { native: fails });
  syncBuiltinESMExports();
  try {
    assert.deepEqual(custodyOf({ history }, env), expected, "a plain file");
    if (canLink) assert.deepEqual(historyNames(link), { names: [link], unresolved: true }, "a link: where it leads is not known");
  } finally { fs.realpathSync = real; syncBuiltinESMExports(); }
});

test("a history named in other capitals: the hook knows a signer that only a retired reference names", (t) => {
  const { root, history } = place(t), other = join(root, "real", "H.JSONL"), program = join(root, "sign-owner");
  writeFileSync(history, "", { mode: 0o600 });
  if (!fs.existsSync(other)) { t.skip("this disk tells capitals apart"); return; }
  writeFileSync(history + RETIRED, reference({ kind: "command", argv: [program] }), { mode: 0o600 });
  assert.deepEqual(custodyOf({ history: other }, { HOME: join(root, "home") }), { sshAgent: false, vault: false, paths: [program] });
});

test("a history named through a link: a key rotation that is pending beside the real file stops the hook's own record", async (t) => {
  const { root, link } = place(t), project = join(root, "project");
  mkdirSync(project, { mode: 0o700 });
  const { config } = await setup.init({ protocol: PROTOCOLS["claude-code"], project, history: "history.jsonl", stateHome: join(root, "state"), owner: undefined, controller: undefined,
    agentId: undefined, roleId: undefined, allow: [], expiresAt: Date.now() + 86_400_000, force: false, acceptSameUserRisk: false, now: () => Date.now() });
  const history = config.history, named = { ...config, history: link };
  if (!linked(t, history, link)) return;
  copyFileSync(history + ".connector.json", link + ".connector.json"); // the hook keeps its own key beside the configured name
  const head = () => openHistoryStore(history, { inspect: true, witness: false }).state().head.position;
  const refuse = (resource) => recordToolRefusal(named, "s-1", { action: "call-mcp", resource, code: "NO_AUTHORITY", withoutSession: true }, () => Date.now());
  const before = head();
  await refuse("mcp:a");
  assert.equal(head(), before + 1, "premise: without a pending rotation it is recorded in the real history");
  for (const at of [history, link]) {
    writeFileSync(at + ".rotation.pending.json", "{}\n", { mode: 0o600 });
    assert.deepEqual(await refuse("mcp:" + (at === link ? "b" : "c")), { recorded: false, reason: "ROTATION_PENDING" });
    assert.equal(head(), before + 1, "nothing is added");
    rmSync(at + ".rotation.pending.json");
  }
});
