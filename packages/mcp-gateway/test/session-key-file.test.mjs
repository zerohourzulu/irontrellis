// The gateway takes the session key file the command line wrote, as it is, and still the bare key; every other file is refused
// for its own reason and nothing it holds is printed. Build first (pnpm -r build).
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, linkSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPair } from "@ramex-labs/irontrellis";
import { createDemoCase } from "../dist/demo.js";
import { loadGatewayConfig } from "../dist/config.js";
import * as data from "../dist/data.js";
import { tracked } from "./support/tmp.mjs";

const POSIX_ONLY = process.platform === "win32" && "Windows has no POSIX modes and may not allow a symbolic link";
/** A real case whose agent and connector keys are written in the form `irontrellis session admit --new-key` writes. */
async function made(t) {
  const root = tracked(mkdtempSync(join(tmpdir(), "it-keyfile-")));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 10 }));
  const f = await createDemoCase(join(root, "case"), { mode: "per-call" });
  const form = (pair, change = {}) => ({ version: "irontrellis-session-key/1", keyId: pair.keyId, scheme: pair.scheme, credential: pair.credential, privateKey: pair.privateKey, ...change });
  const put = (value, path = f.config.keyFile) => writeFileSync(path, typeof value === "string" ? value : JSON.stringify(value, null, 2) + "\n", { mode: 0o600 });
  const load = () => loadGatewayConfig(f.configFile);
  /** The refusal, with the file's private half (and any other secret given) nowhere in it. */
  const refused = (code, detail, ...secrets) => {
    assert.throws(load, (e) => {
      assert.equal(e.code, code, String(e)); assert.match(e.detail, detail);
      const text = [String(e), e.detail, e.stack, data.operatorStepOf?.(e) ?? "", JSON.stringify(e)].join("\n").toLowerCase();
      for (const secret of [f.pair.privateKey, ...secrets]) assert.ok(!text.includes(secret.slice(2, 14).toLowerCase()), "no part of a key is printed");
      return true;
    });
  };
  return { ...f, root, form, put, load, refused };
}

test("the session key file the command line writes is taken as it is, for the agent and for the gateway's own session", async (t) => {
  const f = await made(t);
  assert.ok(f.load(), "guard: the bare form setup writes");
  f.put(f.form(f.pair)); f.put(f.form(f.connector.pair), f.config.connector.keyFile);
  const { options } = f.load(), hash = "0x" + "11".repeat(32);
  f.put(f.pair.privateKey + "\n"); f.put(f.connector.pair.privateKey, f.config.connector.keyFile);
  const bare = f.load().options;
  assert.deepEqual(await options.local.signHash(hash), await bare.local.signHash(hash), "the same signer in either form");
  assert.deepEqual(await options.connectorSigner.signHash(hash), await bare.connectorSigner.signHash(hash));
});

test("an owner key and a session key of the hook are refused for what they are", async (t) => {
  const f = await made(t);
  const ownerFile = f.config.historyFile + ".owner-key.json", nextFile = f.config.historyFile + ".owner-next-key.json", owner = JSON.parse(readFileSync(ownerFile, "utf8")), next = JSON.parse(readFileSync(nextFile, "utf8"));
  assert.equal(owner.version, "irontrellis-owner-key/1"); assert.equal(next.version, "irontrellis-owner-next-key/1");
  for (const key of [owner, next]) { f.put(readFileSync(key === owner ? ownerFile : nextFile, "utf8")); f.refused("KEY_UNAVAILABLE", /^the key file \(keyFile\) holds an owner key, not a session key/, key.privateKey); }
  // The version is what protects here: the owner's key under a session key's version is not the admitted session's either.
  f.put({ ...owner, version: "irontrellis-session-key/1" }); f.refused("KEY_MISMATCH", /another key id or signature scheme/, owner.privateKey);
  // The form the hook writes, with the very key of the admitted session: the fields it adds are what is refused.
  f.put(f.form(f.pair, { agentId: "worker", sessionId: f.config.session, hostSessionId: "abc", admittedAt: 1 }));
  f.refused("KEY_UNAVAILABLE", /holds a session key of the hook/);
  f.put(f.form(f.pair)); assert.ok(f.load(), "contrast: without them it is taken");
});

test("a session key file must be complete, consistent and the admitted session's own", async (t) => {
  const f = await made(t), other = generateKeyPair("ed25519", f.pair.keyId), whole = f.form(f.pair);
  const { credential: _c, ...without } = whole;
  for (const [value, code, detail] of [
    [{ ...whole, note: "mine" }, "KEY_UNAVAILABLE", /must hold exactly version, keyId, scheme, credential, privateKey/],
    [without, "KEY_UNAVAILABLE", /must hold exactly version/],
    [{ ...whole, keyId: 5 }, "KEY_UNAVAILABLE", /each a string/],
    [{ ...whole, version: "irontrellis-session-key/2" }, "KEY_UNAVAILABLE", /its "version" is not irontrellis-session-key\/1/],
    [{ ...whole, privateKey: whole.privateKey.slice(2) }, "KEY_UNAVAILABLE", /0x-prefixed 32-byte hex private key in "privateKey"/],
    [{ ...whole, scheme: "rsa" }, "KEY_UNAVAILABLE", /not hold a usable key for the scheme it names/],
    [{ ...whole, credential: other.credential }, "KEY_UNAVAILABLE", /public key that is not the one of its private key/],
    [JSON.stringify(whole).replace("{", '{"version":"irontrellis-session-key/1",'), "KEY_UNAVAILABLE", /not strict JSON/],
    [JSON.stringify(whole).slice(0, -1), "KEY_UNAVAILABLE", /not strict JSON/],
    [JSON.stringify(whole) + " ".repeat(1024), "KEY_UNAVAILABLE", /larger than a private key file can be/],
    [f.pair.privateKey + " ".repeat(128), "KEY_UNAVAILABLE", /larger than a private key file can be/],
    [{ ...whole, keyId: "key:another" }, "KEY_MISMATCH", /another key id or signature scheme/],
    [f.form(other), "KEY_MISMATCH", /does not hold the admitted session's key/],
  ]) { f.put(value); f.refused(code, detail, other.privateKey); }
  f.put(whole); assert.ok(f.load(), "contrast: the whole file is taken");
  f.put(f.form(other), f.config.connector.keyFile); f.refused("KEY_MISMATCH", /connector/, other.privateKey);
});

test("the file itself is held to the same rules in both forms: owner-only, one name, no link", { skip: POSIX_ONLY }, async (t) => {
  const f = await made(t), kept = join(f.root, "kept.json");
  for (const value of [f.form(f.pair), f.pair.privateKey]) {
    f.put(value); chmodSync(f.config.keyFile, 0o644); f.refused("KEY_UNAVAILABLE", /has mode 0644; it must be owner-only/);
    chmodSync(f.config.keyFile, 0o600); assert.ok(f.load(), "contrast: owner-only it is taken");
    linkSync(f.config.keyFile, kept); f.refused("KEY_UNAVAILABLE", /single link/);
    rmSync(f.config.keyFile); symlinkSync(kept, f.config.keyFile);
    assert.throws(f.load, (e) => { assert.match(e.detail, /symbolic link/); return true; });
    rmSync(f.config.keyFile); rmSync(kept);
  }
});
