// RUN-1 (25 Dec 2026): after `owner recover` no owner key file lies beside the history, and the printed next step named no key id, so the
// reference it led to had the default id owner:1 and every owner write was refused. Here each printed command runs as a reader
// pastes it (support/printed-command.mjs), for each way the next key can have come, and then an owner write succeeds.
import test from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, sign } from "node:crypto";
import { createServer } from "node:http";
import { copyFileSync, existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as core from "@ramex-labs/irontrellis";
import { runBounded } from "./support/bounded-child.mjs";
import { isolateHome } from "./support/home-env.mjs";
import { runPrinted } from "./support/printed-command.mjs";
import { helperApprovedEnv } from "./support/windows-helper.mjs";
import { commandSignerScript, haveOpenSsh, scratchDir, sshKeygen, startSshAgent } from "../../core/test/helpers/ssh-agent.mjs";
isolateHome();

const BIN = resolve(fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url)));
const REASON = ["--reason", "test: the owner key is lost"];

/** A history with recovery switched on, whose owner key owner:2 is then lost. `next` are the public keys it commits to. */
async function lostOwnerKey(t, next, extraEnv = {}) {
  const dir = scratchDir(t, "itrn-"), history = join(dir, "h's.jsonl"), keyPath = core.ownerKeyPathFor(history); // a ' in the path: the quoting counts
  const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", IRONTRELLIS_HISTORY: history, VAULT_ADDR: "", VAULT_TOKEN: "", ...helperApprovedEnv(), ...extraEnv, IT_NODE: process.execPath, IT_BIN: BIN };
  const cli = (args) => runBounded(process.execPath, [BIN, ...args], { env, stdio: ["ignore", "pipe", "pipe"] });
  const ok = async (args) => { const r = await cli(args); assert.equal(r.code, 0, args.join(" ") + "\n" + r.stdout + r.stderr); return r; };
  const policy = join(dir, "policy.json");
  writeFileSync(policy, JSON.stringify({ threshold: 1, recovery: "COMMITTED_NEXT_KEYS", acknowledged: "SINGLE_SIGNER" }));
  await ok(["init", "--no-next-key", "--reason", "test: the next key comes with the rotation"]);
  const publicKeys = next(dir);
  await ok(["owner", "rotate-key", "--new-next-public-key", publicKeys, "--owner-policy", policy]);
  renameSync(keyPath, join(dir, "lost.json"));
  const recover = (how, more = []) => ok(["owner", "recover", ...how, "--new-next-public-key", core.generateKeyPair("ed25519", "x").credential, "--yes", ...REASON, ...more]);
  /** The commands under the line "next", run one after the other in the reader's shell. */
  const printed = (out) => out.slice(out.search(/^ {2}next /m)).split("\n").filter((line) => /^(irontrellis|ssh-add) /.test(line));
  const paste = (lines, sshEnv = {}) => {
    for (const line of lines) {
      const r = runPrinted(line, { cwd: dir, env: { ...env, ...sshEnv }, define: line.startsWith("irontrellis ") ? { irontrellis: "bin" } : {} });
      assert.equal(r.status, 0, line + "\n" + r.stdout + r.stderr);
    }
  };
  return { dir, history, keyPath, env, cli, ok, recover, printed, paste };
}
const nextKey = (dir, name, keyId) => core.createNextOwnerKeyFile(join(dir, name), keyId);

test("RUN-1: the next key came as a file: the printed commands move it into an ssh-agent and name its id; then an owner write succeeds", haveOpenSsh ? {} : { skip: "OpenSSH is not installed" }, async (t) => {
  const agent = await startSshAgent(t, scratchDir(t, "itra-"));
  const h = await lostOwnerKey(t, (dir) => nextKey(dir, "n3.json", "owner:3").credential, { SSH_AUTH_SOCK: agent.socket });
  const lines = h.printed((await h.recover(["--next-key", join(h.dir, "n3.json")])).stdout);
  assert.equal(lines.length, 3, "to-ssh, ssh-add, signer ref: " + lines.join("\n"));
  h.paste(lines, agent.env);
  assert.equal(JSON.parse(readFileSync(h.keyPath, "utf8")).keyId, "owner:3");
  await h.ok(["agent", "create", "bea"]);
});

test("RUN-1: the next key came as a reference to a command signer: the printed command copies the reference; the signer's arguments are not shown; then an owner write succeeds", async (t) => {
  const pair = core.generateKeyPair("ed25519", "owner:3");
  const h = await lostOwnerKey(t, () => pair.credential);
  const script = commandSignerScript(h.dir, pair.privateKey), ref = join(h.dir, "n3.owner-next-key-ref.json");
  await h.ok(["signer", "ref", "--next", "--key-id", "owner:3", "--out", ref, "--signer", "command", "--signer-command", JSON.stringify([process.execPath, script, "--label=qx7privm"]), "--public-key", pair.credential]);
  const done = await h.recover(["--next-key", ref]);
  assert.ok(!(done.stdout + done.stderr).includes("qx7privm"), "MR-493: a command signer's arguments are never shown here");
  const lines = h.printed(done.stdout);
  assert.equal(lines.length, 1, done.stdout);
  h.paste(lines);
  const made = JSON.parse(readFileSync(h.keyPath, "utf8")), from = JSON.parse(readFileSync(ref, "utf8"));
  assert.deepEqual([made.version, made.keyId, made.publicKey, made.signer], [core.OWNER_KEY_REF_VERSION, "owner:3", pair.credential, from.signer]);
  await h.ok(["agent", "create", "bea"]);
});

test("RUN-1: the next key came as a reference to Vault: the same, and Vault signs the owner write", async (t) => {
  const pair = core.generateKeyPair("ed25519", "owner:3"), raw = (hex) => Buffer.from(hex.slice(2), "hex");
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), raw(pair.privateKey)]), format: "der", type: "pkcs8" });
  // The two calls of the Transit engine that the signer makes, answered as Vault answers them.
  const server = createServer(async (request, response) => {
    const chunks = []; for await (const chunk of request) chunks.push(chunk);
    const data = request.method === "GET" ? { name: "owner", type: "ed25519", derived: false, latest_version: 1, min_encryption_version: 0, keys: { 1: { public_key: raw(pair.credential).toString("base64") } } }
      : { signature: "vault:v1:" + sign(null, Buffer.from(JSON.parse(Buffer.concat(chunks).toString("utf8")).input, "base64"), key).toString("base64") };
    response.writeHead(200, { "content-type": "application/json" }); response.end(JSON.stringify({ data }));
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  t.after(() => new Promise((done) => { server.close(done); server.closeAllConnections(); }));
  const h = await lostOwnerKey(t, () => pair.credential, { VAULT_TOKEN: "test-token" });
  const ref = join(h.dir, "n3.owner-next-key-ref.json");
  await h.ok(["signer", "ref", "--next", "--key-id", "owner:3", "--out", ref, "--signer", "vault-transit", "--vault-addr", "http://127.0.0.1:" + server.address().port, "--vault-key", "owner"]);
  const lines = h.printed((await h.recover(["--next-key", ref])).stdout);
  assert.equal(lines.length, 1, lines.join("\n"));
  h.paste(lines);
  await h.ok(["agent", "create", "bea"]);
});

test("RUN-1: two new owner keys, one as a file here and one elsewhere: --json carries the commands of each, with its own id", async (t) => {
  const h = await lostOwnerKey(t, (dir) => nextKey(dir, "n.json", "owner:9").credential);
  const near = nextKey(h.dir, "n3.json", "owner:3"), far = nextKey(h.dir, "far.json", "owner:4");
  await h.recover(["--next-key", join(h.dir, "n.json"), "--new-next-public-key", near.credential, "--new-next-public-key", far.credential]);
  const copy = h.history + ".before";
  for (const end of ["", ".head"]) writeFileSync(copy + end, readFileSync(h.history + end), { mode: 0o600 });
  const exchange = join(h.dir, "exchange"); (await import("node:fs")).mkdirSync(exchange, { mode: 0o700 });
  const going = h.recover(["--next-key", join(h.dir, "n3.json"), "--reveal-elsewhere", "owner:4=" + far.credential], ["--cosign-dir", exchange, "--cosign-timeout", "60s", "--json"]);
  let request; const { readdirSync } = await import("node:fs");
  for (const end = Date.now() + 50_000; request === undefined && Date.now() < end; await new Promise((r) => setTimeout(r, 50))) request = readdirSync(exchange).find((n) => n.endsWith(".prepared.json"));
  assert.ok(request !== undefined, "the request for the other machine: " + readdirSync(exchange).join(" "));
  const [done] = await Promise.all([going, h.ok(["cosign", join(exchange, request), "--key", join(h.dir, "far.json"), "--trusted-history", copy, "--yes"])]);
  const steps = JSON.parse(done.stdout).ownerKeySteps;
  assert.deepEqual(steps.map((s) => [s.keyId, s.held, s.commands.length]), [["owner:3", "file", 3], ["owner:4", "elsewhere", 1]]);
  for (const step of steps) assert.ok(step.commands.at(-1).includes("--key-id=" + step.keyId) && step.commands.at(-1).includes("signer ref"), step.commands.at(-1));
  assert.ok(!existsSync(h.keyPath));
});

test("signer ref --from takes the key from another reference and nothing else beside it", async (t) => {
  const pair = core.generateKeyPair("ed25519", "owner:7"), dir = scratchDir(t, "itrf-"), source = join(dir, "a.json"), out = join(dir, "b.json");
  const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" };
  const cli = (args) => runBounded(process.execPath, [BIN, "signer", "ref", ...args, "--json"], { env, stdio: ["ignore", "pipe", "pipe"] });
  assert.equal((await cli(["--next", "--key-id", "owner:7", "--signer", "ssh-agent", "--public-key", pair.credential, "--out", source])).code, 0);
  const both = await cli(["--from", source, "--signer", "ssh-agent", "--public-key", pair.credential, "--out", out]);
  assert.equal(JSON.parse(both.stdout).error.code, "USAGE", both.stdout);
  assert.ok(!existsSync(out));
  const made = await cli(["--from", source, "--out", out]);
  assert.equal(made.code, 0, made.stdout + made.stderr);
  assert.equal(JSON.parse(readFileSync(out, "utf8")).keyId, "owner:7", "the id of the source, not owner:1");
});

test("RUN-1: the next key is an OpenSSH key: the refusal of the file itself names signer ref --next; with that reference the recovery and the printed command work", haveOpenSsh ? {} : { skip: "OpenSSH is not installed" }, async (t) => {
  const agent = await startSshAgent(t, scratchDir(t, "itra-"));
  let key;
  const h = await lostOwnerKey(t, (dir) => (key = sshKeygen(dir, "n3")).publicKey, { SSH_AUTH_SOCK: agent.socket });
  const how = ["owner", "recover", "--new-next-public-key", core.generateKeyPair("ed25519", "x").credential, "--dry-run", "--next-key"];
  const refused = await h.cli([...how, key.file]);
  assert.notEqual(refused.code, 0);
  assert.match(refused.stderr, /not a next-key file .*irontrellis signer ref --next --signer ssh-agent/);
  agent.add(key.file);
  const ref = join(h.dir, "n3.owner-next-key-ref.json");
  await h.ok(["signer", "ref", "--next", "--signer", "ssh-agent", "--public-key", key.pub, "--key-id", "owner:3", "--out", ref]);
  const done = await h.recover(["--next-key", ref]), lines = h.printed(done.stdout);
  assert.equal(lines.length, 1, done.stdout);
  assert.match(done.stdout, /If the coding-agent hook uses this history: .*--agent-socket .*irontrellis-hook install again/);
  h.paste(lines);
  await h.ok(["agent", "create", "bea"]);
});

test("NS-1: signer ref takes the id from the history the file lies beside, or from --history; without exactly one match it asks for --key-id and writes nothing; signer test names a key in force under another id", async (t) => {
  const pair = core.generateKeyPair("ed25519", "owner:3"), other = core.generateKeyPair("ed25519", "x"), h = await lostOwnerKey(t, () => pair.credential);
  const signer = (key) => ["--signer", "command", "--signer-command", JSON.stringify([process.execPath, commandSignerScript(h.dir, pair.privateKey)]), "--public-key", key.credential];
  const ref = join(h.dir, "n3.owner-next-key-ref.json"), away = join(h.dir, "away.json"), idOf = (file) => JSON.parse(readFileSync(file, "utf8")).keyId;
  await h.ok(["signer", "ref", "--next", "--key-id", "owner:3", "--out", ref, ...signer(pair)]);
  await h.recover(["--next-key", ref]);
  for (const args of [["--out", h.keyPath], ["--out", away, "--history", h.history]]) {
    const asked = await h.cli(["signer", "ref", ...args, ...signer(other)]);
    assert.equal(asked.code, 1, asked.stdout + asked.stderr);
    assert.match(asked.stderr, /signer ref needs --key-id <id> here/);
    assert.ok(!existsSync(args[1]));
  }
  await h.ok(["signer", "ref", "--out", away, "--history", h.history, ...signer(pair)]);
  assert.equal(idOf(away), "owner:3");
  await h.ok(["signer", "ref", "--out", h.keyPath, "--key-id", "owner:1", ...signer(pair)]); // an id given by hand is kept
  assert.equal((await h.cli(["agent", "create", "bea"])).code, 1, "the premise: an owner write under the wrong id is refused");
  const tested = (await h.ok(["signer", "test", "--key", "current"])).stdout;
  assert.match(tested, /^SIGNED .*; but owner:1 with this key is not an owner key in force here, so owner commands refuse it$/m);
  assert.match(tested, /in the history +an owner key in force, but as owner:3: move the reference aside and write a new one with --key-id owner:3$/m);
  renameSync(h.keyPath, join(h.dir, "wrong.json"));
  await h.ok(["signer", "ref", "--out", h.keyPath, ...signer(pair)]);
  assert.equal(idOf(h.keyPath), "owner:3");
  await h.ok(["agent", "create", "bea"]);
});

test("NS-1: signer test on a key FILE that holds a key in force under another id: it says to move the file aside and never to remove it or write it again", async (t) => {
  const h = await lostOwnerKey(t, (dir) => nextKey(dir, "n3.json", "owner:3").credential), file = join(h.dir, "n3.json");
  await h.recover(["--next-key", file]);
  core.promoteNextOwnerKeyFile(file, h.keyPath, "owner:1");
  const tested = (await h.ok(["signer", "test", "--key", "current"])).stdout;
  assert.match(tested, /an owner key in force, but as owner:3: this file holds the key itself, so move it aside and don't delete it$/m);
  assert.doesNotMatch(tested, /remove|write (it|a new one)/);
});

test("RUN-2: doctor's advice to move the owner key into an ssh-agent names --agent-socket with a path that stays the same at every login", async (t) => {
  const history = join(scratchDir(t, "itrd-"), "h.jsonl"), env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" };
  const cli = (args) => runBounded(process.execPath, [BIN, ...args, "--history", history], { env, stdio: ["ignore", "pipe", "pipe"] });
  assert.equal((await cli(["init"])).code, 0);
  const found = JSON.parse((await cli(["doctor", "--json"])).stdout).findings.find((f) => f.code === "OWNER_KEY_FILE_ON_HOST");
  assert.match(found.fix, /for an ssh-agent with --agent-socket <a path that stays the same at every login>/);
});

test("SR-2: after a key change with references written by signer ref --next without --key-id, a recovery works: the new key gets a free id, shown in the plan, and the printed command names it", async (t) => {
  const keys = [1, 2].map(() => core.generateKeyPair("ed25519", "k"));
  const h = await lostOwnerKey(t, () => keys[0].credential);
  const refs = keys.map((pair, i) => ({ file: join(h.dir, "next" + i + ".owner-next-key-ref.json"), pair, script: commandSignerScript(h.dir, pair.privateKey, "ok", "s" + i + ".mjs") }));
  for (const r of refs) await h.ok(["signer", "ref", "--next", "--out", r.file, "--signer", "command", "--signer-command", JSON.stringify([process.execPath, r.script]), "--public-key", r.pair.credential]);
  renameSync(join(h.dir, "lost.json"), h.keyPath);
  await h.ok(["owner", "rotate-key", "--next-key-ref", refs[0].file, "--new-next-key-ref", refs[1].file, "--owner-policy", join(h.dir, "policy.json")]);
  assert.equal(JSON.parse(readFileSync(h.keyPath, "utf8")).keyId, "owner:next", "the premise: the key in force has the default name");
  renameSync(h.keyPath, join(h.dir, "lost2.json"));
  const done = await h.recover(["--next-key", refs[1].file]), id = /new owner keys +(owner:[0-9]+) \(revealed/.exec(done.stderr)?.[1];
  assert.ok(id !== undefined, "the plan names the id: " + done.stderr);
  h.paste(h.printed(done.stdout));
  assert.equal(JSON.parse(readFileSync(h.keyPath, "utf8")).keyId, id);
  await h.ok(["agent", "create", "bea"]);
});

test("SR-3: owner recover run again after it was recorded names the recorded recovery, and nothing is written", async (t) => {
  const pair = core.generateKeyPair("ed25519", "owner:3"), h = await lostOwnerKey(t, () => pair.credential), ref = join(h.dir, "n3.owner-next-key-ref.json");
  await h.ok(["signer", "ref", "--next", "--key-id", "owner:3", "--out", ref, "--signer", "command", "--signer-command", JSON.stringify([process.execPath, commandSignerScript(h.dir, pair.privateKey)]), "--public-key", pair.credential]);
  const { eventId } = JSON.parse((await h.recover(["--next-key", ref], ["--json"])).stdout);
  copyFileSync(join(h.dir, "lost.json"), h.keyPath); // as after a stop between the record and the key file's move
  const before = readFileSync(h.history);
  const again = await h.cli(["owner", "recover", "--next-key", ref, "--new-next-public-key", core.generateKeyPair("ed25519", "x").credential, "--yes", ...REASON]);
  assert.notEqual(again.code, 0);
  assert.ok(again.stderr.includes("This recovery is already recorded (" + eventId + "): owner:3 is the owner key in force."), again.stderr);
  assert.match(again.stderr, /Next: Do not run the recovery again\./);
  assert.deepEqual(readFileSync(h.history), before);
  const line = /irontrellis (signer ref --from <next-key reference> --key-id <key id> --out <history>\.owner-key\.json)\./.exec(again.stderr)?.[1];
  assert.ok(line !== undefined, "the step prints the whole line: " + again.stderr);
  renameSync(h.keyPath, join(h.dir, "aside.json"));
  const values = { "<next-key reference>": ref, "<key id>": "owner:3", "<history>.owner-key.json": h.keyPath };
  await h.ok(line.split(/ (?![^<]*>)/).map((word) => values[word] ?? word));
  await h.ok(["agent", "create", "bea"]);
});
