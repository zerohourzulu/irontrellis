// MR-467: the trust anchors read under core's trusted-input rule (trusted-input.ts). POSIX adds to MR-466's link walk: the file
// and the folder holding it must be owned by this user or root and not writable by group or other (WRITABLE_BY_OTHERS); a secret
// (the Vault token) must not be readable by group or other (READABLE_BY_OTHERS). Windows: the profile rule. Each anchor keeps its
// own refusal code; a file that fails the rule is refused before it is used:
//   --tsa-chain, --log-key, --expect-owner-keys, --publisher-key (anchor verify): USAGE, reason TRUSTED_FILE_UNSAFE, cause = the rule's;
//   IRONTRELLIS_WITNESS_POLICY: WITNESS_UNREADABLE (reason WITNESS_POLICY_UNREADABLE), cause = the rule's;
//   the Vault tokenFile / caFile (POSIX): SIGNER_FAILED, reason TOKEN_FILE_UNSAFE / CA_FILE_UNSAFE, trust = the rule's;
//   --session-key on Windows: KEY_UNAVAILABLE, reason OUTSIDE_PROFILE;
// and (item 15) the archived-entry reader readWhole refuses a last-component link on Windows by name, as O_NOFOLLOW does on POSIX.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { spawnSync } from "node:child_process";
import { spawnSyncBounded } from "./support/bounded-child.mjs"; // MR-475 addendum: bounded, the hang named
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { syncBuiltinESMExports } from "node:module";
import { tracked } from "./support/tmp.mjs";
import { isolateHome } from "./support/home-env.mjs";
// MR-464 (the suite guard): this file's CLIs, hooks and servers run with their own home, never the real profile.
isolateHome();

const core = await import("@ramex-labs/irontrellis");
const BIN = fileURLToPath(new URL("../bin/irontrellis.mjs", import.meta.url));
const { readWhole } = await import(pathToFileURL(fileURLToPath(new URL("../../core/dist/dispositions.js", import.meta.url))).href);
const POSIX = process.platform !== "win32";
const posixOnly = POSIX ? false : "POSIX rule (Windows: the profile rule, covered by the forced-Windows tests below and MR-457/MR-466)";

const temp = (t, prefix) => { const dir = tracked(fs.realpathSync(fs.mkdtempSync(join(tmpdir(), prefix)))); t.after(() => { try { fs.chmodSync(dir, 0o700); } catch { /* gone */ } fs.rmSync(dir, { recursive: true, force: true }); }); return dir; };
const cli = (args, env = {}, opts = {}) => {
  const r = spawnSyncBounded(process.execPath, [BIN, ...args, "--json"], { encoding: "utf8", input: opts.input ?? "", env: { ...process.env, NO_COLOR: "1", ...env }, timeout: 120000 });
  let json; try { json = JSON.parse(r.stdout); } catch { json = undefined; }
  return { ...r, json };
};
const errOf = (r) => r.json?.error ?? {};
/** A folder this test owns with mode `mode` and a file in it (mode `fileMode`). */
function placed(t, label, { dirMode = 0o700, fileMode = 0o600, content = "x\n" } = {}) {
  const base = temp(t, "mr467-" + label + "-");
  const dir = join(base, "d"); fs.mkdirSync(dir); fs.chmodSync(dir, dirMode);
  const file = join(dir, "anchor.txt"); fs.writeFileSync(file, content); fs.chmodSync(file, fileMode);
  return { base, dir, file };
}

test("MR-467 the rule (POSIX): group-writable file or folder, a 1777 folder (a file directly in /tmp): WRITABLE_BY_OTHERS; owner-only: read; root's 0644 file in root's 0755 folder: read; a token readable by others: READABLE_BY_OTHERS", { skip: posixOnly }, (t) => {
  const read = (file, secret = false) => { const r = core.readTrustedInputSync(file, 1 << 20, { secret }); return "bytes" in r ? "READ" : r.refused.reason; };
  assert.equal(read(placed(t, "ok").file), "READ", "owner-only file in an owner-only folder");
  assert.equal(read(placed(t, "gw-file", { fileMode: 0o664 }).file), "WRITABLE_BY_OTHERS", "a group-writable file");
  assert.equal(read(placed(t, "gw-dir", { dirMode: 0o770 }).file), "WRITABLE_BY_OTHERS", "a group-writable folder");
  assert.equal(read(placed(t, "sticky", { dirMode: 0o1777 }).file), "WRITABLE_BY_OTHERS", "a file directly in a 1777 folder, as in /tmp");
  assert.equal(read(placed(t, "token644", { fileMode: 0o644 }).file, true), "READABLE_BY_OTHERS", "a secret readable by others");
  assert.equal(read(placed(t, "token600", { fileMode: 0o600 }).file, true), "READ", "an owner-only secret");
  const system = ["/etc/hosts", "/etc/passwd"].find((f) => { try { const s = fs.statSync(f), d = fs.statSync("/etc"); return s.uid === 0 && (s.mode & 0o022) === 0 && d.uid === 0 && (d.mode & 0o022) === 0; } catch { return false; } });
  assert.ok(system !== undefined, "the premise: a root-owned file not writable by others in a root folder not writable by others");
  assert.equal(read(system), "READ", system + ": root's 0644 file in root's 0755 folder (through macOS's /etc link) is read");
  assert.equal(core.trustedPathRefusal(placed(t, "other").file, { mode: 0o100600, uid: 0xfffe })?.reason, "WRITABLE_BY_OTHERS", "a file owned by another account");
});

test("MR-467 CLI trust anchors (POSIX): --tsa-chain, --log-key, --publisher-key, --expect-owner-keys in a group-writable folder or through a link are TRUSTED_FILE_UNSAFE; the same file safe is read (and judged on its content)", { skip: posixOnly }, (t) => {
  const home = temp(t, "mr467-cli-");
  const h = join(home, "h.jsonl");
  assert.equal(cli(["init", "--history", h]).status, 0);
  const cases = [
    ["--tsa-chain", (f) => ["anchor", "verify", "--log", "sigstore", "--tsa-chain", f, "--history", h], (r) => /--tsa-chain: the file needs the TSA's leaf certificate/.test(errOf(r).message ?? "")],
    ["--log-key", (f) => ["anchor", "verify", "--log-key", f, "--history", h], (r) => errOf(r).context?.reason === "LOG_KEY_INVALID"],
    ["--publisher-key", (f) => ["anchor", "verify", "--log", "sigstore", "--publisher-key", f, "--history", h], (r) => errOf(r).code === "KEY_UNAVAILABLE"],
    ["--expect-owner-keys", (f) => ["verify", "--no-remote", "--reason", "test: offline identity check", "--expect-owner-keys", f, "--history", h], (r) => errOf(r).code !== "USAGE" || errOf(r).context?.reason !== "TRUSTED_FILE_UNSAFE"],
  ];
  for (const [flag, args, judgedOnContent] of cases) {
    const safe = placed(t, "safe", { content: "not a key\n" });
    const r0 = cli(args(safe.file));
    assert.ok(judgedOnContent(r0), flag + ": a safe file is read and judged on its content: " + r0.stdout);
    const gw = placed(t, "gw", { dirMode: 0o770, content: "not a key\n" });
    const r1 = cli(args(gw.file));
    assert.deepEqual([errOf(r1).code, errOf(r1).context?.reason, errOf(r1).fields?.cause], ["USAGE", "TRUSTED_FILE_UNSAFE", "WRITABLE_BY_OTHERS"], flag + ": " + r1.stdout);
    assert.match(errOf(r1).message, new RegExp("^An argument is not valid: " + flag + ": this file is trusted|^" + flag + ": this file is trusted"), flag + ": " + r1.stdout);
    const link = join(safe.base, "link.txt"); fs.symlinkSync(safe.file, link);
    const r2 = cli(args(link));
    assert.deepEqual([errOf(r2).context?.reason, errOf(r2).fields?.cause], ["TRUSTED_FILE_UNSAFE", "LINK"], flag + " through a link: " + r2.stdout);
  }
  // /dev/stdin stays the operator's own pipe for the anchors that accept it.
  const piped = cli(["anchor", "verify", "--log", "sigstore", "--tsa-chain", "/dev/stdin", "--history", h], {}, { input: "not a certificate\n" });
  assert.match(errOf(piped).message ?? "", /--tsa-chain: the file needs the TSA's leaf certificate/, "/dev/stdin is read: " + piped.stdout);
});

test("MR-467 IRONTRELLIS_WITNESS_POLICY (POSIX): a policy in a group-writable folder or through a link refuses to open (WITNESS_UNREADABLE, cause WRITABLE_BY_OTHERS / LINK); a safe one opens", { skip: posixOnly }, (t) => {
  const home = temp(t, "mr467-wp-");
  const h = join(home, "h.jsonl");
  assert.equal(cli(["init", "--history", h]).status, 0);
  const policy = JSON.stringify({ witnesses: [] });
  const status = (file) => cli(["status", "--history", h], { IRONTRELLIS_WITNESS_POLICY: file });
  const safe = placed(t, "wp-safe", { fileMode: 0o644, content: policy });
  const ok = status(safe.file);
  assert.notEqual(errOf(ok).code, "WITNESS_UNREADABLE", "a safe policy opens: " + ok.stdout);
  const gw = placed(t, "wp-gw", { dirMode: 0o770, fileMode: 0o644, content: policy });
  const r1 = status(gw.file);
  assert.deepEqual([errOf(r1).code, errOf(r1).context?.reason, errOf(r1).context?.cause], ["WITNESS_UNREADABLE", "WITNESS_POLICY_UNREADABLE", "WRITABLE_BY_OTHERS"], r1.stdout);
  const link = join(safe.base, "policy-link.json"); fs.symlinkSync(safe.file, link);
  const r2 = status(link);
  assert.deepEqual([errOf(r2).code, errOf(r2).context?.cause], ["WITNESS_UNREADABLE", "LINK"], r2.stdout);
  // The file's own mode keeps its refusal as before (no cause).
  const own = placed(t, "wp-664", { fileMode: 0o664, content: policy });
  const r3 = status(own.file);
  assert.equal(errOf(r3).code, "WITNESS_UNREADABLE");
  assert.equal(errOf(r3).context?.cause, undefined, "the file's own group-writable mode: the refusal as before");
});

test("MR-467 item 4 (POSIX): the Vault tokenFile and caFile named by a reference are read under the rule; the token must be owner-only (READABLE_BY_OTHERS); refused before anything is sent", { skip: posixOnly }, async (t) => {
  const spec = (extra) => ({ kind: "vault-transit", address: "https://127.0.0.1:9", key: "k", keyVersion: 1, timeoutMs: 1000, ...extra });
  const why = async (s) => { try { await core.readVaultKey(s, {}); return "SENT"; } catch (e) { return [e.code, e.detail?.reason ?? e.context?.reason, e.detail?.trust ?? e.context?.trust].join(" "); } };
  const token = (mode, dirMode = 0o700) => placed(t, "tok", { fileMode: mode, dirMode, content: "hvs.token\n" }).file;
  assert.equal(await why(spec({ tokenFile: token(0o644) })), "SIGNER_FAILED TOKEN_FILE_UNSAFE READABLE_BY_OTHERS", "a token readable by others");
  assert.equal(await why(spec({ tokenFile: token(0o600, 0o770) })), "SIGNER_FAILED TOKEN_FILE_UNSAFE WRITABLE_BY_OTHERS", "a token in a group-writable folder");
  const ok = await why(spec({ tokenFile: token(0o600) }));
  assert.ok(!/TOKEN_FILE_UNSAFE/.test(ok), "an owner-only token passes the rule (the network then answers): " + ok);
  const ca = placed(t, "ca", { dirMode: 0o770, fileMode: 0o644, content: "-----BEGIN CERTIFICATE-----\n" }).file;
  assert.equal(await why(spec({ tokenFile: token(0o600), caFile: ca })), "SIGNER_FAILED CA_FILE_UNSAFE WRITABLE_BY_OTHERS", "a CA file in a group-writable folder");
  const caOk = placed(t, "ca-ok", { fileMode: 0o644, content: "-----BEGIN CERTIFICATE-----\n" }).file;
  assert.ok(!/CA_FILE_UNSAFE/.test(await why(spec({ tokenFile: token(0o600), caFile: caOk }))), "a public CA file 0644 in an owner-only folder passes");
});

test("MR-467 item 5, forced Windows (the profile rule through its seams, every host): --session-key outside the profile is KEY_UNAVAILABLE (reason OUTSIDE_PROFILE); inside, it is used", (t) => {
  const home = temp(t, "mr467-sess-home-"), outside = temp(t, "mr467-sess-out-");
  const env = { IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM: "win32", IRONTRELLIS_TEST_PROFILE_RULE_HOME: home };
  const h = join(home, "h.jsonl");
  const step = (args, e = env) => { const r = cli([...args, "--history", h], e); assert.equal(r.status, 0, args.join(" ") + ": " + r.stdout + r.stderr); return r; };
  step(["init"]); step(["agent", "create", "bea"]);
  const inside = join(home, "session.key.json");
  step(["session", "admit", "s1", "--agent", "bea", "--epoch", "1", "--key", "k1", "--expires", "+1h", "--new-key", inside]);
  const away = join(outside, "session.key.json"); fs.copyFileSync(inside, away); fs.chmodSync(away, 0o600);
  const authorize = (key) => cli(["authorize", "--actor", "bea", "--action", "read", "--resource", "doc:x", "--record-refusal", "--session", "s1", "--session-key", key, "--history", h], env);
  const refused = authorize(away);
  assert.deepEqual([errOf(refused).code, errOf(refused).context?.reason], ["KEY_UNAVAILABLE", "OUTSIDE_PROFILE"], refused.stdout);
  const used = authorize(inside);
  assert.notEqual(errOf(used).code, "KEY_UNAVAILABLE", "inside the profile the key is used: " + used.stdout);
});

test("MR-467 item 15, forced Windows (any host): readWhole refuses a last-component link by name (Windows opens through one); the real arm: a link this account can make", (t) => {
  const dir = temp(t, "mr467-rw-");
  const target = join(dir, "entry.json"); fs.writeFileSync(target, "{}\n");
  const link = join(dir, "link.json");
  let linked = true;
  try { fs.symlinkSync(target, link, "file"); } catch (error) { assert.deepEqual([process.platform, error.code], ["win32", "EPERM"], error.message); linked = false; }
  if (!linked) { t.diagnostic("this Windows account cannot make a file link (EPERM), and a junction cannot stand at a file's place: the premise only"); return; }
  const refusal = () => { try { readWhole(link); return "READ"; } catch (e) { return [e.code, e.message].join(" "); } };
  // Forced: the platform reports win32 and the open drops O_NOFOLLOW, as Windows' does.
  const platform = Object.getOwnPropertyDescriptor(process, "platform"), open = fs.openSync, NOFOLLOW = fs.constants.O_NOFOLLOW ?? 0;
  Object.defineProperty(process, "platform", { ...platform, value: "win32" });
  fs.openSync = function (p, flags, ...rest) { return open.call(this, p, typeof flags === "number" ? flags & ~NOFOLLOW : flags, ...rest); };
  syncBuiltinESMExports();
  let forced;
  try { forced = refusal(); } finally { Object.defineProperty(process, "platform", platform); fs.openSync = open; syncBuiltinESMExports(); }
  assert.equal(forced, "DISPOSITION_LOG_UNREADABLE " + link + " is not a regular file", "forced win32: refused by name, in the reader's own wording");
  assert.equal(refusal().startsWith("DISPOSITION_LOG_UNREADABLE") || /ELOOP|symbolic link/i.test(refusal()), true, "this host: refused as well");
});
// UNFINISHED(U-0024): Check the folders above key references and other named inputs (Linux and macOS) (docs/records/UNFINISHED.md).
// UNFINISHED(U-0025): Check the witness policy's owner and writers on Windows, and let an operator allow a gateway's own policy (docs/records/UNFINISHED.md).
