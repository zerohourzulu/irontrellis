// What the irontrellis command tells a Windows user to do next, shown on any host: process.platform reports "win32" in the child
// (support/as-win32.mjs), the file system stays this host's. Whether icacls and the ssh-agent service do what the printed
// commands ask can only be seen on Windows. Build first (pnpm build).
import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { runBounded } from "./support/bounded-child.mjs";
import { tracked } from "./support/tmp.mjs";
import { commandSignerScript } from "../../core/test/helpers/ssh-agent.mjs";

const here = fileURLToPath(new URL(".", import.meta.url));
const BIN = resolve(here, "../bin/irontrellis.mjs");
const AS_WIN32 = pathToFileURL(resolve(here, "support/as-win32.mjs")).href;
const { platformFindings } = await import("../dist/doctor.js");
const run = (args, before = []) => runBounded(process.execPath, [...before, BIN, ...args], { env: { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "" } });
const asWindows = (args) => run(args, process.platform === "win32" ? [] : ["--import", AS_WIN32]);
const scratch = (t) => {
  const dir = realpathSync(tracked(mkdtempSync(join(tmpdir(), "irontrellis-winsteps-"))));
  t.after(() => rmSync(dir, { recursive: true, force: true, maxRetries: 10 }));
  return dir;
};
const quoted = (p) => `'${p}'`;

// WIN-2: the step was a cmd command (%USERNAME% stays as it is in PowerShell) that set the list of ONE key file. The next key change
// writes a new file, which takes the folder's list, so the protection was gone and nothing said so.
test("WIN-2: doctor's step for key files on Windows is PowerShell's, protects the folder, and says what a new key file takes over", async (t) => {
  const history = join(scratch(t), "h.jsonl");
  const init = await run(["init", "--history", history]);
  assert.equal(init.code, 0, init.stdout + init.stderr);
  const doctor = await asWindows(["doctor", history, "--offline", "--json"]);
  const { fix } = JSON.parse(doctor.stdout).findings.find((f) => f.code === "PLATFORM_WIN32_MODES_OFF");
  assert.doesNotMatch(fix, /%/, "no cmd variable");
  const folder = quoted(dirname(history));
  assert.ok(fix.includes(`icacls ${folder} /grant:r "$(whoami):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'; if ($?) { icacls ${folder} /inheritance:r }`), fix);
  assert.match(fix, /in PowerShell/);
  assert.match(fix, /before keys are made/);
  assert.match(fix, /A new key file takes the folder's list, also at every key change/);
  assert.ok(fix.indexOf(`Check its access list first: icacls ${folder}.`) >= 0 && fix.indexOf("loses it") < fix.indexOf("/grant:r"), "the check and the loss stand before the command: " + fix);
  assert.match(fix, /The next step grants this account, SYSTEM and administrators access\. Check for unwanted explicit entries separately\./, "the step does not say that nobody else has access");
});

test("WIN-2: key files that exist are named one by one; a file that only begins alike, or does not exist, is never named", async (t) => {
  const dir = scratch(t), history = join(dir, "case"), key = history + ".owner-key.json", next = history + ".owner-next-key.json";
  const fixOf = () => platformFindings("win32", undefined, history)[0].fix;
  for (const name of ["case2", "case2.owner-key.json", "case2.owner-next-key.json", "case-notes", "case.owner-key.json.bak"]) writeFileSync(join(dir, name), "{}");
  assert.doesNotMatch(fixOf(), /Review each/, "no key file of this history yet");
  writeFileSync(key, "{}");
  assert.ok(fixOf().includes(`Review each existing key file separately before changing its permissions: icacls ${quoted(key)}. `), fixOf());
  writeFileSync(next, "{}");
  assert.ok(fixOf().includes(`: icacls ${quoted(key)}; icacls ${quoted(next)}. `), fixOf());
  assert.doesNotMatch(fixOf(), /case2|case-notes|\.bak/);
  assert.doesNotMatch(fixOf().replace(/'\*S-1-5-[0-9-]+:/g, ""), /\*/, "a \"*\" stands only before a SID");
});

test("WIN-2: the step never names a whole disk, and quotes a path as PowerShell does", () => {
  const fixOf = (history) => platformFindings("win32", undefined, history)[0].fix;
  assert.ok(fixOf("C:\\Users\\it's\\h.jsonl").includes("icacls 'C:\\Users\\it''s' /grant:r"), fixOf("C:\\Users\\it's\\h.jsonl"));
  for (const history of [undefined, "C:\\h.jsonl"]) assert.ok(fixOf(history).includes("icacls <folder of the history> /grant:r") && !fixOf(history).includes("'C:"), fixOf(history));
});

test("brief --ack whose record file failed at closing says that the mark is not certain, never that nothing was recorded", async () => {
  const { describe } = await import("../dist/messages.js");
  const text = (context) => describe("BRIEFING_NOT_ACKNOWLEDGED", undefined, { reason: "STORE_NOT_WRITABLE", ...context });
  assert.match(text({ unconfirmed: true }), /^The mark was written, but closing the record file failed, so it is not certain that it was kept\. Run irontrellis brief --ack again/);
  assert.doesNotMatch(text({ unconfirmed: true }), /Nothing was recorded/);
  assert.match(text({}), /Nothing was recorded/, "a line that was not written: as before");
});

// WIN-3 (a): the Windows agent is a service that is off by default, so the printed ssh-add failed.
test("WIN-3: the printed steps after signer to-ssh turn the Windows agent's service on before ssh-add; elsewhere there is no such step", async (t) => {
  const dir = scratch(t), history = join(dir, "h.jsonl");
  const init = await run(["init", "--history", history]);
  assert.equal(init.code, 0, init.stdout + init.stderr);
  const steps = async (how, name) => { const r = await how(["signer", "to-ssh", "--key", "current", "--history", history, "--out", join(dir, name)]); assert.equal(r.code, 0, r.stdout + r.stderr); return r.stdout; };
  const windows = await steps(asWindows, "a.ssh");
  const service = windows.indexOf("Get-Service ssh-agent | Set-Service -StartupType Automatic; Start-Service ssh-agent\n");
  assert.ok(service > -1 && service < windows.indexOf("\nssh-add "), windows);
  assert.match(windows, /in PowerShell opened as administrator/);
  if (process.platform !== "win32") assert.doesNotMatch(await steps(run, "b.ssh"), /Start-Service/);
});

test("on Windows signer to-ssh and signer ref say what protects the written file, and no POSIX mode; elsewhere the mode, as before", async (t) => {
  const dir = scratch(t), history = join(dir, "h.jsonl");
  assert.equal((await run(["init", "--history", history])).code, 0);
  const key = JSON.parse((await run(["signer", "to-ssh", "--key", "current", "--history", history, "--out", join(dir, "0.ssh"), "--json"])).stdout).sshPublicKey;
  const commands = (n) => [["signer", "to-ssh", "--key", "current", "--history", history, "--out", join(dir, n + ".ssh")], ["signer", "ref", "--signer", "ssh-agent", "--public-key", key, "--out", join(dir, n + ".ref.json")]];
  for (const args of commands("windows")) {
    const r = await asWindows(args);
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /its folder's access list decides who can read it/);
    assert.doesNotMatch(r.stdout, /0600/);
  }
  if (process.platform !== "win32") for (const args of commands("posix")) assert.match((await run(args)).stdout, /mode 0600/);
});

test("doctor on Windows asks for an access list, not a mode, when the owner key file cannot be read; elsewhere the mode, as before", async (t) => {
  const history = join(scratch(t), "h.jsonl");
  assert.equal((await run(["init", "--history", history])).code, 0);
  writeFileSync(history + ".owner-key.json", "not a key", { mode: 0o600 });
  const fix = async (runner) => JSON.parse((await runner(["doctor", history, "--offline", "--json"])).stdout).findings.find((f) => f.code === "KEY_FILE_UNREADABLE")?.fix;
  assert.match(String(await fix(asWindows)), /^restore the owner key file, from a copy of it \(a next-key file is not one\), or the reference \(readable by this user through its access list\)/);
  if (process.platform !== "win32") assert.match(String(await fix(run)), /^restore the owner key file, from a copy of it \(a next-key file is not one\), or the reference \(0600, owned by this user\)/);
});

test("the new key file of an unfinished key change: on Windows the access list, elsewhere mode and owner; a missing file is never called unusable", async () => {
  const text = async (before) => {
    const script = `const { describe, keyChangeStep } = await import(${JSON.stringify(new URL("../dist/messages.js", import.meta.url).href)});
      const of = (keyFileGone) => { const c = { reason: "ROTATION_PENDING", keyFile: "C:/h/case.owner-key.pending.json", keyFileGone }; return describe("WITNESS_UNAVAILABLE", undefined, c) + " NEXT " + keyChangeStep(c); };
      console.log(JSON.stringify([of(false), of(true)]));`;
    const r = await runBounded(process.execPath, [...before, "--input-type=module", "-e", script], { env: { ...process.env } });
    assert.equal(r.code, 0, r.stderr);
    return JSON.parse(r.stdout);
  };
  const [unusable, gone] = await text(process.platform === "win32" ? [] : ["--import", AS_WIN32]);
  assert.match(unusable, /cannot confirm or use a new key file that belongs to it \(its access list or its content\)/);
  assert.match(unusable, /NEXT Put "C:\/h\/case\.owner-key\.pending\.json" right \(its own content, and an access list that lets the account that runs IronTrellis read it and keeps other accounts out\), then run irontrellis witness sync\. If it is beyond repair, move it to a private folder and keep it there, then run irontrellis witness sync when every witness answers: it drops this key change, and the key in force stays\.$/);
  assert.doesNotMatch(unusable, /0600|its owner|owned by/);
  assert.match(gone, /NEXT Put "C:\/h\/case\.owner-key\.pending\.json" back if you have a trusted copy/);
  assert.doesNotMatch(gone, /cannot confirm or use|access list/);
  if (process.platform !== "win32") assert.match((await text([]))[0], /right \(its own content, mode 0600, owned by the user that runs IronTrellis\)/);
});

// On Windows a key reference is used only from inside the account's own profile folder (Core custody/profile.ts). signer ref wrote one
// anywhere, printed a test command for it, and that command's refusal called the key file "missing or unreadable".
const PLACE_RULE = "On Windows a key reference, and every file it names, is used only from inside your own profile folder, with no link or junction on the path.";
test("a key reference outside the profile folder: the refusal names the rule, and both ways out work; exit code, code and reason as before", async (t) => {
  const dir = scratch(t), home = join(dir, "home"), away = join(dir, "away");
  for (const d of [home, away]) mkdirSync(d, { mode: 0o700 });
  const env = { ...process.env, NO_COLOR: "1", IRONTRELLIS_HOOK_CONFIG: "", IRONTRELLIS_TEST_PROFILE_RULE_PLATFORM: "win32", IRONTRELLIS_TEST_PROFILE_RULE_HOME: home };
  const ruled = (args) => runBounded(process.execPath, [BIN, ...args], { env });
  const ok = async (args) => { const r = await ruled(args); assert.equal(r.code, 0, args.join(" ") + ": " + r.stdout + r.stderr); return r; };
  const refusal = async (args) => {
    const r = await ruled([...args, "--json"]), said = await ruled(args), { error } = JSON.parse(r.stdout);
    assert.deepEqual([r.code, said.code, error.code, error.context.reason, error.outcome], [1, 1, "KEY_UNAVAILABLE", "OUTSIDE_PROFILE", "Nothing was changed."], r.stdout);
    assert.ok(said.stderr.includes(PLACE_RULE) && said.stderr.includes("  Next: " + error.nextStep), said.stderr);
    assert.doesNotMatch(r.stdout + said.stderr, /missing or unreadable|available to this user/);
    return error;
  };
  const history = join(away, "h.jsonl"), key = history + ".owner-key.json", original = join(dir, "original.json");
  await ok(["init", "--history", history]);
  const pub = JSON.parse((await ok(["signer", "to-ssh", "--key", "current", "--history", history, "--out", join(dir, "0.ssh"), "--json"])).stdout).sshPublicKey;
  renameSync(key, original);
  // The signer is a command, so that it signs on every host.
  const material = JSON.parse(readFileSync(original, "utf8"));
  const signer = { kind: "command", argv: [process.execPath, commandSignerScript(dir, material.privateKey, "ok", "sign.mjs")] };
  const reference = (by) => JSON.stringify({ version: "irontrellis-owner-key-ref/1", keyId: material.keyId, scheme: "ed25519", publicKey: material.credential, signer: by });
  writeFileSync(key, reference(signer), { mode: 0o600 });

  for (const args of [["signer", "test", "--ref", key], ["signer", "test", "--key", "current", "--history", history], ["agent", "create", "bea", "--history", history]]) {
    const error = await refusal(args);
    assert.match(error.nextStep, /^If the reference lies beside its history: stop everything that uses the history, move the history with every file beside it whose name begins with the history's name into your profile folder/);
    assert.match(error.nextStep, /or put the owner key file itself back in the reference's place\. Any other reference: write it again inside your profile folder \(irontrellis signer ref\)/);
  }
  // Way out 1: the key file itself in the reference's place is used where it is.
  renameSync(key, join(dir, "ref.json")); copyFileSync(original, key); chmodSync(key, 0o600);
  await ok(["agent", "create", "bea", "--history", history]);
  // Way out 2: the history, with every file whose name begins with its name, inside the profile folder.
  rmSync(key); renameSync(join(dir, "ref.json"), key);
  for (const name of readdirSync(away)) { assert.ok(name.startsWith("h.jsonl"), name); renameSync(join(away, name), join(home, name)); }
  const moved = join(home, "h.jsonl");
  assert.equal(JSON.parse((await ok(["signer", "test", "--key", "current", "--history", moved, "--json"])).stdout).standing, "an owner key in force");
  await ok(["agent", "create", "ben", "--history", moved]);
  await ok(["verify", "--history", moved]);

  // The file a reference names lies outside: its kind is said, never its path.
  const named = join(home, "vault.json"), token = join(away, "the-token");
  writeFileSync(token, "t", { mode: 0o600 });
  writeFileSync(named, reference({ kind: "vault-transit", address: "https://127.0.0.1:1", mount: "transit", key: "owner", keyVersion: 1, tokenFile: token }), { mode: 0o600 });
  const field = await refusal(["signer", "test", "--ref", named]);
  assert.match(field.message, /The token file that this reference names breaks this rule, so the reference was not used\./);
  assert.match(field.nextStep, /^Put the token file inside your profile folder/);
  assert.doesNotMatch(JSON.stringify(field), /the-token/);
  // The same file given on the command line, before a reference exists.
  const given = await ruled(["signer", "ref", "--signer", "vault-transit", "--vault-addr", "https://127.0.0.1:1", "--vault-key", "owner", "--vault-token-file", token, "--public-key", pub, "--out", join(home, "new.json"), "--json"]);
  const flag = JSON.parse(given.stdout).error;
  assert.deepEqual([given.code, flag.code, flag.context.reason], [1, "SIGNER_FAILED", "OUTSIDE_PROFILE"], given.stdout);
  assert.match(flag.nextStep, /^On Windows the token file and the CA file are read only from inside your own profile folder/);
});

test("on Windows signer ref, signer to-ssh and doctor say where a key reference may lie before the owner acts; elsewhere they don't", async (t) => {
  const dir = scratch(t), history = join(dir, "h.jsonl");
  assert.equal((await run(["init", "--history", history])).code, 0);
  const said = async (how, args) => { const r = await how(args); assert.equal(r.code, 0, r.stdout + r.stderr); return r.stdout; };
  const toSsh = (n) => ["signer", "to-ssh", "--key", "current", "--history", history, "--out", join(dir, n + ".ssh")];
  const key = JSON.parse(await said(run, [...toSsh("0"), "--json"])).sshPublicKey;
  const ref = (n) => ["signer", "ref", "--signer", "ssh-agent", "--public-key", key, "--out", join(dir, n + ".ref.json")];
  const ssh = await said(asWindows, toSsh("windows")), place = quoted(history + ".owner-key.json");
  const rule = ssh.indexOf(`${PLACE_RULE} If ${place} is elsewhere, stop here and destroy this export.`);
  assert.ok(rule > -1 && rule < ssh.indexOf("\nssh-keygen -p") && rule < ssh.indexOf("Keep the original file"), ssh);
  const written = await said(asWindows, ref("windows"));
  assert.ok(written.indexOf(PLACE_RULE + " Anywhere else it is refused.") > -1 && written.indexOf(PLACE_RULE) < written.indexOf("\nirontrellis signer test --ref"), written);
  const { fix } = platformFindings("win32", undefined, "C:\\work\\h.jsonl")[0];
  assert.match(fix, /before keys are made\. If a signer will hold the owner key, it must be inside the profile folder of the account that signs: Windows accepts a key reference only there\. Check its access list first/);
  if (process.platform !== "win32") for (const args of [toSsh("posix"), ref("posix")]) assert.doesNotMatch(await said(run, args), /On Windows|profile folder/);
});
