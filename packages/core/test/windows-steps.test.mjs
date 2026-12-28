// What a Windows user is told to do next, shown on any host through the platform seams (nothing here starts a Windows program).
// WIN-1: the approve step names the account that was refused. Without --account the command approves the account that runs it,
// usually another one: the administrator's. The rotation was then refused again, with the same step.
import test from "node:test";
import assert from "node:assert/strict";
import { connect } from "node:net";
import { duplexPair } from "node:stream";
import { fakeKey, scratchDir, startFakeAgent } from "./helpers/ssh-agent.mjs";
const sc = await import("./support/f24-scenarios.mjs");
const { SID, OTHER_SID } = await import("./support/f24-standin.mjs");
const wr = await import("../src/windows-rotation.ts");
const custody = await import("../src/custody/index.ts");
const { setAgentConnectorForTests } = await import("#test-seams");
const { generateKeyPair, suiteFor } = await import("../src/crypto/suites.ts");
test.after(() => sc.cleanup());

const NAMED = ` --account ${SID}. That is the account F24HOST\\op.`;
/** The approval that the administrator's own literal run of the old step wrote: valid, and for the administrator only. */
const administratorOnly = { injected: true, standIn: { approval: { records: [{ account: OTHER_SID, accountName: "F24HOST\\admin" }] } } };
const step = (error) => wr.rotationBlockedText(error.detail).nextStep;

test("WIN-1: an approval for the administrator's own account does not cover the user, and the next step names the user's account (preparation)", async () => {
  const o = await sc.rotate(administratorOnly);
  assert.deepEqual([o.error?.token, o.error?.stage], ["HELPER_NOT_APPROVED", "preparation"], "the approval check stays as it is");
  assert.equal(o.statements, 0, "no witness was asked");
  assert.ok(step(o.error).includes(`approve-helper --history ${o.historyFile}${NAMED}`), step(o.error));
  assert.ok(step(o.error).endsWith(" Then run this command again. irontrellis doctor shows the state of the approval."), step(o.error));
  // The two surfaces that print it: irontrellis (text) and irontrellis-mcp-ops.
  const { completeRefusal } = await import("../../mcp-gateway/src/refusal-complete.ts");
  const refusal = wr.rotationBlocked("HELPER_NOT_APPROVED", "preparation", o.historyFile, o.error.detail);
  assert.ok((await sc.cliText(refusal)).includes("  Next: " + step(o.error) + "\n"));
  assert.equal(completeRefusal(refusal, { operation: "inspect" }).nextStep, step(o.error));
});

test("WIN-1: the same at publication, and in doctor's fix", async () => {
  // Another opening of a rotation whose approval was withdrawn before it was sealed: refused at publication.
  const o = await sc.rotate({ injected: true, preset: "staleCovered", rerunStandIn: { approval: { records: [{ tomb: "2" }] } } });
  assert.deepEqual([o.rerun?.token, o.rerun?.stage], ["HELPER_NOT_APPROVED", "publication"]);
  assert.ok(step(o.rerun).includes(NAMED), step(o.rerun));
  const d = await sc.doctor(administratorOnly);
  const f = d.findings.find((x) => x.code === "WINDOWS_HELPER_NOT_APPROVED");
  assert.ok(f?.fix.endsWith(NAMED), JSON.stringify(f));
});

test("WIN-1: a printed step never approves every account: anything but a SID leaves the step without --account", () => {
  for (const sid of ["*", "", "S-1-5-21-1 --any-account", "F24HOST\\op"]) {
    const text = wr.rotationBlockedText(wr.rotationBlocked("HELPER_NOT_APPROVED", "preparation", "C:\\h\\history.jsonl", { approveFor: { sid, name: "*" } }).detail);
    assert.equal(text.nextStep, wr.WINDOWS_APPROVE_STEP.replace("<path>", "C:\\h\\history.jsonl") + " Then run this command again. irontrellis doctor shows the state of the approval.", JSON.stringify(sid));
  }
});

// WIN-3: Git Bash sets SSH_AUTH_SOCK to a socket file of its own agent. Node on Windows opens named pipes only, so every owner
// signature failed while the Windows agent held the key.
const PIPE = "\\\\.\\pipe\\openssh-ssh-agent", GIT_BASH = "/tmp/ssh-AbCdEf123456/agent.1234", HASH = `0x${"5a".repeat(32)}`;
/** The Windows side: SSH_AUTH_SOCK is Git Bash's; the default pipe answers through `fake` (none: ENOENT), and nothing else does. */
function gitBash(t, fake) {
  const opened = [], saved = process.env.SSH_AUTH_SOCK;
  process.env.SSH_AUTH_SOCK = GIT_BASH;
  // The pipe is a pair of streams in this process: no listening socket, so the rows run in a sandbox and on Windows alike.
  setAgentConnectorForTests((path) => {
    opened.push(path);
    if (path !== PIPE || fake === undefined) return connect("/nonexistent/irontrellis-no-agent");
    const [mine, theirs] = duplexPair();
    fake.server.emit("connection", theirs);
    return mine;
  }, { platform: "win32" });
  t.after(() => { setAgentConnectorForTests(undefined); if (saved === undefined) delete process.env.SSH_AUTH_SOCK; else process.env.SSH_AUTH_SOCK = saved; });
  return opened;
}
const signerOf = (key, spec = {}) => custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey: key.pair.credential, signer: { kind: "ssh-agent", ...spec } }));

test("WIN-3: on Windows SSH_AUTH_SOCK counts only when it names a pipe; a socket in the key reference stays as given", () => {
  for (const value of [GIT_BASH, "C:\\Users\\op\\agent.sock", "x", "\\\\server\\share\\agent.sock"]) assert.equal(custody.agentSocketPath({}, { SSH_AUTH_SOCK: value }, "win32"), PIPE, value);
  for (const value of ["\\\\.\\pipe\\custom", "//./pipe/custom", "\\\\?\\PIPE\\custom"]) assert.equal(custody.agentSocketPath({}, { SSH_AUTH_SOCK: value }, "win32"), value);
  assert.equal(custody.agentSocketPath({ socket: GIT_BASH }, {}, "win32"), GIT_BASH, "the reference's own socket is not judged");
  assert.equal(custody.agentSocketPath({}, { SSH_AUTH_SOCK: GIT_BASH }, "linux"), GIT_BASH, "elsewhere nothing changes");
});

test("WIN-3: with Git Bash's SSH_AUTH_SOCK the owner key in the Windows agent signs; an agent without that key, or a dead socket in the reference, stays a refusal", async (t) => {
  const mine = fakeKey(generateKeyPair), other = fakeKey(generateKeyPair);
  const fake = await startFakeAgent(t, scratchDir(t), { keys: [mine], listen: false });
  const opened = gitBash(t, fake);
  const signature = await signerOf(mine).signHash(HASH);
  assert.equal(suiteFor("ed25519").verify(HASH, signature, mine.pair.credential), true);
  assert.deepEqual(opened, [PIPE]);
  await assert.rejects(signerOf(other).signHash(HASH), (e) => e.code === "KEY_UNAVAILABLE" && e.detail?.reason === "KEY_NOT_IN_AGENT");
  await assert.rejects(signerOf(mine, { socket: "\\\\.\\pipe\\gone" }).signHash(HASH), (e) => e.code === "SIGNER_FAILED" && e.detail?.reason === "UNREACHABLE" && !/service|SSH_AUTH_SOCK is/.test(e.message));
  assert.equal(opened.at(-1), "\\\\.\\pipe\\gone", "never the default pipe instead");
  assert.equal(fake.requests.length, 1, "one signature was asked for in all: the first");
});

test("WIN-3: when nothing answers at the default pipe, the refusal names the pipe and the service, not SSH_AUTH_SOCK", async (t) => {
  gitBash(t);
  await assert.rejects(signerOf(fakeKey(generateKeyPair)).signHash(HASH), (e) => {
    assert.equal(e.detail?.reason, "UNREACHABLE");
    assert.ok(e.message.startsWith(`cannot talk to the ssh-agent at ${PIPE}: ENOENT`), e.message);
    assert.match(e.message, /Get-Service ssh-agent \| Set-Service -StartupType Automatic; Start-Service ssh-agent/);
    assert.doesNotMatch(e.message, /SSH_AUTH_SOCK/);
    return true;
  });
});
