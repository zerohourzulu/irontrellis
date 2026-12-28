// Support for kept-history-planted.test.mjs: one process that loads the BUILT package as a user does (dist, no test condition).
//   build <json>   writes a history of about "bytes" bytes and prints the session's test key and the domain
//   write <json>   another writer: opens the owner's side of the same history, adds grants and ends
//   case <json>    a gateway's shared handle over the history: two calls, a tail if asked for, one changed byte, one more call
import { spawnSync } from "node:child_process";
import { closeSync, fstatSync, futimesSync, openSync, readSync, statSync, writeSync } from "node:fs";
import { fileURLToPath } from "node:url";

const MIB = 1024 * 1024;
const [mode, text] = process.argv.slice(2);
const input = JSON.parse(text);
const dist = (name) => import(new URL("../../dist/" + name, import.meta.url).href);
const core = await dist("index.js");
const { commitTerms, createSimulatedAdapter } = await dist("local.js");
const { createLocalAttemptOwner, createLocalDomain, openLocalOwner } = await dist("owner.js");
const { historyCheckOf, openGatewaySharedCore } = await dist("adapter.js");
const print = (value) => { writeSync(1, JSON.stringify(value) + "\n"); };
const config = (file, domain) => ({ historyFile: file, domain, owner: "operations", controller: "operator", now: () => 100, witness: false });
/** A grant of about 4.5 KB to an agent that no call here is about. */
const filler = (name) => ({ id: "filler:" + name, to: "other", actions: ["read"], resources: Array.from({ length: 32 }, (_, i) => ("pad:" + name + ":" + i + ":").padEnd(128, "x")), expiresAt: 9_000 });

if (mode === "build") {
  const domain = createLocalDomain(), owner = await createLocalAttemptOwner(config(input.file, domain));
  await owner.createAgent({ id: "bea" });
  await owner.createAgent({ id: "other" });
  await owner.createRole({ id: "reviewer" });
  await owner.appoint({ agent: "bea", role: "reviewer", tenure: "shift:1", number: 1 });
  const pair = core.generateKeyPair("ed25519", "planted-session");
  await owner.admitRuntime({ session: "session:1", agent: "bea", epoch: 1, key: "key:1", credential: pair.credential, expiresAt: 10_000 });
  await owner.grant({ id: "read", to: "bea", actions: ["read"], resources: ["incident:42"], expiresAt: 9_000 });
  for (let i = 0; statSync(input.file).size < input.bytes; i += 1) await owner.grant(filler("a" + i));
  owner.close();
  print({ domain, privateKey: pair.privateKey, bytes: statSync(input.file).size });
} else if (mode === "write") {
  const owner = openLocalOwner(config(input.file, input.domain));
  for (let i = 0; i < input.grants; i += 1) await owner.grant(filler("b" + i));
  await owner.flush();
  owner.close();
} else if (mode === "case") {
  const { file, domain, tail, at, when } = input;
  const pair = core.keyPairFromPrivateKey("ed25519", "planted-session", input.privateKey);
  const shared = await openGatewaySharedCore({ ...config(file, domain), session: "session:1", signHash: core.signHashWith(pair) });
  const simulator = createSimulatedAdapter();
  let sent = 0, whileOut;
  const adapter = { adapterProfile: simulator.adapterProfile, submit(request) { sent += 1; whileOut?.(); return simulator.submit(request); }, reconcile: (request) => simulator.reconcile(request) };
  const hooks = { resumeUndispatched: true, noDispatchStart: () => true, async beforeInvoke() { return { status: "READY" }; } };
  const call = (n) => shared.run({ id: "operation:" + n, intentId: "intent:" + n, action: "read", resource: "incident:42", role: "reviewer", tenure: "shift:1", termsCommitment: commitTerms({ subject: "planted " + n }) }, adapter, hooks);
  const size = () => statSync(file).size;
  const warm = [(await call(1)).invocation.status, (await call(2)).invocation.status];
  const from = size();
  if (tail === "own") warm.push((await call(3)).invocation.status);
  if (tail === "other" || tail === "other, unread") {
    const r = spawnSync(process.execPath, [fileURLToPath(import.meta.url), "write", JSON.stringify({ file, domain, grants: 40 })], { stdio: ["ignore", "inherit", "inherit"] });
    if (r.status !== 0) throw new Error("the other writer failed: " + r.status);
  }
  // Two checks: the first takes the other writer's tail in, the second covers it.
  if (tail !== "other, unread") for (let i = 0; i < 2; i += 1) shared.permission({ action: "read", resource: "incident:42" });
  const before = historyCheckOf(shared), to = size();
  const border = Math.ceil(from / MIB) * MIB;
  const offsets = { nothing: undefined, "first byte": 0, "last byte": to - 1, "last byte of a page": 4095, "first byte of a page": 4096, "last byte of a piece": MIB - 1, "first byte of a piece": MIB,
    "last byte before the tail": from - 1, "first byte of the tail": from, "middle of the tail": from + ((to - from) >> 1), "last byte of a piece in the tail": border - 1, "first byte of a piece in the tail": border };
  if (!Object.hasOwn(offsets, at)) throw new Error("no such place: " + at);
  const offset = offsets[at];
  if (offset !== undefined && !(offset >= 0 && offset < to)) throw new Error("the place lies outside the file: " + offset + " of " + to);
  if (/in the tail$/.test(at) && !(border - 1 > from && border < to)) throw new Error("the tail crosses no piece border: " + from + ", " + to);
  /** One byte changed in place: the same file, the same length, the modification time put back. */
  const plant = () => {
    if (offset === undefined) return;
    const fd = openSync(file, "r+"), byte = Buffer.alloc(1);
    try {
      const st = fstatSync(fd);
      if (readSync(fd, byte, 0, 1, offset) !== 1) throw new Error("nothing read at " + offset);
      byte[0] ^= 1;
      writeSync(fd, byte, 0, 1, offset);
      futimesSync(fd, st.atime, st.mtime);
    } finally { closeSync(fd); }
  };
  sent = 0;
  let status, refusal, admission;
  try {
    if (when === "permission") { plant(); status = shared.permission({ action: "read", resource: "incident:42" }).decision ?? "ANSWERED"; }
    else {
      if (when === "call") plant(); else whileOut = plant;
      const answer = await call(9);
      status = answer.invocation.status;
      admission = answer.admission?.status ?? answer.status;
    }
  } catch (error) { refusal = error?.code ?? String(error); }
  print({ warm, before: { how: before?.how, reason: before?.reason, bytes: before?.bytes }, size: to, tail: to - from, offset, status, admission, refusal, sent, written: size() - to, after: historyCheckOf(shared)?.how });
  try { await shared.close(); } catch { /* the history is damaged by then */ }
} else throw new Error("mode: build, write or case");
