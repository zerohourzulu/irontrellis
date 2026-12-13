// Batch 15, GW4 (Astra 20261213T044201Z): a second process on the Windows acquisition branch (windows-contention.mjs), for
// rc31-windows-contention.test.mjs. Run with --conditions=irontrellis-test (inherited NODE_OPTIONS). argv: <storage>.
// It stays alive between steps; the parent drives it over IPC: { op: "acquire", inject? } | "owned" | "release" | "recover"
// | "exit". Each reply carries this process's pid.
import { attempt, recover, release, selectWindowsBranch, summary, candidates, onWindowsBranch } from "./windows-contention.mjs";

selectWindowsBranch();
const [storage] = process.argv.slice(2);
let lease;
process.on("message", (m) => {
  let reply;
  try {
    if (m.op === "acquire") { const r = attempt(storage, { inject: m.inject }); lease = r.lease; reply = summary(r); }
    else if (m.op === "owned") { onWindowsBranch(() => lease.assertOwned()); reply = { owned: true }; }
    else if (m.op === "release") { release(lease); lease = undefined; reply = { released: true, candidates: candidates(storage) }; }
    else if (m.op === "recover") reply = recover(storage);
    else if (m.op === "exit") { process.disconnect(); return; }
  } catch (error) { reply = { failed: String(error?.code ?? error) }; }
  process.send({ pid: process.pid, ...reply });
});
process.send({ ready: process.pid });
