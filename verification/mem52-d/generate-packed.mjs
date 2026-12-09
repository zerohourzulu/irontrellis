// M64 port of S8 leg B edition 03. Count every close and use an exact final partial cycle.
// S8 leg B, edition 03 (Builder, 12 Nov 2026; AT-M46 / B3-E-02 leg B, run on .129 by Coordinator ruling 031054Z, on the head
// with the PACKCLOSE correction and PERCALL-01). Edition 02 plus: grows until at least TARGET items are packed (the time budget
// is only a safety stop); after every close it records the close's duration, every PACK_AT_CLOSE_DEFERRED notice, and stops at
// once on a PACK_AT_CLOSE_SKIPPED notice or a lease file left after the CLI exits (a stale lease); at the end it checks that
// packed/ holds no pending or temporary name, then measures snapshot and verify (wait4 peaks) and keeps their raw output.
//   node s8-pack-03.mjs <built tree> <work dir> <target packed items> <safety minutes>
// Edition 02's text follows.
// Snapshot /2 S8 leg 2, edition 02 (Builder, 11 Nov 2026; the Coordinator's go): real exactly-once pack at close.
// Edition 01 waited at most 60 s for each CLI to exit after close; at cycle ~75 a close took longer (pack at close grew with
// the packed segments), the next CLI refused HOST_ALREADY_OWNED and the driver crashed, killing the packing CLI. Edition 02
// waits up to 15 min for each exit, records every close's duration (client close to CLI exit) and stops cleanly on a refusal.
// One exactly-once demo case (createDemoCase {mode: "exactly-once"}, version set 2.4 with its storage recovery). Each cycle
// writes a gateway.json with 32 new operations (business keys s8:<cycle>:<n>, the demo's create_ticket shape), starts the real
// CLI gateway (dist/cli.js --config) under an MCP client, calls all 32, closes: the CLI packs at close under its own lease.
// Cycles repeat until the time budget ends. Then `irontrellis-mcp-ops snapshot --config` and `verify` run as separate
// processes under bench/rss.py (peak RSS each). Key bytes are never read or printed.
//   node s8-pack-01.mjs <built tree> <work dir> <minutes>
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
const [tree, work, targetArg, minutes] = process.argv.slice(2), TARGET = Number(targetArg);
const pkg = join(tree, "packages/mcp-gateway"), req = createRequire(join(pkg, "package.json"));
const { Client } = await import(pathToFileURL(req.resolve("@modelcontextprotocol/client")).href);
const { StdioClientTransport } = await import(pathToFileURL(req.resolve("@modelcontextprotocol/client/stdio")).href);
const { createDemoCase } = await import(join(pkg, "dist/demo.js"));
const { parseIndex } = await import(join(pkg, "dist/pack-format.js"));
const { LOCK_FILE } = await import(join(pkg, "dist/operations.js"));
if (!tree || !work || (!Number.isSafeInteger(TARGET) || TARGET < 1) || !(Number(minutes) > 0)) throw new Error("usage: tree work target minutes");
if (existsSync(work)) throw new Error(`${work} exists`);
mkdirSync(work, { mode: 0o700 });
const caseDir = join(work, "case"), snaps = join(work, "snaps"); mkdirSync(snaps, { mode: 0o700 });
const f = await createDemoCase(caseDir, { mode: "exactly-once", versionSet: "2.4" });
const base = JSON.parse(readFileSync(f.configFile, "utf8")), ticket = base.operations.find((o) => o.name === "create_incident_ticket");
if (!base.storageSlot || !base.storageId) throw new Error("fixture has no recovered storage binding");
// The demo's one-hour session can expire during the 313 real gateway cycles.
const { generateKeyPair } = await import(join(tree, "packages/core/dist/index.js"));
const worker = generateKeyPair("ed25519", "key:pack-worker");
const expiresAt = Date.now() + (Number(minutes) + 60) * 60_000;
base.session = "pack-worker";
base.keyFile = join(caseDir, "pack-worker.key");
ticket.role = "pack-analyst";
ticket.tenure = "pack-shift";
await f.owner.createAgent({id: "pack-agent"});
await f.owner.createRole({id: ticket.role});
await f.owner.appoint({agent: "pack-agent", role: ticket.role, tenure: ticket.tenure, number: 1});
await f.owner.admitRuntime({agent: "pack-agent", session: base.session, epoch: 1, key: "key:pack-worker", credential: worker.credential, expiresAt});
await f.owner.grant({id: "pack-write", to: "pack-agent", actions: ["create-ticket", "create_ticket"], resources: ["queue:incident"], expiresAt});
writeFileSync(base.keyFile, worker.privateKey + "\n", { mode: 0o600, flag: "wx" });
const packed = join(f.config.storage, "packed"), line = (o) => console.log(JSON.stringify({ at: new Date().toISOString(), ...o }));
const packedItems = () => (existsSync(packed) ? readdirSync(packed).filter((n) => n.endsWith(".index.json")).reduce((s, n) => s + parseIndex(readFileSync(join(packed, n))).items.length, 0) : 0);
const deadline = Date.now() + Number(minutes) * 60_000, t0 = Date.now();
let cycle = 0, calls = 0, stderrTail = "";
const correctnessOnly=process.env.MEM52_CORRECTNESS_ONLY==="1";
const closes = [], deferrals = [];
let packedNow = 0, stopReason = "TARGET";
line({ start: true, storageSlot: base.storageSlot ?? null, history: f.local.historyFile });
while (calls < TARGET) {
  if (Date.now() >= deadline) { stopReason = "SAFETY_TIME"; break; }
  const operations = Array.from({ length: Math.min(32, TARGET - calls) }, (_, i) => ({ ...ticket, name: `t_${String(i).padStart(2, "0")}`, businessKey: `s8:${cycle}:${i}` }));
  writeFileSync(f.configFile, JSON.stringify({ ...base, operations }, null, 2) + "\n", { mode: 0o600 });
  const client = new Client({ name: "s8", version: "1" });
  const transport = new StdioClientTransport({ command: process.execPath, args: [join(pkg, "dist/cli.js"), "--config", f.configFile], stderr: "pipe" });
  let stderr = ""; transport.stderr?.on("data", (c) => { stderr += c; });
  let pid;
  try { await client.connect(transport); pid = transport.pid; } catch (error) { line({ cycle, connectFailed: String(error?.message ?? error), cliStderr: stderr.slice(-400) }); break; }
  for (let i = 0; i < operations.length; i += 1) {
    const r = await client.callTool({ name: operations[i].name, arguments: { title: `s8 ${cycle} ${i}` } });
    const status = r.structuredContent?.status;
    if (status !== "RESPONSE_RETAINED" && status !== "FORWARDED") { line({ cycle, i, stoppedOn: r.structuredContent ?? r }); await client.close(); process.exit(4); }
    calls += 1;
  }
  const closing = Date.now(); await client.close();
  // The CLI packs at close; wait for its process to exit before the next cycle takes the lease (up to 15 minutes).
  const alive = () => { try { process.kill(pid, 0); return true; } catch { return false; } };
  for (let w = 0; w < 9000 && pid && alive(); w += 1) await new Promise((r) => setTimeout(r, 100));
  const closeMs = Date.now() - closing; closes.push(closeMs);
  if (pid && alive()) { stopReason = "CLOSE_STILL_RUNNING"; line({ cycle, closeStillRunningAfterMs: closeMs }); break; }
  for (const l of stderr.split("\n")) { if (!l.startsWith("{")) continue; let o; try { o = JSON.parse(l); } catch { continue; } if (o.notice === "PACK_AT_CLOSE_DEFERRED") deferrals.push({ cycle, closeMs, ...o }); }
  if (stderr.includes("PACK_AT_CLOSE_SKIPPED")) { stopReason = "PACK_AT_CLOSE_SKIPPED"; stderrTail = stderr.slice(-400); line({ cycle, packAtCloseSkipped: stderrTail }); break; }
  if (existsSync(join(f.config.storage, LOCK_FILE))) { stopReason = "STALE_LEASE"; line({ cycle, staleLease: true }); break; }
  cycle += 1;
  packedNow = packedItems();
  if (packedNow > calls) throw new Error("more packed items than completed calls at cycle " + cycle);
  if(correctnessOnly && cycle%20===0)line({cycle,calls,packedItems:packedNow});
  if (!correctnessOnly && cycle % 20 === 0) line({ cycle, calls, closeMsLast20: { max: Math.max(...closes.slice(-20)), mean: Math.round(closes.slice(-20).reduce((a, b) => a + b, 0) / 20) }, packedItems: packedItems(), historyMiB: +(statSync(f.local.historyFile).size / 1048576).toFixed(1), elapsedS: Math.round((Date.now() - t0) / 1000) });
}
const ops = join(pkg, "dist/ops-cli.js"), dir = join(snaps, "packed");
const measured = (phase,args) => {
  const receipt=join(work,phase), recorder=join(tree,'verification/mem52-d/record.py');
  const run=spawnSync('python3',[recorder,'--input',f.local.historyFile,'--input',f.local.historyFile+'.head','--input',f.configFile,
    receipt,'--',process.execPath,ops,...args],{stdio:'inherit'});
  if(run.error)throw run.error;
  const result=JSON.parse(readFileSync(join(receipt,'exit.json')));
  if(correctnessOnly)return {code:result.exit,receipt};
  return {code:result.exit,ms:result.wallSeconds*1000,maxRssKiB:result.wait4PeakRssBytes/1024,receipt};
};
if(calls===TARGET&&packedNow<TARGET&&stopReason==='TARGET'){
  const result=measured('finish-deferred',['pack','--config',f.configFile]);
  if(result.code!==0)throw Error('deferred pack failed, see '+result.receipt);
  packedNow=packedItems();
}
if (packedNow !== TARGET || calls !== TARGET || stopReason !== "TARGET") throw new Error("incomplete packed fixture: " + JSON.stringify({packedNow, calls, stopReason}));
const indexes = readdirSync(packed).filter(n => n.endsWith(".index.json")).sort();
const ids = new Set(indexes.flatMap(n => parseIndex(readFileSync(join(packed, n))).items.map(item => item.operationId)));
if (ids.size !== TARGET) throw new Error("distinct packed operation count " + ids.size);
const snap = measured('snapshot-receipt',["snapshot", "--config", f.configFile, "--history", f.local.historyFile, "--storage", f.config.storage, "--directory", dir]);
const verify = measured('verify-receipt',["verify", "--directory", dir]);
const pick = (m) => correctnessOnly?{code:m.code,receipt:m.receipt}:({ ms: Math.round(m.ms ?? -1), maxRssMiB: m.maxRssKiB ? Math.round(m.maxRssKiB / 1024) : null, code: m.code, tail: m.code === 0 ? undefined : (m.stdoutTail ?? "") + (m.stderrTail ?? m.error ?? "") });
if(!correctnessOnly)writeFileSync(join(work, "close-ms.json"), JSON.stringify(closes) + "\n");
writeFileSync(join(work, "deferrals.json"), JSON.stringify(deferrals) + "\n");
writeFileSync(join(work, "snapshot-raw.json"), JSON.stringify(snap) + "\n"); writeFileSync(join(work, "verify-raw.json"), JSON.stringify(verify) + "\n");
const leftover = existsSync(packed) ? readdirSync(packed).filter((n) => !/^seg-[0-9]{8}\.(?:index\.json|jsonl)$/.test(n) && n !== "manifest.json" && !n.startsWith("high-water")) : [];
line({ checkpoint: "packed", stopReason, target: TARGET, deferrals: deferrals.length, packedLeftoverNames: leftover, cycles: cycle, calls, closeMsMax: correctnessOnly?undefined:Math.max(0, ...closes), packedItems: packedItems(), indexes: existsSync(packed) ? readdirSync(packed).filter((n) => n.endsWith(".index.json")).length : 0,
  historyBytes: statSync(f.local.historyFile).size, snapshot: pick(snap), verify: pick(verify),
  snapshotMiB: existsSync(dir) ? Number(spawnSync("du", ["-sm", dir], { encoding: "utf8" }).stdout.split("\t")[0]) : null });
if (snap.code !== 0 || verify.code !== 0 || leftover.length !== 0) throw new Error("packed snapshot or verification incomplete");
writeFileSync(join(work, "DONE"), `${calls}\n`);
line({ done: true, elapsedS: correctnessOnly?undefined:Math.round((Date.now() - t0) / 1000) });
