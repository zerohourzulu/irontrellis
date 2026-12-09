// MR-417 (gate69 row 44): signs with a command signer whose tree (a detached grandchild) is stopped at its 2,000 ms timeout,
// prints the refusal, then ends the process the way the gateway's stop does (exitAfterTreeKills), at once. Run by
// row44-exit.test.mjs on Windows.
//   node row44-exit-child.mjs <signer.mjs> <signer report> <public key>
import { existsSync, writeSync } from "node:fs";
const [signerFile, report, publicKey, standIn, started] = process.argv.slice(2);
const core = await import("@ramex-labs/irontrellis");
const { testHook } = await import("@ramex-labs/irontrellis/test-seams");
const { exitAfterTreeKills } = await import("../../src/exit-after-tree-kills.ts");
const signer = core.referenceSigner(core.keyReference({ keyId: "owner:1", publicKey, signer: { kind: "command", argv: [process.execPath, signerFile, report], timeoutMs: 2000 } }));
// MR-464: taskkill runs through the stand-in (real taskkill.exe after 300 ms); the stop is made while it is pending.
testHook("setTaskkillForTests")((pid) => ({ file: process.execPath, args: [standIn, started, "/T", "/F", "/PID", String(pid)], env: { SystemRoot: process.env.SystemRoot ?? "C:\\Windows" } }));
void signer.signHash(`0x${"ab".repeat(32)}`).then(() => writeSync(1, "signed\n"), (error) => writeSync(1, `refused ${JSON.stringify({ code: error.code, detail: error.detail, message: error.message })}\n`));
while (!existsSync(started)) await new Promise((resolve) => setTimeout(resolve, 5));
writeSync(1, "stop while pending\n");
// MR-464 (race-free order, Coordinator ruling): the exit is deferred by one macrotask. After the stop's wait for the tree kill, the
// refusal (settled by the same tree-kill outcome, through microtasks only) is therefore always written before the exit; a stop
// that does not wait exits while the stand-in still runs, long before any refusal.
const exitNow = process.exit.bind(process);
process.exit = (code) => { setImmediate(() => exitNow(code)); };
process.on("exit", (code) => { writeSync(1, `exit ${code}\n`); });
exitAfterTreeKills(0);
