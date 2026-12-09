// MR-426 group B (L6): the gateway's stop (exitAfterClose, cli.ts) when gateway.close() fails while a command signer's tree kill is
// still pending (Windows arm: process.platform forced to "win32" here, taskkill stood in for through the core seam). Run by
// mr426-b-exit-after-close.test.mjs under with-test-seams (NODE_OPTIONS).
//   node mr426-b-exit-after-close-child.mjs <signer.mjs> <stand-in.mjs> <stand-in done file> <public key>
import { existsSync, writeSync } from "node:fs";
const [signerFile, standIn, standInDone, publicKey, standInStarted] = process.argv.slice(2);
const core = await import("@ramex-labs/irontrellis");
const { testHook } = await import("@ramex-labs/irontrellis/test-seams");
const { exitAfterClose } = await import("../../src/exit-after-tree-kills.ts");
const signer = core.referenceSigner(core.keyReference({ keyId: "owner:1", publicKey, signer: { kind: "command", argv: [process.execPath, signerFile], timeoutMs: 300 } }));
Object.defineProperty(process, "platform", { ...Object.getOwnPropertyDescriptor(process, "platform"), value: "win32" });
testHook("setTaskkillForTests")(() => ({ file: process.execPath, args: [standIn, standInDone, standInStarted], env: {} }));
// MR-464: not awaited. Since MR-455 the refusal comes only after the tree kill settled; the stop is made while it is pending.
void signer.signHash(`0x${"ab".repeat(32)}`).then(() => writeSync(1, "signed\n"), (error) => writeSync(1, `refused ${JSON.stringify({ code: error.code, detail: error.detail, message: error.message })}\n`));
while (!existsSync(standInStarted)) await new Promise((resolve) => setTimeout(resolve, 5));
writeSync(1, "stop while pending\n");
// MR-464 (race-free order, Coordinator ruling): the exit is deferred by one macrotask. After the stop's wait for the tree kill, the
// refusal (settled by the same tree-kill outcome, through microtasks only) is therefore always written before the exit; a stop
// that does not wait exits while the stand-in still runs, long before any refusal.
const exitNow = process.exit.bind(process);
process.exit = (code) => { setImmediate(() => exitNow(code)); };
process.on("exit", (code) => { writeSync(1, `exit ${code} ${Date.now()}\n`); });
exitAfterClose(() => Promise.reject(new Error("close failed (stand-in)")), 0);
