// MR-416 (gate69 row 44): a process that asks a command signer to sign while its taskkill (a stand-in, through the seam) hangs
// past the 2,000 ms bound. It prints the refusal and then has nothing left to do, so it must exit on its own: a taskkill that is
// still running past the bound may not hold it open. Run by custody.test.mjs on Windows, under with-test-seams (NODE_OPTIONS).
//   node row44-unref-child.mjs <stand-in.mjs> <stand-in pid file> <signer.mjs> <signer report> <public key>
const [standIn, standInPidFile, signerFile, report, publicKey] = process.argv.slice(2);
const custody = await import("../../src/custody/index.ts");
const { testHook } = await import("#test-seams");
testHook("setTaskkillForTests")(() => ({ file: process.execPath, args: [standIn, standInPidFile], env: { SystemRoot: process.env.SystemRoot ?? process.env.SYSTEMROOT ?? "" } }));
const signer = custody.referenceSigner(custody.keyReference({ keyId: "owner:1", publicKey, signer: { kind: "command", argv: [process.execPath, signerFile, report, "0"], timeoutMs: 2000 } }));
try {
  await signer.signHash(`0x${"ab".repeat(32)}`);
  process.stdout.write("signed\n");
} catch (error) {
  process.stdout.write(`refused ${error.code} ${error.detail?.reason} ${Date.now()}\n`);
}
