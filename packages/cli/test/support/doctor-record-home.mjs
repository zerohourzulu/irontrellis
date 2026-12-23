// TEST ONLY. A preload for the doctor process of test/doctor-record.test.mjs (the "replaced passwd home" rows): the account home
// that os.userInfo() reports becomes the folder named by DOCTOR_RECORD_TEST_HOME, a throwaway folder the test made. doctor reads
// the hook installation record at <passwd home>/.irontrellis/guard/account.json (src/hook-approvals.ts hookAccountFindings), and
// that home comes from the passwd entry, which no environment variable changes. Nothing else of the process is replaced: the
// uid, the product modules and every file read are the real ones. It writes a small proof file (DOCTOR_RECORD_TEST_PROOF) so
// the test can check that the doctor process really ran with the replaced home; without both variables it throws and the
// process ends before doctor runs. Never loaded by the product, never packed.
import os from "node:os";
import { syncBuiltinESMExports } from "node:module";
import { writeFileSync } from "node:fs";

const home = process.env.DOCTOR_RECORD_TEST_HOME, proof = process.env.DOCTOR_RECORD_TEST_PROOF;
if (typeof home !== "string" || !home.startsWith("/") || typeof proof !== "string" || proof === "") throw new Error("doctor-record-home.mjs: DOCTOR_RECORD_TEST_HOME and DOCTOR_RECORD_TEST_PROOF must be set");
const real = os.userInfo;
os.userInfo = function (...args) { return { ...real.apply(this, args), homedir: home }; };
syncBuiltinESMExports();
writeFileSync(proof, JSON.stringify({ homedir: os.userInfo().homedir }) + "\n", { flag: "wx", mode: 0o600 });
