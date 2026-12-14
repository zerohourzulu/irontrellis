// Witness tests: an owner process (the owner API in its own process) for the two-process cases. argv[2]: { historyFile, domain,
// witness?, action, out } ; action "flush" opens the history's owner and flushes (asks the witnesses), twice; it writes { ok } or
// { ok: false, code, message } to `out`.
import { writeFileSync } from "node:fs";
const spec = JSON.parse(process.argv[2]);
const { FORMAT1_TEST_TOOLING } = await import("../../src/internal-format1.ts");
const { TRELLIS_FORMAT } = await import("../../src/events.ts");
const { openLocalOwner } = await import("../../src/owner.ts");
let result;
try {
  const owner = await openLocalOwner({ format: TRELLIS_FORMAT, [FORMAT1_TEST_TOOLING]: true, historyFile: spec.historyFile, domain: spec.domain, owner: "owner", controller: "controller", now: () => Date.now(), ...(spec.witness === undefined ? {} : { witness: spec.witness }) });
  if (spec.action === "flush") { await owner.flush(); await owner.flush(); }
  result = { ok: true, status: JSON.parse(JSON.stringify(owner.witnessStatus() ?? null)) };
  owner.close();
} catch (error) { result = { ok: false, code: error?.code, message: String(error?.message ?? error) }; }
writeFileSync(spec.out, JSON.stringify(result));
