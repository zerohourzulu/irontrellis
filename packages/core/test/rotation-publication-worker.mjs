import { writeSync } from "node:fs";
import { setStoreCutHookForTests } from "#test-seams";
import { openLocalOwner } from "../src/owner.ts";

const [options, boundary, occurrence] = process.argv.slice(2);
const settings = JSON.parse(options);
const disposition = { intentId: "9".repeat(32), path: "owner commit-next-key --reset-policy", reason: "scheduled renewal",
  noticeId: "fixture/1", noticeSha256: "0x" + "b".repeat(64), intentAt: Date.now(),
  operator: { osUser: "ops", uid: 501, host: "fixture" } };
let seen = 0;
setStoreCutHookForTests(name => {
  if (name === boundary && ++seen === Number(occurrence)) {
    writeSync(1, "CUT " + name + "\n");
    process.kill(process.pid, "SIGKILL");
  }
});
if (boundary === "rotation-repair-record") {
  const { repairRotationBatch } = await import("../src/store.ts");
  repairRotationBatch(settings.historyFile);
} else {
  const owner = openLocalOwner({ ...settings, now: Date.now });
  try {
    await owner.withDisposition(disposition, () => owner.commitNextKey({ resetPolicy: true }));
  } finally { owner.close(); }
}
