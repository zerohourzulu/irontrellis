// 4ge R9 (S1): a migration at version set 2.3 that uses an override (migrate --no-next-key, --reuse-existing-key,
// --accept-unpinned-source) must record a disposition for each, through the core API as through the CLI. Tests whose
// subject is not the dispositions migrate the way a real caller does: one intent per override, naming the target, in a
// disposition log, passed as `dispositions` with that `dispositionLog`. The log lives outside the test's own folder, so
// a test that checks "nothing written" there still can. A re-run (the plan exists) passes nothing: the plan's own
// dispositions are rebuilt from the same log. Whether a migration needs them is core's decision (the set it WRITES: a
// source on adapter edition E4–E6 gets 2.0 and records none), so the helper first migrates without them and records
// the intents only when core refuses with DISPOSITIONS_REQUIRED, which it does before anything is written. The logs'
// folder (one file per target) is made by the first process that loads this helper, removed after its tests, and named in
// IRONTRELLIS_TEST_DISPOSITIONS, so a child process (migrate-worker) inherits it and finds the same log as its parent.
import { existsSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createHash } from "node:crypto";

const { migrateHistory, migrationPlanPathFor } = await import("../../src/migrate.ts");
const core = await import("../../src/index.ts");

const OVERRIDES = [
  ["migrate --accept-unpinned-source", (o) => o.acceptUnpinnedSource === true],
  ["migrate --no-next-key", (o) => o.nextKey === false],
  ["migrate --reuse-existing-key", (o) => o.reuseExistingKey === true],
];
let LOGS = process.env.IRONTRELLIS_TEST_DISPOSITIONS;
if (!LOGS) {
  const { tracked } = await import("../support/tmp.mjs");
  LOGS = tracked(mkdtempSync(join(tmpdir(), "irontrellis-test-dispositions-")));
  process.env.IRONTRELLIS_TEST_DISPOSITIONS = LOGS;
}
/** The log for a target (one per target, stable across a re-run and across processes). */
export const dispositionLogFor = (target) => join(LOGS, `${createHash("sha256").update(resolve(target)).digest("hex").slice(0, 32)}.jsonl`);

export async function migrateRecorded(options) {
  const uses = OVERRIDES.filter(([, applies]) => applies(options)).map(([path]) => path);
  if (uses.length === 0 || options.dispositions !== undefined) return migrateHistory(options);
  const log = dispositionLogFor(options.target);
  const planPath = options.plan ?? migrationPlanPathFor(resolve(options.target));
  if (existsSync(planPath)) return migrateHistory(existsSync(log) ? { ...options, dispositionLog: log } : options);
  try { return await migrateHistory(options); } catch (error) {
    if (error?.detail?.reason !== "DISPOSITIONS_REQUIRED") throw error;
  }
  const dispositions = uses.map((path) => {
    const notice = core.noticeForPath(path);
    const { intentId } = core.appendIntent(log, { path, readOnly: false, noticeId: notice.noticeId, noticeSha256: core.noticeSha256(notice.text), noticeText: notice.text,
      reason: "a test migration that uses this override", args: [], history: { path: resolve(options.target) } }, { keyUnavailable: "a test" });
    return core.intentSameAppend(core.readDispositionLog(log), intentId).disposition;
  });
  return migrateHistory({ ...options, dispositions, dispositionLog: log });
}
