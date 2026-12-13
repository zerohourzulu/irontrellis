// TEST-SEAMS-01: the gateway's live test seams. Never published: `files` does not list test/, and package.json "imports"
// maps `#test-seams` here only under `--conditions=irontrellis-test`. Same export names as src/seams-inert.ts.
export const SEAMS_LIVE = true;
// One trace/hook for the real gateway dispatch fence and Core V1/V2 boundaries.
export { H2_TRACE } from "../../../core/test/support/seams-live.mjs";
export { HISTORY_READS } from "../../../core/test/support/seams-live.mjs";
/** Set `storageGeneration` to replace the binding check at one site ("early" or "permit") of reconcileFencedAdmission. */
export const RECONCILE_STORAGE = {};
export const RECONCILE_STORAGE_TEST_SEAMS = RECONCILE_STORAGE;
/** Set `afterRead` to run (awaited) inside recoverAttemptStorage right after it reads the state its decision rests on. */
export const RECOVER_STORAGE = {};
/** MR-221: set `at(point)` to run code at acquireHostLease's steps ("swept", "judged", "aside", "created"; batch 15: "linked-back" or "link-back-incomplete" after a link-back, and recover-dead-host --confirm-all-stopped's "recover-aside", "recover-verified", "recover-removed" (POSIX) and "recover-claimed", "recover-claim-closed" (Windows)); `replaceRefused` to force the Windows proof; batch 15: `volume` ({ driveType, driveFormat, sameDev, folderProof }) to force the Windows volume rules, `beforeSync(directory)` to run before the folder sync after a removal (a throw fails it); `holder` ({ program, lifetimeMs }) for the Windows control's holder child (a missing program forces a failed launch). */
export const HOST_LEASE = {};
/** MR-221 L4: set `frameTimeoutMs` (the early reader's unfinished-frame wait) and `beforeAnswer` (awaited before each server/discover answer). */
export const EARLY_READER = {};
/** Set `maxFrames`, `windowMs` or `frameClock` for the per-upstream frame window a gateway creates next (GATEWAY-RATE-01). */
export const UPSTREAM_RATE = {};
/** Set `listed(directory, entries)` to observe each barrier-namespace listing, `opened(indexes)` the open index count (B2 §7.1). */
export const BARRIER_LISTING = {};
/** Set `between(stage, operationId)` to run code between a resolver's steps (B3 §16). */
export const RECORD_LOOKUP = {};
/** Set `after(step, seq)` to observe (or exit at) each durable step of a pack batch and of pack recovery (B2 step 3). */
export const PACK_STEPS = {};
/** Set `observe(id, mandatory)` to see each close-budget checkpoint; return true to force that one past the deadline (PCQ-200-01). */
export const CLOSE_BUDGET = {};
/** Set `ancestry` to force the walk's route A (private ancestry) on Linux; `between(stage, path)` before each post-copy check;
 * `chunks(path, chunks)` to replace the chunks a held-file reader receives (D26, TESTS-06 C10). */
export const WALK = {};

export const MEMORY_PHASE = Object.create(null);
