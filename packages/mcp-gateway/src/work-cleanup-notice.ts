/**
 * MR-218 item 1: the Windows cleanup pass of work-file leftovers (Core's recovery pass) reads at most 4,096 names of its
 * folder. Where it stopped there with names left unchecked, the command says so, never silently: each such folder is one
 * notice, added to the command's JSON output (`notices`, a key added only then) and written to stderr as one JSON line
 * (`status: "NOTICE"`), in a refusal too. The folder is a named field, never part of the sentences (MR-185).
 */
import type { Writable } from "node:stream";
import { takeWorkCleanupStops } from "@ramex-labs/irontrellis/internal-memory/work-file";

export type WorkCleanupNotice = Readonly<{ reason: "WORK_CLEANUP_INCOMPLETE"; detail: string; nextStep: string; folder: string }>;

export const WORK_CLEANUP_INCOMPLETE_DETAIL = "Before it made its temporary file, this command looked for folders that stopped commands left in the temporary directory. It stopped after reading 4,096 names there, so the names after them were not checked and such leftovers may remain. The command's own result is not affected.";
export const WORK_CLEANUP_INCOMPLETE_NEXT_STEP = "Remove files you no longer need from the folder this notice names (folder), or set TEMP (or TMP, if TEMP is not set) to a less busy directory in your own user profile. Then run the command again: it removes the leftovers it reaches.";

/** The notices for every folder where a cleanup pass of this process stopped at its cap since the last call. */
export function workCleanupNotices(): readonly WorkCleanupNotice[] {
  return takeWorkCleanupStops().map((folder) => Object.freeze({ reason: "WORK_CLEANUP_INCOMPLETE" as const, detail: WORK_CLEANUP_INCOMPLETE_DETAIL, nextStep: WORK_CLEANUP_INCOMPLETE_NEXT_STEP, folder }));
}

/** One JSON line per notice on the command's stderr. A broken stderr does not change the command's outcome. */
export function writeWorkCleanupNotices(stderr: Writable, notices: readonly WorkCleanupNotice[]): void {
  for (const notice of notices) {
    try { stderr.write(JSON.stringify({ status: "NOTICE", ...notice }) + "\n"); } catch { /* the command's own output stands */ }
  }
}
