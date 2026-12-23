/**
 * TEST-SEAMS-01, the hooks package (the same pattern as Core's src/seams-inert.ts): the test seams as published, inert.
 * package.json "imports" maps `#test-seams` here (built: `dist/seams-inert.js`) unless the process runs with
 * `--conditions=irontrellis-test`, which maps it to `test/support/seams-live.mjs`. That file is never in `files`, so a packed
 * install started with the condition fails to load instead of falling back to anything live. The timing object is frozen,
 * empty and null-prototype. Startup always uses the original words and the actual process environment.
 */

export const SEAMS_LIVE: boolean = false;
export const ACCOUNT_START: Readonly<{
  home: () => string | undefined;
  environment: Readonly<Record<string, string | undefined>>;
  words: (args: readonly string[]) => readonly string[];
}> | undefined = undefined;
/**
 * STEP-1 M7 and G7 (Astra 20261214T155335Z; the plan-05 ruling): the hook's own timing, one record per event where it
 * happens (kind, at: performance.now(), wall: Date.now(), unrounded): each origin it takes (front.ts frontOrigin: stage, lead,
 * fallback, pair), the session wait's start, each sleep and wake, its latched expiry and its end with the outcome (hook.ts
 * sessionWait), the worker recording mark attempt and subsequent clear attempt (outcome and duration only), and the
 * guard front's entry, the turn of its spent latch and its delivery (front.ts runFront). Off by default:
 * here it is frozen and empty, so nothing in a published install can turn it on; only the live test module sets it.
 */
export type HookTimingRecord = Readonly<{ kind: string; at: number; wall: number } & Record<string, unknown>>;
export const HOOK_TIMING: Readonly<{ record?: (record: HookTimingRecord) => void }> = Object.freeze(Object.create(null));
