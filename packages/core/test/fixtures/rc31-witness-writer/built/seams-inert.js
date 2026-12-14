export const HISTORY_READS = Object.freeze(Object.create(null));
/** False here; true only in the test-only live module. */
export const SEAMS_LIVE = false;
/** The mark that lets the legacy and format-1 writers run: absent from a published install. */
export const FORMAT1_TEST_TOOLING = undefined;
/** settleAfterAppend: throw from a step after the append has committed (tests). */
export const POST_APPEND = Object.freeze(Object.create(null));
/** store.ts: called at each named format-2 write-interruption point (tests). */
export const STORE_CUT = Object.freeze(Object.create(null));
/** store.ts: counts full replays, resumes, snapshot rebuilds and root recomputations (tests and benchmarks). */
export const STORE_COUNTERS = Object.freeze(Object.create(null));
/** H2 tracing/tamper hooks exist only in the conditional test module. */
export const H2_TRACE = Object.freeze(Object.create(null));
/** witness-session.ts: each session registers a reader of its observation-map size (tests: QUORUM-REFUSAL QR12). */
export const WITNESS_OBSERVED = Object.freeze(Object.create(null));
/** witness-session.ts (MR-212, MR-217): the session's two clocks, read as mono() and wall() in place of performance.now() and
 * Date.now(), and learned(url), told each time the session records a witness's answer. Tests replace the clocks so that a
 * loaded machine cannot age an answer (time moves only as the test says); published, the real clocks are read. */
export const WITNESS_CLOCK = Object.freeze(Object.create(null));
/** owner-memory-ledger.ts (MEM-01 Stage 2): per-step switches, the dense audit, and the stamp start (tests only). */
/** 3A-R08: steps.d switches the whole-capture exit of stage-3A ledgers; onCapture(site, fast) is the M5 capture counter
 * (test seam only, never product output): called once per capture with its entry site and whether the exit was taken.
 * sealCounterStart: a stage-3A ledger's seal phase token and each new seal entry's write counter start there, so the
 * overflow tests reach their guards (tests only).
 * orderKeySalt: entity-runtime.ts calls it with the salt a stage-3A logical index drew (a copy); a 16-byte Uint8Array it
 * returns becomes that index's salt instead (literal and forced-collision tests; tests only).
 * residentRowBytes: resident-rows.ts reads it once per stage-3A owner: the size of that owner's resident arena in bytes (0:
 * no resident tier, the physical path and the head comparator for every row; tests only). */
export const LEDGER = Object.freeze(Object.create(null));
/** MEM-01 3A-R05 (PSEUDOCODE-06 A1): the allocation-origin record, live only in the test build. The dedicated-allocation
 * helpers (staging-buffer.ts) add each store they make; a stage-3A ledger checks every shown store against it. */
export const ALLOCATION_ORIGINS = Object.freeze(Object.create(null));
/** Test-only environment switches (IRONTRELLIS_TEST_*, IRONTRELLIS_DEBUG_RESUME): read only through here. */
export const TEST_ENV = Object.freeze(Object.create(null));
/** owner.ts: the checkpoint after an owner key change: a callback right before it, and the generator's switch to skip it. */
export const KEY_CHANGE = Object.freeze(Object.create(null));
/** owner.ts: legacy writer placement (pre-rc.3); not a current writer requirement (RULING-EVERYEVENTS-01; the generator only). */
export const CHECKPOINT_PLACEMENT = Object.freeze(Object.create(null));
/** store.ts: a callback between an acceptRollback open's judgment and the locked accept (F-11, KNOWN-ISSUES 98). */
export const STORE_ACCEPT = Object.freeze(Object.create(null));
/** owner.ts: a callback between verify's identity check and the rest (KNOWN-ISSUES 98). */
export const VERIFY_IDENTITY = Object.freeze(Object.create(null));
/** Module-private test setters (capacity limits, rotation faults, …) register here; published, nothing is registered. */
export const TEST_HOOKS = Object.freeze(Object.create(null));
/** ssh-agent: a replacement connector, and the platform the default socket is chosen for (tests). */
export const AGENT_CONNECTOR = Object.freeze(Object.create(null));
export const HEAP_START = Object.freeze(Object.create(null));
//# sourceMappingURL=seams-inert.js.map