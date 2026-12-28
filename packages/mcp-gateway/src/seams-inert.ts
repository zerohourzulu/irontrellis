/**
 * TEST-SEAMS-01: the gateway's test seams as published, inert. package.json "imports" maps `#test-seams` here (built:
 * `dist/seams-inert.js`) unless the process runs with `--conditions=irontrellis-test`, which maps it to
 * `test/support/seams-live.mjs`. That file is never in `files`, so a packed install started with the condition fails to load
 * instead of falling back to anything live. Everything here is frozen, empty and null-prototype (Astra-Sec 131736Z finding 1).
 */
import type { requireStorageGeneration, StorageBinding } from "./storage-generation.ts";
import type { ReplayState } from "@ramex-labs/irontrellis";

/** False here; true only in the test-only live module. */
export const SEAMS_LIVE: boolean = false;
/** H2 dispatch telemetry/injection is inert in every published entry point. */
export const H2_TRACE: Readonly<{ record?: (entry: Readonly<{ kind: string; name?: string }>) => void; awaitHook?: (name: string) => void | Promise<void> }> = Object.freeze(Object.create(null));
/** History-read observation is live only under the existing test condition. */
export const HISTORY_READS: Readonly<{
  beginEntry?: (metadata: Readonly<{ kind: "open" | "read" | "validation" | "cache" | "metadata"; role: "history" | "state" | "journal" | "state-temporary" | "store-cache"; historyPath?: string; path?: string; entry: string; async: boolean }>) => unknown;
  settleEntry?: (token: unknown, outcome: "returned" | "threw" | "fulfilled" | "rejected") => void;
  enterHost?: (name: string, intentId: string, historyPath: string) => unknown;
  leaveHostContext?: (token: unknown) => void;
  settleHost?: (token: unknown, outcome: "returned" | "threw" | "fulfilled" | "rejected") => void;
}> = Object.freeze(Object.create(null));
/**
 * reconcileFencedAdmission's attempt-storage binding check, at its two sites ("early" and "permit"): a test may replace the
 * check at one site to show the other still refuses on its own. Published: no replacement can be set.
 */
/**
 * recoverAttemptStorage, right after it reads the state its no-flag / --new decision rests on: a test runs a second
 * recovery there to show the decision is made under the host lease (Astra-Sec 20261110T061611Z). Published: inert.
 */
export const RECOVER_STORAGE: Readonly<{ afterRead?: () => Promise<void> | void }> = Object.freeze(Object.create(null));
/**
 * MR-221: acquireHostLease calls `at(point)` at "swept", "guarded" (MR-229), "judged", "aside", "guard-judged" and "guard-aside" (MR-229, MR-231), "created", and recover-dead-host's "recovering" (MR-231) and "earlier-boot-judged", so a test can interleave
 * three starts; `replaceRefused` forces the Windows proof that replacing an open file is refused; `place` (MR-224 N6) replaces
 * this process's own place, for the tests of the "none" and "unreadable" rules. Published: inert.
 */
/**
 * MR-221 L4: the gateway's early reader (cli.ts beforeFirstSessionFrame): `frameTimeoutMs` replaces its 5 s wait for an
 * unfinished frame, and `beforeAnswer` is awaited before each server/discover answer, so a test can make the wait end
 * while an answer is made. Published: inert.
 */
export const EARLY_READER: Readonly<{ frameTimeoutMs?: number; beforeAnswer?: () => Promise<void> | void }> = Object.freeze(Object.create(null));
export const HOST_LEASE: Readonly<{ exposePlaceMatches?: (placeMatches: (recorded: Readonly<Record<"platform" | "machine" | "boot" | "pidNamespace" | "timeNamespace", string>> | undefined, own: Readonly<Record<"platform" | "machine" | "boot" | "pidNamespace" | "timeNamespace", string>>) => boolean) => void; at?: (point: "swept" | "guarded" | "judged" | "aside" | "guard-judged" | "guard-aside" | "created" | "recovering" | "earlier-boot-judged" | "linked-back" | "link-back-incomplete" | "recover-aside" | "recover-verified" | "recover-removed" | "recover-claimed" | "recover-claim-closed" | "proof-held", detail?: Readonly<{ pid: number }>) => void; replaceRefused?: boolean; volume?: Readonly<{ driveType?: string; driveFormat?: string; sameDev?: boolean; folderProof?: boolean }>; beforeSync?: (directory: string) => void; holder?: Readonly<{ program?: string; lifetimeMs?: number }>; place?: Readonly<Record<"platform" | "machine" | "boot" | "pidNamespace" | "timeNamespace", string>> }> = Object.freeze(Object.create(null));
/**
 * Every barrier-namespace listing (the storage root once per open, an operation's barriers/<stem>/ folder per call), with
 * the number of entries it returned: the B2 contrast shows per-call listing is bounded by the operation's own chain
 * (B2-PACKING-04 §7.1), and `opened` the number of open barrier indexes after each open and release, for the
 * bounded-lifetime contrast (B2-PACKING-06). Published: inert.
 */
export const BARRIER_LISTING: Readonly<{ listed?: (directory: string, entries: number) => void; opened?: (indexes: number) => void; beforeUnlink?: (source: string) => void }> = Object.freeze(Object.create(null));
/**
 * B3 §16: `between(stage, operationId)` runs at the resolver's named points ("looked", "live-read", "entry"), so a test can
 * pack, remove or prune between a reader's steps (AT-052 to AT-054, AT-066, AT-067). Published: inert.
 */
export const RECORD_LOOKUP: Readonly<{ between?: (stage: string, operationId: string) => void }> = Object.freeze(Object.create(null));
/**
 * GATEWAY-RATE-01: the upstream frame rate a new per-upstream window takes (maxFrames, windowMs, frameClock), so a test reaches the
 * limit with a few calls. Published: inert (each window takes the defaults, 1,024 frames in any 60 s).
 */
export const UPSTREAM_RATE: Readonly<{ maxFrames?: number; windowMs?: number; frameClock?: () => number }> = Object.freeze(Object.create(null));
/**
 * B2 packing step 3 (B2-PACKING-06 §8 "Publish and crash"): called after each durable step of a batch and of recovery, with
 * the step's name and the batch's seq. A test worker process exits there to leave exactly that crash state for the next
 * run. Published: inert.
 */
export const PACK_STEPS: Readonly<{ after?: (step: string, seq: number) => void }> = Object.freeze(Object.create(null));
/**
 * PCQ-200-01 (close-budget.ts): `observe(id, mandatory)` runs at every close-budget checkpoint; returning true forces that
 * checkpoint past the deadline, for the successive-observation expiry sweep. Published: inert.
 */
export const CLOSE_BUDGET: Readonly<{ observe?: (id: string, mandatory: boolean) => boolean | void }> = Object.freeze(Object.create(null));
/**
 * Snapshot /2 walk (SNAPSHOT2-CHOICES-05): `ancestry` forces route A (private ancestry) on Linux so its controls run on the
 * test machines; `between(stage, path)` runs before each post-copy confirmation (the unrestored-swap control); `chunks(path,
 * chunks)` returns the chunks a held-file reader receives in place of the real ones (D26, TESTS-06 C10). Published: inert.
 */
export const WALK: Readonly<{ ancestry?: boolean; between?: (stage: string, path: string) => void; chunks?: (path: string, chunks: Generator<Buffer>) => Generator<Buffer> }> = Object.freeze(Object.create(null));
export const RECONCILE_STORAGE: Readonly<{ storageGeneration?: (site: "early" | "permit", historyFile: string, storage: string, binding: StorageBinding, state: ReplayState, historyId?: string) => ReturnType<typeof requireStorageGeneration> }> = Object.freeze(Object.create(null));

/** Borrow the complete command lists' counts while the Core owner is still live. */
export const MEMORY_PHASE: Readonly<{
  scope?: (read: () => { borrowed: Iterable<ArrayBufferLike>; reserve: readonly Buffer[]; text: number }) =>
    { change(): void; end(): void };
  ownerEnd?: (owner: import('@ramex-labs/irontrellis/internal-memory/gateway').OwnerMemoryLedger) => void;
  lists?: (command: 'snapshot'|'verify', physicalEntries: number, collectionEntries: number) => void }> = Object.freeze(Object.create(null));
