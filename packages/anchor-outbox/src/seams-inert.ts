/**
 * TEST-SEAMS-01: the anchor outbox's test seams as published, inert. package.json "imports" maps `#test-seams` here (built:
 * `dist/seams-inert.js`) unless the process runs with `--conditions=irontrellis-test`, which maps it to
 * `test/support/seams-live.mjs`. That file is never in `files`, so a packed install started with the condition fails to load
 * instead of falling back to anything live. Everything here is frozen, empty and null-prototype (Astra-Sec 131736Z finding 1).
 */
import type { AnchorOutbox, OutboxOptions } from "./outbox.ts";

/** False here; true only in the test-only live module. */
export const SEAMS_LIVE: boolean = false;
/**
 * The outbox hands its synthetic-pair opener (T6 also admits `eip155:31337` with `synthetic-local-anchor`, the outbox's own
 * fixtures, CR-A195-01) to `registerSyntheticOpener` when the seams have one. Published, they have none, so the opener is
 * never reachable.
 */
export const ANCHOR_OUTBOX: Readonly<{ registerSyntheticOpener?: (opener: (options: OutboxOptions) => Promise<AnchorOutbox>) => void }> = Object.freeze(Object.create(null));
