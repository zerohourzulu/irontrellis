// TEST-SEAMS-01: the anchor outbox's live test seams. Never published: `files` does not list test/, and package.json
// "imports" maps `#test-seams` here only under `--conditions=irontrellis-test`. Same export names as src/seams-inert.ts.
export const SEAMS_LIVE = true;

let syntheticOpener;
/**
 * outbox.ts registers its synthetic-pair opener here when it loads. The first copy loaded wins (the tests import
 * ../src/index.ts first), so a dist copy loaded later through another package cannot swap the opener under a test.
 */
export const ANCHOR_OUTBOX = { registerSyntheticOpener: (opener) => { syntheticOpener ??= opener; } };
/**
 * Test fixtures only (CR-A195-01): as `openAnchorOutbox`, but T6 also admits the one synthetic pair of the outbox's own
 * fixtures; every other pair outside the table is refused here too. The outbox module must be loaded first.
 */
export const openAnchorOutboxInternalForTests = (options) => {
  if (syntheticOpener === undefined) throw new Error("openAnchorOutboxInternalForTests: load the outbox (src/index.ts or dist/index.js) before opening");
  return syntheticOpener(options);
};
/** The synthetic pair the outbox's fixtures use (profile.ts admits it only through the opener above). */
export const SYNTHETIC_TEST_PAIR = Object.freeze({ chainId: "eip155:31337", profileId: "synthetic-local-anchor" });
