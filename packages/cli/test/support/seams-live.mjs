// TEST-SEAMS-01 commit 2: the CLI's live test seams. Never published: `files` does not list test/, and package.json
// "imports" maps `#test-seams` here only under `--conditions=irontrellis-test`. Same export names as src/seams-inert.ts.
export const SEAMS_LIVE = true;
/** verify's identity window: set `afterIdentity` / `beforeRecheck` (the old IDENTITY_TEST_SEAMS). */
export const IDENTITY = {};
export const IDENTITY_TEST_SEAMS = IDENTITY;
/** Override planning: set `afterPlan` / `beforeAuthoritativeOpen` (src/seams-inert.ts OVERRIDE_PLAN). */
export const OVERRIDE_PLAN = {};
/** The binding-fault switches are read from the environment, in test runs only. */
export const TEST_ENV = { envValue: (name) => process.env[name] };
