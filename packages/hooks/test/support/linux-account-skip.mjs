// TEST ONLY (MR-586 C, Coordinator ruling 20 Dec 2026). The one Linux skip of every Hooks test that needs a test account.
// A process under the test condition gets its account home from the live seam alone, and a home can be bound on macOS only
// (packages/core/test/support/seams-live.mjs testRoot, commit 7b0573c2; MR-570 (ii) rules a Linux binding out, and MR-586
// keeps that). So on Linux such a test cannot reach what it tests: it is a NAMED skip, reported as skipped and never as
// passed, counted in docs/records/TEST-DEBT-RC4-HOOKS-LINUX.md, and it must pass in the Mac H series.
// No import on purpose: a file that only marks its rows loads nothing else through this module.

/** The reason, word for word (the debt ledger counts the rows that carry exactly this text). */
export const LINUX_ACCOUNT_SKIP_REASON = "not runnable on Linux at this head: the account seam is darwin-only by design (7b0573c2)";
/** As a test option: `{ skip: LINUX_ACCOUNT_SKIP }`. The reason on Linux, false everywhere else. */
export const LINUX_ACCOUNT_SKIP = process.platform === "linux" ? LINUX_ACCOUNT_SKIP_REASON : false;
/**
 * A row that already has a skip of its own (another platform, a missing tool, a dropped route of MR-585 F2): its own skip
 * first, so a row is never skipped twice and keeps the reason that applies; otherwise the Linux account skip.
 */
export const orLinuxAccountSkip = (own) => (own === undefined || own === false || own === null || own === "" ? LINUX_ACCOUNT_SKIP : own);
/** A row's options with that rule applied to their skip: `test(title, withLinuxAccountSkip({ timeout: 60_000 }), fn)`. */
export const withLinuxAccountSkip = (options = {}) => ({ ...options, skip: orLinuxAccountSkip(options.skip) });
