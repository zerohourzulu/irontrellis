// TEST ONLY (MR-586 addendum 8, Coordinator ruling 20 Dec 2026). The one skip of a forced-win32 arm on a host that is not Windows.
// A forced-win32 arm sets process.platform to "win32" inside a Linux or macOS test process and calls the product there. Since
// 1.0.0-rc.4 the ordinary check asks the account reader whenever the HOST is Linux or macOS (src/argv.ts accountPlatform, read at
// load), and the reader refuses a forced platform (src/guard-account-reader.ts accountLocation reads process.platform at the
// call). So such an arm stops at "the account guard directory cannot be determined" on every host but Windows, with or without
// a test account, and never reaches what it tests. It is a NAMED skip there: reported as skipped, never as passed, and counted
// as Windows coverage debt in docs/records/TEST-DEBT-RC4-HOOKS-LINUX.md. On a Windows host the arm runs, unchanged.
// No import on purpose: a file that only marks its rows loads nothing else through this module.

/** The reason, word for word (the debt ledger counts the rows and arms that carry exactly this text). */
export const FORCED_WIN32_SKIP_REASON = "Windows-only; not runnable under a forced platform";
/** As a test option: `{ skip: FORCED_WIN32_SKIP }`. False on a Windows host, the reason everywhere else. */
export const FORCED_WIN32_SKIP = process.platform === "win32" ? false : FORCED_WIN32_SKIP_REASON;
/** The title of the forced-win32 part of a row that also has a POSIX part: a subtest of that row, skipped by the same rule. */
export const FORCED_WIN32_ARM = "forced win32 arm";
