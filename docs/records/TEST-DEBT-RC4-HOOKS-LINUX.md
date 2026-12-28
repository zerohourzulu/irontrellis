# Test debt of 1.0.0-rc.4: Hooks tests that Linux does not run

First written 20 December 2026 at the commit that added the skips (base `944cd6c2`); rewritten the same day for MR-586 addendum 8 and updated for addenda 9 and 10. Rulings: MR-586 part C with addenda 2, 4, 8, 9 and 10; MR-570 (ii) is unchanged. **The section "Update after MR-586 addenda 11, 12 and 14" below holds every change since then; where it differs from the rest of this page, it is the current state.**

## What this is

The original list covered 372 tests of `packages/hooks` **skipped by name** on Linux. They were the tests that failed in the full Linux Hooks run at `944cd6c2` on Node 24.22.3 and Node 22.18.0. Both runs reported the same files and titles. No test that passed in that run was added to the list. A skip never counts as a pass.

Each original entry had one of three reasons for the skip.

| Reason, word for word | Constant | Tests | Where the test runs |
| --- | --- | ---: | --- |
| not runnable on Linux at this head: the account seam is darwin-only by design (7b0573c2) | `test/support/linux-account-skip.mjs` | 336 | macOS |
| Windows-only; not runnable under a forced platform | `test/support/forced-win32-skip.mjs` | 32 | a Windows host only (skipped on macOS too) |
| launch.sh reads the OS account's own guard folder in a clean environment: it runs only on a Windows host or on a disposable Linux account, selected as that account, in packages/hooks, by: (the command below) (after a real install made its account.json: node test/support/step1-real-install.mjs prepare <slots> claude-code run-shell). Skipped, not passed (MR-586 addendum 8; addendum 9 (b)) | `route.test.mjs` `LAUNCH_SH_SKIP` | 4 | a disposable Linux account or a Windows host (always skipped on macOS) |
| **Total** | | **372** | |

**The account reason (336).** A hook process run for a test takes its account home from the test seam alone, and the seam can bind a home on macOS only (`packages/core/test/support/seams-live.mjs`, commit `7b0573c2`). No Linux binding is added. Without an account the hook refuses every call at its entry, as designed, so on Linux these tests stopped at that refusal and never reached what they test.

**Forced win32 (36 IDs in the Windows group: 32 tests, and 4 arms inside tests that still run).** A forced-win32 arm sets the platform to Windows inside a Linux or macOS test process. Since 1.0.0-rc.4 the ordinary check asks the account reader on those hosts, and the reader refuses a forced platform, so the arm stops at "the account guard directory cannot be determined" with or without a test account. These are **Windows coverage debt**: they run on a Windows host and nowhere else. By file: `mr458-win32-guard-paths` 2, `mr460-uncheckable-input` 6, `mr461-heredoc-cap` 13, `mr463-heredoc-expansion` 6, `mr464-win32-path-lookup` 1, `mr471-heredoc-forms` 3, `mr471-win32-every-folder` 1. The ruling's 33 (MR-586 addendum 8, item 2) are the 32 tests and the Windows arm of `cd5adc87`. The other three arms, under `0fab8ac1`, `663ca3fe` and `8f386026`, are accepted as named Windows debt by MR-586 addendum 10; the POSIX parts of all four parents stay asserted. The four arms are subtests named "forced win32 arm" (ID `a7ac69c5`) of four `mr460-uncheckable-input` tests whose POSIX part still runs on macOS (those four tests are counted under the account reason, because Linux skips them whole), in the order `cd5adc87`, `0fab8ac1`, `663ca3fe`, `8f386026`:

- MR-460 (3): apply_patch longer than the cap adding the guard's own dist/cli.js is refused by name (POSIX and forced win32)
- MR-460 (3) contrasts: a long value that is content is not refused for its length; the path beside it is still checked
- MR-460 (3): a shell tool with no command at all has its other strings checked (Monitor naming .claude/settings.json)
- MR-460 (3) contrasts: inspected calls stay as before (a long value under the cap; a long value for a tool that names no file)

**launch.sh (4 tests, and "the launch.sh part" inside others).** The plugin launcher starts in a clean environment and reads the OS account's own guard folder (`plugins/irontrellis/scripts/launch.sh` lines 2 and 89 to 108). No test condition and no scratch home reaches it, so a test that runs it reads the account of whoever runs the suite. It runs only on a declared disposable Linux account or a Windows host, and never on macOS. In `route.test.mjs` tests that also check other things, the launcher part is a skipped subtest named "the launch.sh part". The disposable-account path is selected by environment (MR-586 addendum 9 (b)), as that account, in `packages/hooks`, after a real install made its account.json (`node test/support/step1-real-install.mjs prepare <slots> claude-code run-shell`):

```
STEP1_REAL_INSTALL_HOME="$HOME" ROUTE_LAUNCH_ROWS=disposable-account node ../../scripts/with-test-seams.mjs --test --experimental-strip-types test/route.test.mjs
```

With that selection on Linux the four whole rows run, and so do the four tests that hold a launch.sh part (their hook-route half is left out there). They ran on the disposable Linux account on 22 December 2026 (step route-disposable: 29 passed, 35 skipped by name, none failed, on both Nodes); see "Results of the final Linux run" below.

The same holds for the entries an approval writes for Codex and Cursor: they start with `env -i` and would read the OS account's guard folder, so in `hook.test.mjs` the two KI 60 rows that ran installed entries assert the entry text on macOS and carry a skipped subtest for running it ("the approved entry, run by a host ...").

## Results of the final Linux run (22 December 2026)

This section is the newest. Where an older section says something else about a result, this one counts. A skipped test is not a pass.

### What ran, and what the results still cover

- **The full run** tested `4917f877` on Linux with Node 24.22.3 and Node 22.18.0. On each Node it gave 9,388 results in 16 packages: 8,666 passed, 716 were skipped by name, 3 are marked as open (todo) and 3 failed.
- **The three failures** are rows 1, 6 and 7 of the private-caller inventory (M10, `mem52-private-callers`). They fail because the inventory still has to be renewed for this release. With a freshly made inventory, all seven rows of that file passed in the same run, on both Nodes. The renewed inventory comes in the commit after this one.
- **Commits after the full run:** `41d9f2b6` adds and changes tests and texts, `28d8b0a7` and `b3fe740e` correct one test file (`packages/cli/test/f25-briefing.test.mjs`), and this ledger commit follows. None of them changes product source.
- **MR-586 addendum 25** lets the full run stand for the test and text change in `41d9f2b6`; the added tests ran at that commit.
- **MR-586 addendum 26** lets it stand for the changed skip reasons: 59 reason texts in 26 test files. A script shows that each file is otherwise identical and that all 689 titles are the same. The proof starts from `b3fe740e`, so it doesn't include the correction of the one test file. The checks that read test sources ran again on the final text.
- **MR-586 addendum 27** lets it stand for the corrected test file. The conditions are in "The rows that need root and several accounts" below.

### The rows that had to pass on the disposable Linux account

At `4917f877`, on both Nodes alike:

- **The fourteen rows without the test condition: 14 of 14 pass.**
- **The sixteen A1 rows: fifteen pass in full. One, `d877c745` (test `7eec7fd6`), passes without its Cursor part**, which is a skipped subtest because that route isn't supported. The run script therefore reports its group as NOT PASSED, and that report stays. In `7eec7fd6` the Codex and SessionStart halves are assertions inside the passing test, read from the test source (called at line 241, asserted at lines 237 and 239). They have no result lines of their own.
- **The rollback row passes:** a real installation and a real witness; a tool call allowed before the history is rolled back is refused after it.

On the final Linux run at `4917f877`, 15 of the 16 installation checks passed in full on both Node versions. The remaining check passed at the top level, with its Cursor subtest skipped because that route is unsupported. The separate wrapper check also skipped its Cursor subtest.

### Rows run at `41d9f2b6`

| ID or group | Result | Note |
| --- | --- | --- |
| `32212999` (step1-hook-timing, the shipped default) | passes on both Nodes | not run on macOS yet |
| the three rows with a changed account home (control, wrong owner, writable parent) | pass on both Nodes | |
| the shipped-default late-answer row, S33 | **red on both Nodes: a named open row, not a pass** | next section. The commit of its receipt is shown by the launch record `rows-mac-01.out` and by the checkout on the machine |

### Rows that were skipped in the full run and ran later

These 47 rows were skipped on both Nodes in the full run, because each needs something that run doesn't have. Each has since run with it, on the same machine, and passes on both Nodes. The table is made from the reports by a script.

| What the rows needed | Result | IDs |
| --- | --- | --- |
| private temporary folder (10) | pass on both Nodes, at `41d9f2b6` | `3b45d430`, `ffb5bf80`, `d7e6ebbb`, `fff47551`, `affc79e3`, `b8d6a78f`, `24af517e`, `de1d06b8`, `d7c69271`, `6077831a` |
| damaged history lines (M20 files) (2) | pass on both Nodes, at `41d9f2b6` | `3d995e01`, `70302fb0` |
| read by 1.0.0-rc.2.3 (3) | pass on both Nodes, at `41d9f2b6` | `5183525e`, `b6d62893`, `cc0a4faf` |
| comparison with 1.0.0-rc.1 (2) | pass on both Nodes, at `41d9f2b6` | `7498bf3e`, `fc6c1904` |
| root, one or more accounts (9) | pass on both Nodes, at `41d9f2b6` | `fc252347`, `c84ba52f`, `d14ce307`, `c5e7e2e8`, `1f090ac2`, `2fad3634`, `748b861e`, `a1733557`, `07ddfd8d` |
| root, real logins and sudo (f25) (6) | pass on both Nodes, at `b3fe740e` | `964fb045`, `671c7f0d`, `1143d150`, `4daa385d`, `faf2f223`, `0b41651d` |
| Vault server (8) | pass on both Nodes, at `41d9f2b6` | `22f8c84b`, `f55abd1f`, `2aee2562`, `076cf348`, `0cff2701`, `8870836e`, `99f20d6a`, `431218b6` |
| local Rekor log (4) | pass on both Nodes, at `41d9f2b6` | `d5f6e536`, `ce9419c9`, `66d56329`, `b7f8a40e` |
| installation record of a new account (2) | pass on both Nodes, at `41d9f2b6` | `00a8eded`, `fb53cc5e` |
| a gateway of 1.0.0-rc.3 (1) | pass on both Nodes, at `28d8b0a7` | `d3802c09` |

For the six f25 rows the table gives the result after the corrections. Their earlier failures are in the next section. The MR-409 row that needs a private folder ran in the full run itself, in a step of its own, and passes on both Nodes.

### The rows that need root and several accounts

Six rows of `f25-briefing` run only as root with test accounts. All attempts stay on record; each result is the same on both Nodes.

| Attempt | Edition | Rows | Command |
| --- | --- | --- | --- |
| 1, with the other root rows | `41d9f2b6` | 3 pass, 3 fail (4b; 16 to 19 and 73; 61) | exit 1 |
| 2, alone | `41d9f2b6` | the same 3 fail | exit 1 |
| 3, with two added messages | `41d9f2b6` and messages that show the child's output | the same 3 fail, each with "Run checkout tests through scripts/with-test-seams.mjs." | exit 1 |
| 4, alone | `28d8b0a7` | all 6 pass | exit 1: the home guard names root's `.irontrellis` and `operator-records` as added |
| 5, alone, with a record store in root's home beforehand | `28d8b0a7` | all 6 pass | exit 1: the home guard names two changed files. Their contents and sizes are the same as before; their times differ |
| 6, alone, without such a store | `b3fe740e` | all 6 pass | exit 0, the guard reports nothing |
| 7, alone, with such a store | `b3fe740e` | all 6 pass | exit 0, the guard reports nothing |

- **First cause, in the test.** Since `d18c9414` (18 December 2026) the live test seams load only with the runner's marker. The three rows build a new environment for another account and didn't pass the marker on, so the child stopped before any product code ran. `28d8b0a7` passes it on.
- **Second cause, in the test.** Row 61 runs commands under `sudo`, which record in root's own home as documented. It removed the files afterwards and left the two folders. When root had a store already, it put the contents back and not the file times. `b3fe740e` puts the times back and removes the folders it made, with `rmdir`, so an unexpected file there still fails the row. The home guard is unchanged.
- **What attempts 6 and 7 show.** Row 61 (`faf2f223`) passes in both, on both Nodes. In attempt 7 both files keep their contents and their times. The time of the folder itself changes; the guard doesn't compare it.
- **Limit of attempts 5 and 7.** The store made beforehand came from refused commands only, because its history had no key. It held a record file and a state file, and no acknowledged briefing.
- **The tested file.** Attempts 6 and 7 ran on a working tree: `28d8b0a7` with the change applied. The test file there has the blob ID `e64973c6f32286579b6db1fe55e562fabbe45a93`, the same as in `b3fe740e`.
- **The same file as an ordinary account:** at `b3fe740e`, entered by direct login, the whole file exits 0 on both Nodes: 115 results, 99 passed, 16 skipped, 6 of them the root rows. All 115 result lines, with their skip reasons, equal those of the full run on the same Node. An earlier run of the same kind at `28d8b0a7` was stopped before it ended, because a newer edition was coming, and counts for nothing.
- **Other tests with the first fault:** a search of the suites found none. Two hand tools have it (`verification/testing/mem52-mac/m26-kill.py` and `m26-foreign.py`); no suite calls them. They are on the next release's list.

### S33, open

- **Why it is red.** On Linux the test harness binds no approved account. The launcher therefore refuses before it starts a worker (exit 2, `HOOK_NO_ANSWER`, "Nothing was changed"). The row expects `HOOK_ACCOUNT_UNSUPPORTED` from a worker. The fault is in the row's fixture.
- **What is tested instead.** The refusal of a hook whose parent runs as another account is tested by the Linux row "MR-487 (3), Linux" of `mr487-foreign-account`, which passes.
- **Part (c)** is about a worker's trust in its front process. S33 (c) runs on no system. The same property is S22 (d) in `step1-worker`: it passed in the trial in the macOS virtual machine, is skipped on Linux, and Windows has no worker. The macOS series before the release runs it.

### The disposable run's changed home (REAL-HOME-CHANGED)

The Hooks command of the disposable-account run ended with exit 1 on both Nodes, with no failed test, because the account's own `.irontrellis` folder had changed. **That run stays NOT PASSED.**

- **Cause, from the source.** The script entered the account from root with `su -`, so Linux still named root as the login account. `underSudo()` compares the login account with the running account (`packages/core/src/operator-records.ts:367`). They differ, so `recordRefusal()` (line 905) asks for `operatorHome(true)` (line 377), which takes the home from the account database and ignores `IRONTRELLIS_HOME`. The tests set that variable to a scratch folder. This behavior is intended and documented in `docs/reference/operator-briefings.md`, "Under sudo".
- **What was written:** the refusal's line in `operator-records/uid-1002.jsonl` and the day's count in `operator-state.json`. Nothing else in the folder changed.
- **Proof by file** (Node 24.22.3, 169 files, each alone): entered by `su -`, 14 files change the home. By direct login none does, with the same test counts.
- **Proof by row** (each row that ran in the 14 files, alone, by `su -`): 36 of 104 commands changed the home, and all 104 tests passed. The reports name the two changed files. What the lines say comes from the source and from the record file, where every line was a refusal.

| File | Rows whose command changed the home |
| --- | --- |
| account-entry-unbound | `3fcb8c4b` |
| codex-deny-form | `738e5752` |
| daemon | `531772e0`, `607a0c3c`, `a13875e6`, `b285f7bb`, `506b0c30`, `b26b9fb2` |
| heap-b-hook | `05ec74e8`, `52745121` |
| hook | `06733d94`, `09ba7f68` |
| init-directory | `b5fa0687`, `dd3de0a3`, `834eacd7` |
| m5-config-names | `ceb61a67`, `5a2b8d7e`, `fc297d22`, `dbf81222`, `8a1c854b`, `dc9d994e`, `d54398b2`, `38f1bc21`, `1ccc6774`, `2b70d826` |
| mr465-launcher-fail-closed | `d561c9b1` |
| mr487-foreign-account | `96a69cdf`, `571559f0` |
| route | `561be1d0` |
| step1-clock-record | `d4a1fe07`, `6a48c747`, `00d5df66` |
| step1-m7-conditions | `aff30f44` |
| step1-planted | `6b8b2edc`, `c3fd369c` |
| step1-timeout-delivery | `67d35c41` |

- **In its place:** the whole Hooks command at `4917f877`, entered by direct login (login account 1002, its own), on 22 December 2026. On Node 24.22.3 and Node 22.18.0 it exits 0: 1,386 tests, 859 passed, none failed, 524 skipped by name, 3 marked as open. The spawn guard reports nothing and the account's home is unchanged. Every title and result is the same as in the first run on the same Node, and the compiled files are the same.
- The same cause applies to the earlier rental run, whose report left this out.
- **Rule for the test procedure:** a run in a disposable account enters it by direct login, never by `su -`.
- The row pass overlapped the start of the skipped rows on the same machine. They used different accounts, checkouts, homes and temporary folders. The row pass ended at 07:03:49 UTC. No test failed during the overlap, and the part that needs root began after it.

### Rows that run on no system

The list is made by a script from 125 test reports: the Linux runs above and the trial in the macOS virtual machine. It has 271 rows without a pass or a failure on either system. The Windows run, the scale runs and the macOS series weren't finished when this was written. The script runs again over all systems before the release, and the list is read then.

**These have no run on Linux or macOS, and the macOS series won't run them either.** The Windows run may still show some of the plugin and Cursor rows; the final list says which.

| Rows | Why |
| --- | --- |
| S33 (c), a part of `0f179044` | See "S33, open". The row itself ran on Linux and is red |
| `7dfcc4f7` (step1-order, Q1) | Open. It needs a fault seam on the real path (`src/hook.ts:919`), and the product has none |
| `e19cade4`, `49825946` (KI 60) | The approved Codex entry, run by a host. On macOS it reads the account's own guard folder, so it needs a disposable macOS account. On Linux the whole row is skipped |
| `cbe59ffa` (MR-477) | On Linux and macOS the launcher of this release prints no value from the caller, so there is nothing to cut. The row ran on Windows on 16 December 2026 |
| 11 rows for the Claude Code plugin through the front: `434d24c2`, `ba1b6446`, `824d64f0`, `92d44555`, `a2cb2fa0`, `5e66c045` (3 times), `9699f89a` (3 times) | The route isn't supported in this release. `ba1b6446` ran on Windows on 16 December 2026 |
| 38 rows for Cursor: `9e6917c9`, `b9ba2b66`, `20cf598e`, `41e3adaf`, `faefd974`, `7e8d0193`, `159605d8`, `06d1c2ca`, `80130810`, `145f41a1`, `b0932e82`, `ffd4894d`, `322c6615`, `0a282735`, `f6b06246`, `d8b97d6d`, `96e418fb`, `13c3c399`, `7c4972f7`, `f859d6ee`, `f320d561`, `8f3b0dfe`, `88aa46b9`, `6b2994d6`, `99153da1`, `55c21d6d`, `173bd604`, `f9435855`, `36799189`, `7fbb2731`, `ecfff6d5`, `55fa8c6d`, `338a8d00`, `47befb35`, `838f031e`, `f3dea9b5`, `a78770d8`, `01316c38` | The route isn't supported in this release |

**These run and are marked as open (todo), so they don't count as passed:** `c03c24bc`, `32d05d69`, `bed6012f`, `ee604edf`, `c9c16635`, `64040c0e`, `13ea52bd`, `7ebd68eb`, `747e808f`, `c6920151`.

**These wait for a run that is still to come:**

| Rows | Run |
| --- | --- |
| `a2e762dd`, `b58af6af`, `0b883a85`, `dea286cc`, `b6f99def`, `9bd63a19`, `969f2786` | The macOS series before the release |
| `423368e3`, `49a60552`, `dcc54af6`, `b4987963` | The scale runs, under way |
| 163 rows that need Windows | The Windows suites, under way. On 16 December 2026, 157 of them ran there: 153 passed on both Nodes, `09060b7d`, `23c063be` and `3cf62905` failed on both, and `a9cf6075` failed once, on Node 24. It passes in the first Windows run of 22 December 2026; the cause of the one failure is unknown. The other six did not run on 16 December. |
| 24 rows that the Windows suites skipped on 16 December 2026: `319d5b46`, `b824f754`, `62bbcc5b`, `dd4a97fb`, `14581565`, `de709a9b`, `d1a683d8`, `1e6e146c`, `1ce7ff37`, `91470c67`, `46123d2e`, `e2512645`, `46f7bc7e`, `ce6d490f`, `b956bbcb`, `675d449a`, `906fb009`, `799da282`, `dc3c5312`, `a980679c`, `45ca37f7`, `38b7cc64`, `80f676e8`, `a9e7d525` | Three need a standard account and are in the second Windows run. The others need a set-up or a person; docs/TESTING.md says when each last ran |

**10 entries are names only:** `0538ead0`, `40b292e8`, `1d2520f4`, `b67ba1ab`, `f05831ff`, `b4d46457`, `a709dcf7`, `caf1862e`, `6592ecb3`, `89cdff2b`. On Linux they stand for the macOS half of a daemon test. On macOS that half runs inside the test itself. All of these tests passed in the trial.

## Update after the first Mac run (22 December 2026)

These tests ran in macOS 27.3 (26C62) in a virtual machine on Apple silicon, with Node 24.22.3, on the source of this change. The product was built from the parent commit, because this change edits no product code. There were two runs. The first covered every test file named here. The second repeated `step1-pins`, `hook` and `mac-temporary-folder` after a review changed them. The later edits changed the documentation and its generated issue index only. Both runs are preparation. They do not replace the Mac series before the release, which runs every Hooks test. The Linux results of this change come with the full Linux run on this commit.

### Four rows that were red on macOS

| ID | File | What changed | State in that run |
| --- | --- | --- | --- |
| `8294826c` | step1-pins (S34) | The earlier row describes entries that a host still starts after a change by hand. 1.0.0-rc.4 refuses them on macOS and Linux at the account check. The row keeps its title and body and now runs on Windows only. The new row `c4131e75` states what 1.0.0-rc.4 does on macOS and Linux. | `c4131e75` passes in both runs. `8294826c` is back as a named skip since the second run. It did not pass on macOS. It later passed in all four Windows runs described below. |
| `d5c4fd9c` | step1-deny (S2) | Calls 2 to 9 and 12 stay as recorded from 1.0.0-rc.3.1. The other calls and the writes were recorded from this source, after a ruling for each difference. The fixture names the version of each entry, and the title does too: the ID is now `df01bb1a`. | Passes. With one byte changed it fails, for an entry of each version. |
| `11d1eafb` | step1-budget (BUDGET-3) | The hook route runs. The plugin part is a row of its own, "the plugin route steps aside" (`434d24c2`), and is skipped by name because the plugin is not in the deadline's list. | The hook route passes. `434d24c2` is open on macOS and Linux. |
| `2dbcd2db` | step1-clock-record (m7) | The fixture gets a test account and keeps the project folder's identity when it is restored. | Passes. |

m7 checks that each timing sample carries its own ID and its own clock readings, and that the report can be computed again from them. It proves nothing about the product's decisions.

### Other rows changed

- `f25-hook`: the subtest `660a5233` is now `d941f817`. On macOS the account's approval pins the history's ID, so the operator line names it. It was red before and passes now.
- `hook`: `deef26fb` is now `5dd2a30b`. A format-1 history is refused with failOpen approved as well. New: a migrated history with failOpen approved. The row passed under its earlier title in the first run and under the new one in the second.
- `write-bound` (item 17): the row compares every file in the state folder by size and hash. It leaves out by name its own probe log, the slots it made, the operator lines and `operator-state.json`, which counts them for the day. The operator lines are checked separately. With one added byte the row fails.
- `route`: child processes get this run's temporary folder, and three rows check that `init` printed the history's ID. The plugin's rows stay skipped by name.
- `heap-b-admission` (T29): the status command now reads the test's own account on macOS. All four rows pass.
- `e2e-rollback` in `packages/witness`: the hook row asserts `ROLLBACK_DETECTED (WITNESS_AHEAD)` with exit 2. All ten rows pass on macOS.
- New: `mac-temporary-folder.test.mjs` (`9d94b079`), macOS only. A project, its state folder and `TMPDIR` under `/var/folders`: an allowed call passes and an ungranted one is refused, by the physical path and through the `/var` link.

### Still open

- The earlier report listed the plugin check `434d24c2` as skipped. A skip gives no passing result for a plugin or Cursor check.
- On 22 December 2026, we tested Windows under an administrator account and a standard account at `41d9f2b6` on Node.js 24.22.3 and at `44f5eadd` on Node.js 22.23.5. All four runs passed the Windows-only check `8294826c` and skipped `c4131e75`. The Hooks suite as a whole failed in each run.
- The Windows sentences on `failOpen` in known issue 77, the Hooks README and OPERATOR.md come from the source. The later Windows runs do not establish all of those claims.
- `24f4c2e4` passes in this run. `972ffdc1` passed in the earlier run of all Hooks tests on the same virtual machine. Both keep their entry in the older table until the Mac series.
- `7dfcc4f7` stays a skip that runs nowhere.

## Update after the change to the tool check deadline's list (22 December 2026)

The deadline's list in 1.0.0-rc.4 holds direct installations of Claude Code and Codex on Linux and macOS. Cursor and the Claude Code plugin have left it (known issue 148). Tests that need the deadline on one of those two are named skips on every system. A skip is not a pass: this is test debt for each system, not for Linux only.

Reason for the Cursor rows on Linux, word for word: "route cursor/linux/entry not supported in 1.0.0-rc.4 (MR-584/MR-585); front coverage is 1.0.0-rc.4 test debt".

Measured on Linux with Node 24.22.3 and Node 22.23.5, the same result on both, in the eight test files this change edits:

| File | Rows that now give the route reason instead of the account reason | New rows, all skipped |
| --- | ---: | ---: |
| step1-l17 | 1 | 0 |
| step1-limit | 7 | 4 |
| step1-order | 2 | 0 |
| step1-planted | 0 | 2 |
| step1-timeout-delivery | 3 | 0 |
| step1-worker | 1 | 0 |
| **Total** | **14** | **6** |

- The 14 rows were already skipped on Linux. Their number does not change, only their reason, so the account reason above now covers 14 rows fewer.
- The 6 new rows are the Cursor parts of tests that ran several hosts in one test. The parts for the other hosts are still there under the earlier titles.
- No row that passed before is skipped now, and none failed. The eight files gave 208 rows: 91 passed and 117 were skipped.
- The other two files, guard-native-feeder and session-front, have no skip.

These 14 rows leave the account lists below. On macOS they are skipped for the same route reason, so the Mac series does not have to pass them:

- `step1-l17`: S62 (5): the end of Cursor, with the same unfinished record and a live writer, keeps Core's allowance (100 records)
- `step1-limit`: the delivery bound through the exit (Astra 20261212T221341Z section 1): a front spent at its entry, its refusal on stdout (cursor), the host stream full: the parent sees exit 2 by the installed timeout from the front's start, before any drain
- `step1-limit`: the delivery bound through the exit (Astra 20261212T221341Z section 1): a front spent at its entry, its refusal on stdout (cursor), the host stream draining: the parent sees exit 2 by the installed timeout from the front's start
- `step1-limit`: the delivery bound through the exit (Astra 20261212T221341Z section 1): a front spent at its entry, its refusal on stdout (cursor), the host stream closed: the parent sees exit 2 by the installed timeout from the front's start
- `step1-limit`: S29 (Astra 20261212T230402Z; r3 section 3.5, Astra 20261213T001306Z), Cursor's structured deny at exit 0, completion seen past the limit through a wall step of about 24 s: blocking (exit 2), no word, nothing recorded
- `step1-limit`: S29 (r3 section 3.5 point 5), in real time: Cursor's structured deny at exit 0 confirmed just past the limit: acknowledged at once with the reply's own exit 0 (Astra: assert the actual Cursor exit), recorded
- `step1-limit`: S29 (r3 section 3.5 point 5), in real time: a late NON-denial (Cursor's allow) confirmed just past the limit: never a late grant: blocking (exit 2, not the reply's 0)
- `step1-limit`: S29 (r3 section 3.5 point 2; Astra 20261213T023659Z): cursor's structured deny with an empty standard error: the completion is captured at standard output's success, and an unused descriptor 2 is never set up (its fstat held 1.1 s if it were): exit 0, recorded once
- `step1-order`: MR-530 (Astra 20261214T091350Z): cursor sessionEnd with an earlier call still recording: its wait ends by 3,000 ms from its origin (not 4,000), leaving 5,000 ms of its 8,000 ms deadline; it goes on with the sentence
- `step1-order`: S59 (r3): a Cursor start carrying both conversation_id and a different session_id finds the predecessor that a tool call with only conversation_id left (the protocol's own reading on both ends)
- `step1-timeout-delivery`: MR-569 item 2 (N1 a, b): the front's own HOOK_TIME_LIMIT refusal on a full stdout (cursor), bound one second. Read only from 400 ms past the limit: the front is still there, and the refusal arrives whole in the host's blocking form, exit 2, within one second past the limit on the front's own clock. Never read: the same exit by the same bound, nothing of the hook on the stream, no allow form on either stream
- `step1-timeout-delivery`: MR-569 item 2 (N1 a, b; past the absolute end): a front spent at its entry 1100 ms before its installed timeout is already past its limit plus one second, so its HOOK_TIME_LIMIT refusal (cursor, stdout) gets no extra time and is attempted at once as before: whole in the host's blocking form on a stream that takes bytes, exit 2; on a full stdout never read the same exit, nothing of the hook on the stream, no allow form, and the front leaves at once, with no wait
- `step1-timeout-delivery`: MR-569 item 2 (N1, the decision stays closed): the worker's allow is let go 250 ms past the limit, while the front's HOOK_TIME_LIMIT refusal waits on a full stdout (cursor): the host gets the refusal only, whole, exit 2, never the allow; the worker handed in its reply and got no "written"
- `step1-worker`: B3 (r3 section 3.2): the worker publishes the hash of the protocol's own session id: a Cursor event carrying both conversation_id and a different session_id is published under conversation_id, as Cursor's reading keys the session

The 6 new rows, skipped on Linux and macOS:

- `step1-limit`: S3 (Part A), the part for cursor beforeShellExecution: the front's own refusing form
- `step1-limit`: S3 (Part A), the part for cursor beforeMCPExecution: the front's own refusing form
- `step1-limit`: S3 (Part A), the part for cursor preToolUse: the front's own refusing form
- `step1-limit`: S29 (Part A), the part for cursor beforeShellExecution: the last instant against a full or closed stdout
- `step1-planted`: planted lock (Part A, RA14-CAUSE-02 finding 2), the part for cursor beforeShellExecution: an unusable .lock in the route's folder
- `step1-planted`: planted lock (Part A, RA14-CAUSE-02 finding 2), the part for cursor beforeShellExecution: a .lock that links to a file elsewhere

## Update after MR-586 addenda 17 and 18 (20 December 2026)

Changes of the sixth round (Fable review of AC-03 to AC-05). Simulations only; nothing here has run on a Mac, on Linux or on Windows.

### Uncovered code: `src/hook.ts:919`

`7dfcc4f7` (step1-order, Q1: a session start whose launcher route value was lost before main) is a named skip that runs **nowhere**. Reason, word for word: "uncovered: needs a fault seam on the real path (src/hook.ts:919); MR-586 addendum 17".

- The rule under test fires only when the route value is missing on a launcher's session event. In 1.0.0-rc.4 the account check refuses a process whose script is not the installed launcher before that rule is reached, and the unmodified launcher always hands the value down. No test can make the value go missing.
- The driver that named itself the launcher (`support/step1-lost-route-driver.mjs`) was rejected by addendum 17 and is deleted. The row uses `support/lost-route-driver.mjs` again, as before this branch.
- **Debt:** the branch at `src/hook.ts:919` ("no route value": the unresolved busy answer) is defensive code with no test until the product has a fault seam on the real path. That seam needs its own ruling.

### One more row that must pass on the disposable Linux account: fourteen

`c71a96a3` (account-start-unseamed, "an unseamed project without a recorded approval gets CONFIG_INVALID") joins the thirteen. Its child loads the product without the test condition, where the account reader names the OS account's own home. On a Mac that is a person's real home, so the row is a named skip everywhere but the disposable account (the spawn guard's reason). It passed in every simulation before this change. Run script edition 04 lists it; a skip there is NOT PASSED.

The same change in `support/account-start-pack.mjs` (run by hand on a packed archive): the part that asks the packed reader for its location is a subtest with the same skip.

### The sixteen A1 rows: expected texts corrected from the source

They ran on 22 December 2026 ("Results of the final Linux run" above). Before that, the review found by reading that eight of the sixteen would fail on their first run. Corrected from the product source, each constant with its file and line:

- the preview sentence with `--dry-run` is "... then replace --dry-run with --write in your own terminal." (`src/cli.ts:412`, `:442`): `5bfcba78`, `c46bdf19`, `baf19770`, `ed8c87dc`.
- `d354f92c`: a denied write is exit 2, empty standard output, the reason on standard error (`src/protocols/claude-code.ts:105-106`). Commit `467f8b4a` had changed this to exit 0; that was wrong and is put back.
- a prepared project that is not installed answers "installation unverified" (`src/cli.ts:607`), and `choose --status` says "unverified" or "no matching record" by whether the account record is on file (`src/guard-account-publish.ts:451`, `:428`); the rows read that state and assert the one answer it gives.
- `cd9575d6`: on an account without Claude Code `install --plugin` gives one sentence, "Cannot verify the installed IronTrellis plugin files. ..." (`src/guard-account-publish.ts:176`); the row asserts the premise and that sentence.
- found on the same reading: `f98be91b` (`choose 4` and `choose yes` are a usage error, `src/argv.ts:189`); `baf19770` (a project settings file that switches hooks off is refused whatever a later file says, `src/setup.ts:794-797`).

Three titles said more than the row asserts (`42a8cfc2`, `f98be91b`, `baf19770`). They are renamed so that each says what the row asserts; the bodies are byte for byte as they were. The test ID is the first 8 hex digits of the SHA-256 of the title, so each test has a new ID (next section). The label "A1 <rc.3 row ID> (" at the start of each title is unchanged, so the run script's lookup by that label is unchanged.

### Three A1 tests renamed (old ID to new ID)

The A1 row ID is the ID of the rc.3 row in the file named in the title; it does not change. The test ID is the ID of the A1 test in `a1-scoped-commands-disposable.test.mjs`.

| A1 row (rc.3 ID) | Old test ID | New test ID | What the old title said that the row does not assert | What the new title says |
| --- | --- | --- | --- | --- |
| `f98be91b` | `1f632f7c` | `672dc673` | any other word is refused with the fixed sentence | choose 1, 2, 3: the fixed sentence; any other word (4, yes): a usage error, exit 1, nothing on standard output (`src/argv.ts:189`) |
| `42a8cfc2` | `ea6c2fdc` | `4f213927` | a prepared project gives "no matching installation" | a prepared project that is not installed is "installation unverified" (`src/cli.ts:607`); "no matching installation" is the folder that is not set up; `--dir` wins over the working folder; the status JSON names the folder |
| `baf19770` | `349c0ea2` | `4a7e193c` | a later file that turns hooks on lets the preview through | a project settings file that switches hooks off is refused whatever a later file says (`src/setup.ts:794-797`); a user file that switches them off is refused unless a later file turns them on; an unloadable user file is refused; `--allow-disabled` is a usage error |

### The spawn guard: stricter in four places

Nothing that was refused is let through. New refusals, each with a test in `spawn-guard.test.mjs` (`ac03aa9a`, `04fd8c43`, `2fed503f`, `3c58f276`):

- **plain** (a tool start with any environment) no longer runs Node on a file of this package, Node with an option or inline code, Node with no script, a command string that runs Node, or anything from inside `dist`, `src` or `bin`. The three sites that did this are a named skip (`c71a96a3`, the pack row's part) or a checked start with the test condition (guard-native-feeder and two cross scripts).
- a command line that clears, unsets or sets `NODE_OPTIONS`, `HOME`, the runner's marker or an account path: `env` with any option (also behind `nice`, also inside a command string), `env NAME=value`, an assignment or an `unset` in `sh -c`. `execArgv` counts as the place of the test condition for `fork` alone.
- every path is compared with its links resolved, a path that does not exist yet through its deepest existing ancestor, letter case ignored. A link to the real home with a new folder behind it is the real home.
- the rule for account paths also covers `CLAUDE_PLUGIN_ROOT`, `CLAUDE_CODE_PLUGIN_CACHE_DIR`, `CLAUDE_PROJECT_DIR`, the child's working folder and a `--dir` argument.

Not done: the guard does not look at the real account's own folders to see whether one of them is itself a link to somewhere else; a copy of `launch.sh` under another name is not recognised; in-process product code is outside the guard (review notes S5, S6).

### `b44653c0`: the macOS state-home arm tests the state home again

Before, the macOS arm moved aside `<account home>/.irontrellis`, which also holds the account record, so every planted kind was refused for the missing record. Now the project is approved with a state home of its own outside the account's folder (the record a captured `IRONTRELLIS_HOME` gives), that folder is planted, and the account record stays where it is. A refusal is asserted by its reason and path (the session's route record under the planted state home cannot be examined).

**For a ruling:** with the state home as a dangling link the call is ALLOWED on macOS and nothing is created at the link's side. The worker reads the state home the account record names; behind a link that leads nowhere every read finds no file, as in a new state home. The harness's front keeps its run folder in the bound account's own state home, so what an installed launcher's front does is not shown. The row's expectation (refused) is kept as a TODO subtest that runs and fails; the row itself passes.

### Skip reasons in route.test.mjs (addendum 18)

- `cbe59ffa` and `2b90c12e` stay named skips on POSIX. Confirmed against `plugins/irontrellis/scripts/launch.sh` (141 lines): it names `CLAUDE_PROJECT_DIR` nowhere, has no `awk` and no cut, prints literal lines only (6, 9, 10, 39, 46, 132, 135), and tells Windows by `uname` alone (35-43). The cut of a printed value (`cbe59ffa`) has no code left. The Windows answer of `2b90c12e` is still there (38-41) and that row runs on a Windows host. The skip texts cite addendum 18 and these lines.
- The launch.sh parts of `d76be608`, `a0f314d8` and `2be29a3d` carry the F2 reason ("route claude-code/<system>/plugin not supported in 1.0.0-rc.4 (MR-584/MR-585); front coverage is 1.0.0-rc.4 test debt"). `bin/guard-events.mjs` still lists the plugin route in this tree, so the other plugin parts, which have bodies, still run.

### `24f4c2e4`

Left red on purpose: the fix is the product's (addendum 18). The row is the regression detector.

### State in the simulations now

Top-level tests by ID, both Nodes alike on macOS: 1,201 pass, 31 fail, 97 skipped, 7 failing TODO, 2 passing TODO. Forced Linux: 831 pass, 14 fail, 490 skipped on Node 24.22.3; 832, 13, 490 on Node 22.18.0. Against the runs of the addendum 16 update the only status changes are `c71a96a3` (pass to skip, all four runs), `7dfcc4f7` (pass to skip on macOS; a skip before and after in forced Linux, with the new reason) and the four new guard tests (pass, all four runs). The 31 red on macOS are the same 31 by ID.

`3fcb8c4b` (account-entry-unbound, M6) failed once in its own teardown under load (`ENOTEMPTY` while the refused call's recorder was still writing; 3 of 4 runs of the file beside a full run, 6 of 6 clean alone). Its removal now waits, bounded, as fifo-history's does; it passes in the four final runs.

## Update after MR-586 addendum 16 (20 December 2026)

This section is the change since the section below (addenda 11, 12 and 14), by test ID. The figures come from the same two sandbox simulations on a Mac, Node 24.22.3 and Node 22.18.0, at `3e47d24e`. They are not a Mac result and not a Linux result.

### Must pass on the disposable Linux account before the tag

Ruled (addendum 16 (a)): the thirteen tests that only make sense without the test condition are named skips everywhere except the disposable Linux account (the spawn guard's one exception, addendum 14), where they must run. **That account is the only place they run, so each must PASS there before the tag.** The run script is `mr586-linux-run-03.sh` (edition 03; not in this repository): it runs their files after the seamed suite, on both Nodes, and writes one line for each ID and a verdict to `MUSTPASS.txt`. A skip, a failure or an absent row counts as not passed. Edition 07 of the script ran on 22 December 2026; the results are in "Results of the final Linux run" above.

| ID | File | Step of the run script | State before the tag |
| --- | --- | --- | --- |
| `55fd1ff9` | account-start-unseamed | unseamed-start | passed on both Nodes at `4917f877` |
| `23fdbe37` | claude-plugin-environment | plugin-environment | passed on both Nodes at `4917f877` |
| `5ecbe2fc` | claude-plugin-environment | plugin-environment | passed on both Nodes at `4917f877` |
| `069a91ef` | daemon | daemon-disposable | passed on both Nodes at `4917f877` |
| `1c020a24` | daemon | daemon-disposable | passed on both Nodes at `4917f877` |
| `39ad1820` | local-check-protocol | local-check-protocol | passed on both Nodes at `4917f877` |
| `6311e322` | local-check-protocol | local-check-protocol | passed on both Nodes at `4917f877` |
| `26da94c1` | local-check-protocol | local-check-protocol | passed on both Nodes at `4917f877` |
| `a90c7bf0` | local-check-spelling | local-check-spelling | passed on both Nodes at `4917f877` |
| `2f8fce77` | mr545-entry-args-removed | entry-args | passed on both Nodes at `4917f877` |
| `661752cd` | mr545-entry-args-removed | entry-args | passed on both Nodes at `4917f877` |
| `343e0f30` | mr545-entry-args-removed | entry-args | passed on both Nodes at `4917f877` |
| `d2dd06fc` | mr545-entry-args-removed | entry-args | passed on both Nodes at `4917f877` |

Their record before the guard, by Node (corrected; the section below gave one figure for both): at `944cd6c2` on Linux all thirteen passed on Node 22.18.0; on Node 24.22.3 twelve passed and `2f8fce77` failed. All thirteen passed in both macOS simulations before the guard. All thirteen are skips now, in all four simulation runs. The fourteenth test with the guard's reason, `32212999` (step1-hook-timing), is not one of them: it failed on Linux on both Nodes and in both macOS simulations before the guard, and was already a skip in the forced-Linux simulation. Edition 03 runs its file too and reports it by name.

Sixteen more rows must pass there (addendum 16 (b)): the rows of MR-586 A1 that have no counterpart in the install planner, each mapped by ID to the real 1.0.0-rc.4 commands with a scope in `a1-scoped-commands-disposable.test.mjs` (step a1-scoped). They are new tests, named skips everywhere else with the reason "runs the 1.0.0-rc.4 install, choose and statusline commands on a real account record, without the test condition: only on a disposable Linux account ...". They ran on 22 December 2026; see "Results of the final Linux run" above. Their expected texts are taken from the product source.

| A1 row | New test | The rc.3 row's file | What runs on the account |
| --- | --- | --- | --- |
| `d877c745` | `7eec7fd6` | hook | on a real install: the entry that install codex --scope project --write wrote, with a guard that exits 7 in the launcher's place, is exit 2 with the fixed [HOOK_NO_ANSWER] line for PreToolUse and passes 7 through for SessionStart; the Cursor entry is exit 2 with no reason (the rc.4 contract, Coordinator ruling 21 Dec 2026, MR-555 L1(b)) |
| `5bfcba78` | `86133ebc` | route | 1.0.0-rc.4 on a real account: choose --decline, --reset and --use-hook write nothing; an rc.3 choice file is only reported by choose --status (declined; unreadable when corrupt) and changes neither the install preview nor the status line |
| `d354f92c` | `a9bf04cc` | route | on a real install: choose --decline is refused and writes nothing; an rc.3 decline planted for the installed project leaves the record, the status and the guard as they were (a session is admitted, a granted call goes through, a write to the project's hook file is denied as PROTECTED_PATH) |
| `c46bdf19` | `f6537708` | route | 1.0.0-rc.4 on a real account: with a FIFO where a Claude Code settings file or the project's hook file would be, the install preview and choose --status return at once; the preview is refused with the one sentence and nothing is written |
| `80384351` | `49d3ce24` | route | on a real install: choose --status names ONE recorded route (hook, project) and says whether the installed files are the verified ones: match after the install, unverified once the handler in settings.json is another command, match again when it is put back |
| `f98be91b` | `672dc673` | route | 1.0.0-rc.4 on a real account: choose 1, 2 and 3 are refused with the fixed sentence (choose 2 with the init sentence), exit 1, and any other word (4, yes) is a usage error, exit 1, with nothing on standard output; none writes a choice, a project or an account entry |
| `42a8cfc2` | `4f213927` | route | 1.0.0-rc.4 on a real account: one line each, from the account record alone: a folder that is not set up is no matching installation (installation unverified before the account's first install); a prepared project that is not installed is installation unverified; an installed one gives the recorded route, scope and fail-open setting, by --dir, by the working folder and by Claude Code's status JSON; --dir takes precedence over the working folder |
| `6bce7bed` | `8d16fdc2` | route | 1.0.0-rc.4 on a real account: init says the project is prepared and that install comes next, with ~ for the home, and prints the scoped install command; --verbose prints every step; choose 2 prints its one refusal and prepares nothing |
| `57e170fb` | `7bef86e1` | route | on a real install: the status line does not look at the session at all ("session unchecked"): the same line for a session the guard has not seen and after the installed entry admitted it |
| `baf19770` | `4a7e193c` | route | 1.0.0-rc.4 on a real account: install --scope project reads the hooks switch from the user, project and local files in that order, the last file that holds it deciding; a project settings file that switches hooks off is refused with the one sentence whatever a later file says; a user file that switches them off is refused unless a later file turns them on; an unloadable user file is refused whatever a later file says; --allow-disabled is a usage error |
| `79f3d647` | `af84dd36` | mr465-plugin-shell | 1.0.0-rc.4 on a real Linux account: choose --status in a prepared project with the plugin enabled prints the account status with the --plugin install line and no shell warning |
| `cd9575d6` | `3f6fc992` | mr465-plugin-shell | 1.0.0-rc.4 on a real Linux account: with no plugin route at all choose --status prints the plain status and no warning, and install --plugin is refused by name of its cause (the plugin is not enabled, or its files cannot be verified), with no shell warning |
| `d78a9f6f` | `4b15b9bb` | mr465-plugin-shell | 1.0.0-rc.4 on a real Linux account: the plugin enabled in a folder that is not set up: choose --status names the --plugin install line, with no warning, and choose 2 prepares nothing |
| `ed8c87dc` | `c5ad82c8` | mr465-plugin-shell | on a real install: neither the preview, the typed install, choose --status nor the status line says anything about a shell; the installed entry is the fixed /bin/sh form |
| `2e45da83` | `6d8b126d` | mr465-plugin-shell | 1.0.0-rc.4 on a real Linux account: choose 2 is refused with its one sentence before and after init, runs no init, writes nothing and prints no shell warning |
| `5860f60c` | `03fe44d1` | heap-b-hook | 1.0.0-rc.4 on a real account: choose 2 beside an existing history is refused, leaves the history byte for byte and writes no project file; init on a new project completes in one run with no heap refusal |
| `023090a3` | `87a63d16` | hook | 023090a3 (hook.test.mjs "install prints the host settings and --write merges them without duplicating"): the planner's document for a project with no settings file, byte for byte; merged into a file with other hooks it is added once, and planning again changes nothing |
| `daa6318d` | `44ab1f47` | hook | daa6318d (hook.test.mjs "install --write on existing settings: unrelated hooks and settings kept, our old command replaced in place, idempotent, --dry-run shows the diff"): an rc.3 entry is replaced where it stands, everything else and the file's indentation are kept, the change list names each event, and a second plan changes nothing; a duplicate of ours is refused, not removed |
| `90550085` | `0016a0a3` | hook | 90550085 (hook.test.mjs "install refuses malformed or unmergeable settings with a clear message and leaves the file as it is"): every malformed or unmergeable document of that row gets the planner's one refusal, word for word, and no plan; an empty object is planned |
| `49b7da13` | `a856c54b` | hook | 49b7da13 (hook.test.mjs "install on Cursor and Codex files: our handlers replaced in place, foreign ones and version kept"): in Cursor's and Codex's files an rc.3 handler of ours is replaced where it stands and foreign ones are kept; Cursor's version 1 is kept, any other version is refused (rc.3 kept it) |
| `aa2beb2d` | `357883c4` | hook | aa2beb2d (hook.test.mjs "review block 5: install counts only a catch-all guard, refuses wrappers and look-alikes, disableAllHooks and lossy numbers; --replace-command; atomic write"): the planner counts our entry only in a catch-all group and refuses a narrow copy, a wrapper, a look-alike, disableAllHooks and any number that is not a plain integer (also in a file that is up to date: rc.3 accepted that); an entry it does not recognise at all is left alone and ours is added |
| `d5251cb2` | `9d498f77` | route | the "verified hook route" part: the planned document is what the recorded entry verifies against, and the status check's second plan finds nothing to change; one changed handler value and it is not verified |
| `4a4d71c0` | `88f2b974` | route | the "is not a hook route" part: that row's planted file does not verify against a record and the planner refuses it; another program named irontrellis-hook is replaced, never kept |
| `b1eff3a1` | `bf759507` | route | the settings-file part: an installed file that also sets disableAllHooks true does not verify and is refused by the planner; set to false it verifies and plans as unchanged |
| `a861887f` | `009b6391` | route | the settings-file part: a settings file that cannot be loaded never verifies against a record and is never planned |
| `5b897971` | `de286e55` | platform | 5b897971 (platform.test.mjs "MR-351 row 77: install codex/cursor on win32 writes the bare irontrellis-hook command (no /bin/sh there); on POSIX the /bin/sh entry"): on Linux and macOS every planned Codex and Cursor command is the /bin/sh entry behind an empty environment, and the whole document is pinned; on a Windows host the planner prepares no account entry at all |

With the ten planner tests of `account-settings-plan.test.mjs`, all 26 A1 rows now have a 1.0.0-rc.4 test. One of the sixteen accepts either of two fixed sentences (`cd9575d6`, the refusal of `install --plugin` where nothing enables the plugin): the first run records which, and it is then pinned.

### Titles that changed (old ID to new ID)

| Old | New | File | What changed |
| --- | --- | --- | --- |
| `8cd254c7` | `738e5752` | codex-deny-form | title only: under the test condition the seam supplies the entry word and no account home is bound; the unverified entry form is not reached. The recorded bytes are the same |
| `d5e7192b` | `cd5a7955` | codex-deny-form | the same, for the full standard error |
| `4e41d97c` | `ff1f73a1` | daemon | title only: it says the row runs under the test condition. It still reaches the unverified-entry form (`hook-launch.mjs` `launchClient` refuses before the seam is consulted; the three session openings get the reinstall sentence, which only that form gives). The section below says otherwise for this row; that was wrong |

None of the three is among the 372.

### The spawn guard, one rule more

`spawn-guard.mjs` refuses one more kind of start (rule (d)): a child whose `USERPROFILE`, `IRONTRELLIS_HOME`, `IRONTRELLIS_HISTORY`, `IRONTRELLIS_HOOK_CONFIG`, `IRONTRELLIS_WITNESS_POLICY`, `CLAUDE_CONFIG_DIR` or `CODEX_HOME` names the real account home, or the real account's `.irontrellis`, `.claude`, `.codex`, `.cursor` or `IronTrellis-bureau-key` folder, or a path inside one. Before, such a child was started when it had the test condition and a scratch HOME, and `init` would have written the real state folder. Two new tests in `spawn-guard.test.mjs` (`c61e3cca`, `29d5d1c6`) show it, and show that the scratch HOME the guard gives a test process hides no use of the real home. In the four final runs the guard refused nothing outside its own test.

### The reds of the macOS simulation, by name

Of the 39 tests the section below calls real reds, 31 pass now and 8 do not (corrected in the update after addenda 17 and 18 above: `7dfcc4f7` was counted as fixed and is not). Each is classed as a test bug, a product defect, or an answer that is stricter by design and needs a ruling.

Fixed, test bugs (31):

- the project file was edited after the account approved it (6): `23db653a`, `4a3e08f0`, `6ebbc056`, `ac3d3484`, `f8ff40d9`, `fd2a8cd7`. The edit is now made before the approval (`support/step1-harness.mjs` `newProject`, options `configure` and `failOpen`).
- the row moved HOME or the state home away from the approved account (7): `0fa32770`, `1cab294c`, `b44653c0`, `4b941444`, `e54cac5d`, `ef893f29`, `f320d561`. In `1cab294c` one arm (the state home configured through a link) cannot exist on macOS, where the account record holds a physical path; there the arm is the file named through a link to the account home.
- session keys are beside the history, not in the state home (7): `0280e45e`, `12e74be2`, `4b7ef643`, `566052b5`, `505154e8`, `d19b9af7`, `3cbf45e7`.
- stale fixture, command or text (2): `a5d6a362` (the broken copy lacked `hook-launch.mjs`), `5395f31b` (the load refusal of 1.0.0-rc.4 is one fixed reply with no exception text, as MR-539 addendum 21 items 1 and 2 rule and name this row; asserted whole, the cause shown by a contrast).
- `7dfcc4f7` stood here as fixed. That was wrong: the new driver named itself the launcher, and MR-586 addendum 17 rejected it. It is a named skip and uncovered code now (the update above).
- `1ebcd279` (MR-577 M4): the account preload loaded the event table before the row's rewrite; on macOS the rewrite is registered first.
- `720fb95a`, `91d5d628`, `967509a5`: the removal preview's inode-reuse sentence (since `39faed3f`).
- `0fc6a004`, `e1b3b944`, `c01e24eb`: the hand-back expectations ruled in MR-586 addendum 6 (the change of `c5b1aeb9`, unchanged).
- `f0712396`: the in-process decision had no account bound. `22e32d28`: the row measured its whole file against a 1,750 ms limit that bounds one hook process; each route now runs in its own process.

Still red (6) and two skips:

| ID | File | Class | What it needs |
| --- | --- | --- | --- |
| `972ffdc1` | step1-worker (S22) | product defect, fails closed | a worker word given twice exits 2 with both streams empty; the row asks for the host's refusing form |
| `24f4c2e4` | step1-deny (S24) | product behaviour, for a ruling | the operator line of HOOK_STILL_WORKING carries no agent and no history; HOOK_TIME_LIMIT's does |
| `8294826c` | step1-pins (S34) | stricter by design, for a ruling | `install <agent> --write` without a scope is refused; what L12 means for entries with a changed timeout in 1.0.0-rc.4 is not ruled |
| `d5c4fd9c` | step1-deny (S2) | test bug, not fixed | its fixture is rc.3.1 bytes; 9 of 18 entries differ in 1.0.0-rc.4; what to record from needs a ruling |
| `11d1eafb` | step1-budget (BUDGET-3) | test bug, not fixed | the rc.3 install command, and a plugin-route record that nothing in the harness makes |
| `2dbcd2db` | step1-clock-record (m7) | test bug, not fixed | its fixture (`support/step1-m7-m9.mjs`) needs a Mac test account and a restore that keeps the project folder's identity |
| `32212999` | step1-hook-timing | the guard's skip | runs only on the disposable account |
| `7dfcc4f7` | step1-order (Q1) | uncovered code, a skip that runs nowhere | a fault seam on the real path (`src/hook.ts:919`) |

`138fb988` (step1-planted, the planted FIFO) is an artifact of the simulation, not a real red: its window is opened by a late answer of `/bin/ps`, which cannot run in the sandbox, so the FIFO is planted after the admission is over and the call is allowed at the 10 s ordering allowance. A FIFO present at either admission read is refused. The Mac H series judges it. With it, the simulation's own reds are now 15 on macOS: the nine `/bin/ps` rows, `138fb988`, `29f1e918` and the four `heap-b-admission` rows.

`0b5d1da3` (lock-reclaim, "a refusal whose write fails at once (another writer holds the lock) is spooled, and the next refusal drains it") is unchanged. It passed in the two macOS simulations (Node 22.18.0 and 24.22.3; line 3103 of each file in AC-05 and in AC-06). In the two forced-Linux simulations it is a named skip, not a pass, with the account reason "not runnable on Linux at this head: the account seam is darwin-only by design (7b0573c2)" (line 2939 on Node 22.18.0 and line 2949 on Node 24.22.3, in AC-05 and in AC-06). Earlier text said it passed in all four final runs; that was true of the two macOS runs only. Its invariant is stricter than the product's written contract under load; whether the test or the product gives way is with the Coordinator.

### State in the simulations now

Top-level tests by ID. Positive TODOs (2 in each run) and negative TODOs (7 on macOS, 1 on forced Linux) are separate columns and are not passes or failures.

| Run | pass | fail | skip | negative TODO | positive TODO |
| --- | ---: | ---: | ---: | ---: | ---: |
| macOS simulation, Node 24.22.3 | 1,199 | 31 | 95 | 7 | 2 |
| macOS simulation, Node 22.18.0 | 1,199 | 31 | 95 | 7 | 2 |
| Forced Linux, Node 24.22.3 | 828 | 14 | 489 | 1 | 2 |
| Forced Linux, Node 22.18.0 | 829 | 13 | 489 | 1 | 2 |

The 31 red on macOS, both Nodes the same: the simulation's 15; the 7 plugin rows; `deef26fb` and `a111e64d` (the product defect); `d877c745`; and the 6 above. Against the section below no test changed from pass to fail or from pass to skip in any of the four runs. Forced-Linux skips by reason, top-level tests, both Nodes: account 339, Windows-only 39, the launch.sh reason 2, no counterpart 2, the spawn guard's reason 14, and the 16 new disposable-account tests.

## Update after MR-586 addenda 11, 12 and 14 (20 December 2026)

Everything above and below this section describes the state at MR-586 addenda 8 to 10. This section is the change since then, by test ID (the first 8 hex digits of the SHA-256 of the title). The figures come from the same two sandbox simulations on a Mac, Node 24.22.3 and Node 22.18.0. They are not a Mac result and not a Linux result.

### The spawn guard, and a fourth reason

Every process a Hooks test starts now goes through `test/support/spawn-guard.mjs` (MR-586 addendum 11). On Linux and macOS it refuses a start unless the child gets the test condition and a scratch account home, and it always refuses a start that drops its environment (launch.sh, an installed entry's `env -i`). The one exception is a disposable Linux account (MR-586 addendum 14): Linux, `ROUTE_LAUNCH_ROWS=disposable-account`, an account name on the harness list (`itdisp`, `ithooks`, `ithooks2`, `it-s36`), and `HOME` and `STEP1_REAL_INSTALL_HOME` both under `/home/<that name>`.

Fourteen tests assert something that exists only WITHOUT the test condition. The guard refuses them, so off the disposable account they are named skips with this reason (`UNSEAMED_START_SKIP`):

> starts the launcher or an installed entry without the test condition, which the spawn guard refuses (MR-586 addendum 11): it runs only on a disposable Linux account, selected by ROUTE_LAUNCH_ROWS=disposable-account STEP1_REAL_INSTALL_HOME="$HOME". Skipped, not passed

**Thirteen of them passed before the guard and are passes turned into skips.** At `944cd6c2` on Linux all thirteen passed on Node 22.18.0; on Node 24.22.3 twelve passed and `2f8fce77` failed. All thirteen passed in both macOS simulations. This is the one place where this page's rule "a test that passes is never turned into a skip" does not hold. Ruled since (MR-586 addendum 16 (a)): they run only on the disposable account and must pass there before the tag; see the section above.

| ID | File | Title |
| --- | --- | --- |
| `55fd1ff9` | account-start-unseamed | unseamed checkout refuses a non-account SessionStart with reinstall guidance |
| `23fdbe37` | claude-plugin-environment | the plugin scrubs the first pass before dispatching the literal program |
| `5ecbe2fc` | claude-plugin-environment | the plugin second pass refuses a changed PATH and NODE_OPTIONS before dispatch |
| `069a91ef` | daemon | a public client host call with malformed input is refused before any daemon contact, with different and with matching engine settings |
| `1c020a24` | daemon | with no daemon, the client and the hook both refuse an unverified entry |
| `39ad1820` | local-check-protocol | check identifies the selected host and keeps the JSON decision and exit code |
| `6311e322` | local-check-protocol | check uses the protocol in an explicitly selected configuration, independent of the agent ID |
| `26da94c1` | local-check-protocol | check accepts a local policy without a protocol and makes no host comparison |
| `a90c7bf0` | local-check-spelling | check reports the physical project for alternate capitalization and keeps the same verdict |
| `2f8fce77` | mr545-entry-args-removed | [pure] args removed, Claude Code exec form: the command alone refuses with exit 2 and the fixed reason (8 entries) |
| `661752cd` | mr545-entry-args-removed | [pure] args removed, codex command-string form: the line without its trailing words refuses with exit 2 and a reason (8 entries) |
| `343e0f30` | mr545-entry-args-removed | [pure] args removed, cursor command-string form: the line without its trailing words refuses with exit 2 and a reason (12 entries) |
| `d2dd06fc` | mr545-entry-args-removed | [pure] args removed, Claude Code plugin form: launch.sh without its event word refuses with exit 2 and the fixed reason (4 entries) |

The fourteenth, `32212999` (step1-hook-timing, "HOOK_TIMING: the shipped default ... without the test condition IRONTRELLIS_TEST_HOOK_TIMING turns nothing on"), is one of the 372: it carried the account reason on Linux and was red on macOS in the simulation. It now carries the reason above on both. `069a91ef` failed in the forced-Linux simulation before (the simulation cannot make its socket folder) and passed on macOS.

Also in `support/account-start-pack.mjs` (run by `scripts/account-pack-rows.mjs`, not part of the Hooks suite): its last step, the packed launcher started with `--entry=1.project` in an ordinary environment, is a subtest with the same skip.

Rows that keep running but now give their children the test condition: the two "unverified entry" rows of `codex-deny-form.test.mjs` and the daemon row `4e41d97c`. Their recorded bytes are unchanged. Retitled since (MR-586 addendum 16 (e)); see the section above, which also corrects what was said here about the daemon row.

### Linux skips by reason now

| Reason | Tests on Linux | Change |
| --- | ---: | --- |
| The account reason | 341 | 336, less `1af4d83c` (now Windows-only), less `32212999` (now the guard's reason), less `93c138ed` (rewritten as `edeb908d`; its wrapper parts need no account and run on Linux, its launcher part is a skipped subtest there), plus 8 new tests (below) |
| Windows-only; not runnable under a forced platform | 39 | 32, plus `1af4d83c`, plus the six mr461 forced-win32 arms |
| The launch.sh reason | 2 | 4, less two rows that have no 1.0.0-rc.4 counterpart |
| No 1.0.0-rc.4 counterpart (two fixed texts in `route.test.mjs`) | 2 | new |
| The spawn guard's reason | 14 | new |

In the forced-Linux simulation, both Nodes, counted over top-level tests: 339 account skips with the account reason (the other 2 of the table's 341 are the lock-reclaim pair, `a crashed writer's lock ...` and `SessionStart after a SessionStart killed while admitting ...`, which carry the PID-namespace reason and are counted in the 77 below), 39, 2, 2 and 14. One more account skip is a subtest: the launcher part of `edeb908d`, whose parent passes.

**These five reasons, with the 16 A1 registrations, cover 412 of the 489 skipped top-level tests, not all of them.** The AC-05 forced-Linux files (`mr586-ac-05/logs/final-simlinux-n24.tap` and `-n22.tap`) hold 489 top-level skips on both Nodes, each counted once by its exact reason text: 339 + 39 + 2 + 2 + 14 + 16 = 412, and 77 more with other reasons, all named skips:

| Reason (start of its text) | Tests |
| --- | ---: |
| MR-574: macOS-only at this checkpoint (19 with the "neither the ordinary" text, 2 with the "cannot reach" text) | 21 |
| not runnable at this head on Linux: the checkout account seam binds a home on darwin only (7b0573c2); MR-582 addendum 4 | 13 |
| skipped with no reason text (the Mac account rows of the install planner) | 9 |
| MR-572: macOS-only at this checkpoint | 9 |
| real-Windows arm: runs on the Windows hosts (itagent, itrunner) | 6 |
| launch.sh reads its pin only from the real account's guard folder | 6 |
| needs a disposable Linux account (never the founder's): the G5 rows | 3 |
| the checkout account binding is macOS only | 2 |
| this process's PID namespace is unknown (unknown:linux): the lock-reclaim pair | 2 |
| one each: the fs-trace-567 template (M6); a link made by another account (RA-14); S10, Windows only; S33, Linux and root; "POSIX replaces a file another process holds open"; the held-worker M4 row, Mac only | 6 |
| **Total** | **77** |

At the head of AC-06 (`fa713544`) the same count gives 490 on both Nodes: the account reason 338 (`7dfcc4f7` has left it for its own reason), the guard's reason 15 (`c71a96a3` joins), the new reason of `7dfcc4f7` 1; 39, 16, 2 and 2 as before (the texts of `cbe59ffa` and `2b90c12e` are new); and the same 77. Counted from the TAP files, so these are simulation counts and no Linux result.

### The Windows debt: 43 IDs

The 36 IDs of addendum 10, and by MR-586 addendum 11 items 3 and 5:

- the six forced-win32 arms of the mr461 heredoc rows that expect `UNCHECKABLE_INPUT`: `b2a8bf1c`, `89226026`, `1bd3b363`, `fa3c3fc0`, `f354941f`, `6adc946f`. They passed on Linux and macOS under a check named "forced win32 off Windows: the account refusal only; this row's rule is NOT reached here". By the ruling they are skips with the Windows-only reason on both, not passes. The six POSIX arms are unchanged.
- `1af4d83c` "MR-461 proof (in process): while protection() inspects a long call, no writer lock exists and another hook process records its refusal at once": the forced-win32 call is its only blocker (with its test account it reached exactly that call). Windows-only on Linux and macOS.

### Titles that changed (old ID to new ID)

The 15 tests of the 372 whose title, and so ID, changed. Each is the same test.

| Old | New | File | What changed |
| --- | --- | --- | --- |
| `93c138ed` | `edeb908d` | hook | rewritten to the ruled 1.0.0-rc.4 contract (MR-539 addenda 28 item 4, 32 H1, 34 item 1); passes on macOS and on Linux |
| `021516c1` | `a111e64d` | f25-hook | the grant line is asserted (one line naming its refusal id) and passes; red only through its read-only-history subtest `660a5233` (the product defect of `deef26fb`) |
| `780ecf96` | `5fb24485` | route | 1.0.0-rc.4: the event's cwd picks the project; the plugin part is a subtest |
| `5b75c41c` | `dbea8237` | route | asserts that folders named only by the session's environment are not protected in 1.0.0-rc.4 (addendum 12 S1), with the recorded folder still denied; passes |
| `0beb80e9` | `7fbd8c7d` | route | asserts that a file named only by `IRONTRELLIS_HOOK_CONFIG` is not read and not protected; passes |
| `5ff91542` | `b5f7cd88` | route | a malformed event is refused `HOOK_INPUT_INVALID` with fail-open approved; passes |
| `d6d92fa0` | `1b0d6343` | route | title only |
| `cf9698f9` | `9e6d0f37` | route | title only |
| `d47a5f77` | `84b04482` | route | title only |
| `9a9899ef` | `9afd5ec7` | route | title only |
| `6767e174` | `d8fad950` | route | title only |
| `430f2fda` | `cdae58bf` | route | title only |
| `0cd4defc` | `64440fea` | route | launch.sh row, 1.0.0-rc.4 body; the launch.sh reason |
| `4ad89ba3` | `9e24748e` | route | launch.sh row, 1.0.0-rc.4 body; the launch.sh reason |
| `6d1508cb` | `2b90c12e` | route | launch.sh row with no 1.0.0-rc.4 counterpart on a POSIX host: a named skip with that reason |

`cbe59ffa` (route, MR-477 (2)) keeps its title and is a named skip with a no-counterpart reason. The launch.sh parts of `d76be608`, `a0f314d8` and `2be29a3d` are named skipped subtests (they need a plugin-route record that nothing in the harness makes); on Linux those three rows carry the plain account reason again and do not run on the disposable account. The launch.sh part of `210496f1` has a 1.0.0-rc.4 body.

**None of the rewritten launch.sh bodies has run anywhere.** They run only on the disposable Linux account.

### New tests

Nine new tests that need the account (named skips on Linux with the account reason, except the last): seven in `mr491-private-diagnostics.test.mjs` (`6a63f1d7`, `c67889f3`, `2a9fd525`, `082a26a2`, `cd29ce53`, `ad592716`, `8c95ecaa`) and one in `fifo-history.test.mjs` (`4338bf31`): `irontrellis doctor` names the cause the hook no longer names (MR-586 addendum 12). `route.test.mjs` `75d16e13` (ROUTE-LAUNCH-TEXTS-RC4) reads the launch.sh script and runs on both systems. Tests that need no account and run on both: `spawn-guard.test.mjs` (9) and `account-settings-plan.test.mjs` (10: the install planner, for ten of the 26 rows of MR-586 A1).

### State on macOS now (simulation)

Of the 19 red on macOS after addendum 9 (a):

- pass now: `93c138ed` (as `edeb908d`), `001eec2c`, `0beb80e9` (as `7fbd8c7d`), `5b75c41c` (as `dbea8237`), `5ff91542` (as `b5f7cd88`);
- Windows-only skip now: `1af4d83c`;
- still red, a product defect to be fixed in the product: `deef26fb`, and `021516c1` (as `a111e64d`) through its one subtest;
- still red until the plugin route leaves the frozen list of front routes, when they become dropped-route skips with no further edit (MR-586 addendum 11 item 2; `support/dropped-route.mjs` `droppedPluginRouteSkip` follows the list and the list still holds the route): `ba1b6446`, `824d64f0`, `a2cb2fa0`, `92d44555`, and `0ede0453`, `780ecf96` (as `5fb24485`), `dfac7f84` through their subtest "the plugin route's part";
- the simulation itself: the four `heap-b-admission` rows.

The Cursor assertions inside `51538975`, `f66d9c39` and `7edcdf32` are subtests that follow the same list: they run and pass while Cursor is listed.

One test of the 372 changed from pass to red in the simulation without any change to it: `138fb988` (step1-planted, "planted FIFO ... a slot replaced by a FIFO while the admission checks its holder ..."). It fails the same way at `c8809fb4`, before the spawn guard, when its file is run alone (5 of 5 runs of the row, and the whole file). Its two passes were in full-suite runs. It is a row whose outcome depends on how it is run in the sandbox; the Mac H series judges it.

## The rule that goes with the debt

- Each test under the account reason must pass on macOS, outside the sandbox, in the Mac H series before the tag. A red there blocks the tag.
- On Linux the same behaviour is covered only by the named real-install rows (the seven ROUTE-LAUNCH rows and the rows run on a disposable account).
- When a test here gets a way to run on Linux, remove its skip and its row in the same commit.
- A test that passes is never turned into a skip.

## Counts

| Group | Tests |
| --- | ---: |
| Step-1 harness files (the harness binds an account on macOS only) | 146 |
| Files that bound no account on any platform | 218 |
| `f25-hook.test.mjs` (Linux-only until MR-586 addendum 4) | 8 |
| **Total, each skipped on Node 24.22.3 and on Node 22.18.0** | **372** |

How the reasons were checked: on a Mac with the platform forced to read "linux" in the test process, both Nodes (a simulation, not a Linux run): 334 account skips, 32 forced-win32 skips and 4 launch.sh skips, each a row of this page and none outside it. The other 2 are two tests of `lock-reclaim.test.mjs` that take an older skip of their own in the simulation (it cannot read `/proc/self/ns/pid`); on Linux they take the account reason. **The first real Linux run after this change must be reconciled against this page by file, title and reason, on both Nodes.**

Each test is counted once. A test keeps an earlier skip of its own when one applies (another platform, a missing tool, a route dropped in 1.0.0-rc.4): its own reason is evaluated first, so no test is skipped twice.

Overlap with the dropped-route skips (MR-585 F2): the five rows "ordinary cold hand-back retains the Node input and budget for &lt;route&gt;" of `guard-node-route.test.mjs` carry both checks. At this commit none of their five routes is dropped on Linux, so the account reason applies to all five on Linux and they are counted here. If one of those routes is dropped later, that row takes the dropped-route reason on Linux and macOS and leaves this table.

## State on macOS at this commit

Not all of these tests can pass on macOS yet. Until they do, they are debt on both systems. The figures come from a sandbox simulation on a Mac, Node 24.22.3 and 22.18.0 with the same result. It is not a Mac result: the Mac H series decides.

| State on macOS | Tests |
| --- | ---: |
| Step-1 harness files: the harness binds a Mac account; judged in the Mac H series, not here | 143 |
| Have a Mac account and passed in the simulation | 174 |
| Have a Mac account and are red in the simulation (listed below) | 19 |
| Forced win32: a named skip on macOS too (Windows coverage debt) | 32 |
| launch.sh: a named skip on macOS too (disposable account only) | 4 |
| **Total** | **372** |

Red on macOS in the simulation after MR-586 addendum 9 (a) (83 before it), by ID. The cause of each is in the job report (MR586-AC-03).

- Product findings kept red, the rest of the row asserted: `hook` `deef26fb` (an approved format-1 history answers HISTORY_IDENTITY_MISMATCH, not FORMAT_READ_ONLY) and `93c138ed` (the wrappers pass a silent exit 2 through with no reason); `f25-hook` `021516c1` and `001eec2c`; `route` `0beb80e9`, `5b75c41c`, `0ede0453`, `780ecf96`, `5ff91542`, `dfac7f84`.
- Need a plugin-route record, which the test publisher cannot make: `route` `ba1b6446`, `824d64f0`, `a2cb2fa0`, `92d44555` (and the plugin parts of `0ede0453`, `780ecf96`, `dfac7f84`).
- A forced-win32 call outside the ruled list: `mr461-concurrent-inspection` `1af4d83c`.
- The simulation itself (the file's children drop the simulation's preload); judged in the Mac H series: `heap-b-admission` `f447861c`, `7313b998`, `42110841`, `014c60d2`.

The other 64 of the 83 now pass in the simulation on both Nodes: a project changed after its approval, fail-open, or a second host is approved again in a second private test account home (`test/support/mac-account.mjs` `approve`), and rows written for 1.0.0-rc.3 state the rc.4 answer by reason.

## Known limits of the test guard

The guard (the spawn guard, the home guard and the coverage scan, `packages/hooks/test/support`) protects against accidents: a test that starts the real launcher, or reads the real account's home, by mistake. It does not protect against a test file written to get past it. These spellings are known and are NOT covered (review of `af9086ec`, findings F3 to F6; the cheap closes of them are in `MR586-AC-09`):

- **Reads of the real home that the home guard does not see.** A reference to `process.env` or `os.homedir` taken before the guard loads (`const env = process.env`, `const { homedir } = require("node:os")`); `Object.getOwnPropertyDescriptor(process.env, "HOME")`; `XDG_RUNTIME_DIR`; test files that import dist modules in process and never load `support/seams-live.mjs` (18 of them at `af9086ec`); `os.userInfo().homedir`, which is not watched at all: product code reads it in more than 300 passing rows (`accountLocation` computes a path from it, then the test seam redirects the home), so a refusal would turn them red.
- **Ways to the process module that the coverage scan does not read.** A `data:` URL that carries the module name percent-encoded; a computed member whose name sits in two or more variables (`process[g + h](a + b)`); `Module["_load"]`; `process.execve`; string methods the scan does not undo (`.replace`, `.toLowerCase()`, a template with a variable, an octal escape, a line continuation); `node:test` `run({ files })`, `node:inspector`, `registerHooks`, indirect `eval`, the `Function` constructor, and an aliased `require` in a `.cjs` file; files under `fixtures/` and `.mts`/`.cts` files, which the row never reads; an alias import whose specifier is spelt with a query, a double slash, another letter case, `%2E` or a `file:` URL.
- **Exemptions are per file and rule, not per use.** A file exempt from a rule may gain more hits of the same rule unseen (nine files for the dynamic-import rule, two for the require rule, four for character codes). `support/spawn-scan.mjs` is on the allowed list and is not asserted to import nothing.
- **Ways to run the launcher that the spawn guard, which reads the command line, does not see.** One distinctive line respelt, or two spaces after `env` (an edited copy); `cd <dir> && exec ./start-hook.sh`; a path with a space in a command string, a glob, a folder in a shell variable; the path in a variable of the child's environment, a lookup through `PATH`, the text on standard input, a base64 pipe, a wrapper script that names the copy, a URL object as an argument; the original by glob or through an environment variable (allowed before `af9086ec` as well); a text copy padded so that a NUL byte stands in the first 8 KiB.
- **A file inside the real home but outside the account's own folders** (a checkout under the home, as on a CI runner) is read to compare it with the launcher, after every account-path rule. A file inside `~/.irontrellis`, `~/.claude`, `~/.codex`, `~/.cursor` or `~/IronTrellis-bureau-key` is never read: a start that names one is refused.

What the guard now does, beyond `af9086ec` (`MR586-AC-09`): on the disposable account the home guard no longer recurses; it takes the platform once, when it installs; the five path names `IRONTRELLIS_HOOK_CONFIG`, `IRONTRELLIS_WITNESS_POLICY`, `CLAUDE_PROJECT_DIR`, `CLAUDE_PLUGIN_ROOT` and `CLAUDE_CODE_PLUGIN_CACHE_DIR` are watched; the launcher test runs after the real-home rules; a command word over 8192 characters and a text file over 1 MiB are refused instead of skipped.

## Known gaps recorded with this debt

- **The Cursor wrapper gives no reason after a crash, by ruling.** When the guard crashes, the Codex wrapper exits 2 with the reason `[HOOK_NO_ANSWER]` on standard error. The Cursor wrapper exits 2 with an EMPTY reason: nothing on standard error or standard output (`src/protect.ts` `installedWrapper`; MR-539 addendum 34 item 1). Coordinator ruling, 21 Dec 2026 (MR-555 L1(b)): this is the rc.4 contract (Cursor is a dropped route, KI 148), not a product gap. The test expectation was changed to match (MR-586 AC-10): the Cursor subtest asserts exit 2, EMPTY standard output and NO `[HOOK_NO_ANSWER]` line on standard error, as the KI60-R1 row does. Test IDs `41e3adaf` (the subtest) and `d877c745` (its parent) were red on real Linux in rental-01 (both Nodes). They passed at `70f3819a` in the three focused AC-10 reports (`hook-c.tap`, `hook-c22.tap`, `hook-s.tap`), not in a whole-file pass on both Nodes. `58fb4a13` then took the Cursor route off the list: at `4917f877` the subtest `41e3adaf` is a named skip, not a pass, under a parent that passed. Test: `hook.test.mjs` "KI 60/61: the Codex and Cursor wrappers turn a crashing guard into exit 2 with a reason on stderr", subtest "the Cursor wrapper". The Codex arm is asserted.
- **Twelve tests run and do not reach their rule on some hosts.** The six `mr461-heredoc-cap` rows that expect `UNCHECKABLE_INPUT`, both arms. They passed on Linux at `944cd6c2` and are not skipped. The refusal for a missing account has the same code, so the POSIX arm reaches its own rule on macOS and Windows only, and the forced-win32 arm on Windows only. Each test makes its assertion in a named check (MR-586 addendum 9 (c)): "reaches this row's own rule" where it does, and "Linux: the account refusal only; this row's rule is NOT reached here" or "forced win32 off Windows: the account refusal only; ..." where it does not, asserting the account refusal word for word. On Linux this is accepted (addendum 9 (c)). On macOS the six POSIX arms reach their rule; the six forced-win32 arms cannot on any host but Windows and are with the Coordinator.

  - MR-461 (iii) heredoc, POSIX reading: python &lt;&lt;EOF is UNCHECKABLE_INPUT
  - MR-461 (iii) heredoc, forced win32: python &lt;&lt;EOF is UNCHECKABLE_INPUT
  - MR-461 (iii) heredoc, POSIX reading: node &lt;&lt;EOF is UNCHECKABLE_INPUT
  - MR-461 (iii) heredoc, forced win32: node &lt;&lt;EOF is UNCHECKABLE_INPUT
  - MR-461 (iii) heredoc, POSIX reading: an unknown program reading a heredoc is treated as an interpreter (UNCHECKABLE_INPUT)
  - MR-461 (iii) heredoc, forced win32: an unknown program reading a heredoc is treated as an interpreter (UNCHECKABLE_INPUT)
  - MR-461 (iii) heredoc, POSIX reading: cat &lt;&lt;EOF \| python3: the body reaches an interpreter (UNCHECKABLE_INPUT)
  - MR-461 (iii) heredoc, forced win32: cat &lt;&lt;EOF \| python3: the body reaches an interpreter (UNCHECKABLE_INPUT)
  - MR-461 (iii) heredoc, POSIX reading: a heredoc captured by an unquoted $(...) goes to a program not seen (UNCHECKABLE_INPUT)
  - MR-461 (iii) heredoc, forced win32: a heredoc captured by an unquoted $(...) goes to a program not seen (UNCHECKABLE_INPUT)
  - MR-461 (iii) heredoc, POSIX reading: an unterminated heredoc is not delimited exactly: past the limit it is refused
  - MR-461 (iii) heredoc, forced win32: an unterminated heredoc is not delimited exactly: past the limit it is refused
- **Statements of the rc.3 commands.** 26 tests written for the rc.3 install and choose commands now state the rc.4 answer on Linux and macOS and stop there (MR-586 A1). Tests of the rc.4 commands with a scope, for what those 26 titles cover, are owed and not written (MR-586 addendum 9 (d)): `install` with a scope refuses any run that carries a test setting, `--dry-run` included, and `--write` needs the operator's terminal, so such tests can run only on a disposable account.
- **Answers that changed in 1.0.0-rc.4 and are now asserted on macOS** (each reported to the Coordinator in MR586-AC-03): fail-open no longer lets an unreadable hook event through, and no longer covers a missing history; an event the account entry does not install (Cursor afterFileEdit) is exit 1 with the fixed sentence; a project file's own fault is not named to the agent; `IRONTRELLIS_HOOK_CONFIG`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME` and `CLAUDE_PLUGIN_ROOT` of the event's environment are not consulted.

## By file
The table counts the 373 entries listed below. The original 372 included three in `step1-pins.test.mjs`. That file now has four entries because the Windows-only check `8294826c` and its companion `c4131e75` are listed separately.

| File | Tests |
| --- | ---: |
| `committed-finding.test.mjs` | 2 |
| `custody.test.mjs` | 3 |
| `drain-bound.test.mjs` | 3 |
| `f25-brief-ack.test.mjs` | 3 |
| `f25-hook.test.mjs` | 8 |
| `fifo-history.test.mjs` | 1 |
| `guard-node-route.test.mjs` | 5 |
| `guard-screen.test.mjs` | 5 |
| `heap-b-admission.test.mjs` | 4 |
| `hook.test.mjs` | 33 |
| `lock-reclaim.test.mjs` | 4 |
| `mr458-win32-guard-paths.test.mjs` | 2 |
| `mr460-uncheckable-input.test.mjs` | 16 |
| `mr461-concurrent-inspection.test.mjs` | 2 |
| `mr461-heredoc-cap.test.mjs` | 29 |
| `mr463-heredoc-expansion.test.mjs` | 12 |
| `mr464-win32-path-lookup.test.mjs` | 2 |
| `mr471-heredoc-forms.test.mjs` | 6 |
| `mr471-win32-every-folder.test.mjs` | 2 |
| `mr477-sweep-examine.test.mjs` | 2 |
| `mr478-shell-tools-policy.test.mjs` | 1 |
| `mr480-sweep-hooks.test.mjs` | 6 |
| `mr481-config-lookup.test.mjs` | 1 |
| `mr481-sweep-hooks.test.mjs` | 3 |
| `mr483-premise-hooks.test.mjs` | 1 |
| `mr487-foreign-account.test.mjs` | 1 |
| `mr488-custody-classify.test.mjs` | 1 |
| `mr491-private-diagnostics.test.mjs` | 8 |
| `mr493-signer-values.test.mjs` | 1 |
| `resume.test.mjs` | 1 |
| `rotated-resume.test.mjs` | 1 |
| `route.test.mjs` | 38 |
| `step1-budget.test.mjs` | 3 |
| `step1-clock-record.test.mjs` | 1 |
| `step1-deny.test.mjs` | 5 |
| `step1-helper.test.mjs` | 6 |
| `step1-hook-timing.test.mjs` | 4 |
| `step1-l17.test.mjs` | 4 |
| `step1-late.test.mjs` | 1 |
| `step1-limit.test.mjs` | 35 |
| `step1-matrix.test.mjs` | 2 |
| `step1-order.test.mjs` | 24 |
| `step1-pins.test.mjs` | 4 |
| `step1-planted.test.mjs` | 11 |
| `step1-s29-steer.test.mjs` | 1 |
| `step1-timeout-delivery.test.mjs` | 10 |
| `step1-worker.test.mjs` | 26 |
| `step1b-deny.test.mjs` | 3 |
| `step1b-handoff.test.mjs` | 1 |
| `step1b-late.test.mjs` | 3 |
| `tripwire-hardening.test.mjs` | 3 |
| `tripwire.test.mjs` | 1 |
| `witness.test.mjs` | 7 |
| `write-bound.test.mjs` | 11 |
| **Total** | **373** |

## Every test

The marks show the original Windows and launcher groups. Unmarked entries were grouped under the account restriction. For current results, see the dated updates above.

### `committed-finding.test.mjs` (2)

- hook: COMMITTED_WITH_FINDING refuses a tool call even with failOpen (tamper-class); the owner is asked once (no retry)
- hook control: an ordinary failure (not tamper-class) with failOpen lets the call through, so the refusal above is the finding's

### `custody.test.mjs` (3)

- the hook with the owner key in a real ssh-agent: init reuses the history, SessionStart admits through the agent, tool calls cannot reach the agent, the references or ssh-add
- protective rules for custody (unit): the command signer's program is protected; ssh-add only when an ssh-agent holds a key; reference names and version literals always
- protective rules for a Vault Transit key (unit): the token file (or ~/.vault-token) and the CA file are protected paths; the vault CLI is a custody command only then

### `drain-bound.test.mjs` (3)

- A-38.1 (KNOWN-ISSUES 70), slow storage, A-23 cap reached: with 600 refusals waiting on a 300-event history, the deny path opens the history a bounded number of times, the drain records 6 (A-23) and rate-limits more until the shared recordBudgetMs (virtual) is spent, the entries it did not reach stay spooled, and the call's own refusal is SPOOLED at once
- A-38.1 (KNOWN-ISSUES 70), slow storage, budget cuts the drain short: when each write costs so much that the shared recordBudgetMs (virtual) is spent before A-23's cap, the drain stops at the budget with fewer than 6 recorded, opens stay bounded, the unreached entries stay spooled, and every rate-limited entry is counted
- A-38.1 with A-23, a budget the drain does not use up: the drain records 6 waiting refusals and rate-limits the other 594 (6 per minute per actor), the spool is empty, and the call's own refusal is RATE_LIMITED

### `f25-brief-ack.test.mjs` (3)

- f25 (a): brief --ack by an agent is refused BRIEFING_ACK_BY_AGENT, telling it to ask the operator; brief alone is not
- H4 (MR-237): the operator-record stores are protected paths, and --ack is caught through a variable
- MR-244 (1): the operator-record stores are protected targets: a link to them is resolved

### `f25-hook.test.mjs` (8)

- f25 test 22: one line per hook refusal class (P3), written after a byte-identical reply; a grant denial the history recorded leaves one line naming its refusal id on macOS and Linux (none elsewhere), a spooled one names its refusal id; contrasts: the base (no line) and writer-before-verdict
- f25 test 23: a grant refusal whose recording loses every write race (another writer moves the head each time) leaves a line with historyRecord lost-to-conflict; contrast: the base leaves no record of it anywhere
- f25 test 27 (hook rows): an unwritable store and a full disk (seam): every hook reply is byte-identical to the run with a writable store, no line is added, and the cache's notRecorded count rises; contrasts note-everywhere and writer-throws change the reply
- f25 test 29: failOpen and an unreadable history: the call is let through exactly as at the base, one fail-open line, and the next operator briefing lists it under Needs attention; contrast: the base leaves no line and no item
- f25 test 30 (hook rows): canaries in refused calls' tool input, path, command and host session id, in a configuration's text, and in USER, LOGNAME, SUDO_USER and HOSTNAME are in no store or cache file; contrast store-detail: a canary is in a line
- f25 test 52: Claude Code, Codex and Cursor: the SessionStart reply holds the agent paragraph (at most 1,500 characters) after the opening context and every other byte equals the base's; one briefing-shown line; a second session's base is the first's head; contrasts: the base (no paragraph) and agent-base-from-operator
- f25 test 53: nothing recorded reaches the agent as text: canaries as the account name, the host name, an override comment and its operator, a store line's operation and detail and another agent's id, and a planted code, are not in the reply; registry codes are; contrasts agent-gets-comment and agent-codes-by-pattern
- f25 test 54: the paragraph cannot change admission: a build that fails, or runs 600 ms (seam), leaves the session admitted as at the base, the reply ends with G5's sentence and no briefing-shown line is written; contrast agent-briefing-throws: the reply is a failure

### `fifo-history.test.mjs` (1)

- PreToolUse with a FIFO at the history path is refused at once (exit 2), it does not hang

### `guard-node-route.test.mjs` (5)

- ordinary cold hand-back retains the Node input and budget for claude-code PreToolUse
- ordinary cold hand-back retains the Node input and budget for codex PreToolUse
- ordinary cold hand-back retains the Node input and budget for cursor beforeShellExecution
- ordinary cold hand-back retains the Node input and budget for cursor beforeMCPExecution
- ordinary cold hand-back retains the Node input and budget for cursor preToolUse

### `guard-screen.test.mjs` (5)

- H3/H9: fixed names and commands stop before a witness lookup, never from file content alone
- H3: use the selected project or the event search, with one strict session read
- H3: a refused or changed route wins over a visible policy in the same project
- H6/H9: either environment policy stops before file metadata, unknown visibility never grants
- H3/H9: changing the engine settings changes the reason for the same well-formed tool

### `heap-b-admission.test.mjs` (4)

- T29: killed after the key file is written, before the admission: no tool call on the key file alone; the lock is reclaimed; the next start admits once
- T29: killed after the fence's epoch event, before the admission: no tool call admitted; the next start admits once and does not fence twice
- T29: killed after its admission line was written in full, with no answer: the next start recognizes the admission and does not write it twice
- T29: killed half way through its admission line: every reader refuses the incomplete last record, never skips it

### `hook.test.mjs` (33)

- init --history &lt;existing&gt; writes the owner and controller the history records, and verifies the config (M4)
- claude-code: SessionStart admits a runtime session and reports the open duties and permissions
- claude-code: parallel sessions of one agent are serialized; a session that ended is fenced by the next (M3)
- claude-code: session checks at tool events — never started, expired, fenced by the operator, released (M3)
- claude-code: PreToolUse defers on ALLOW and read-only tools, and answers deny / ask per the recorded grants (H1)
- R1/R2: PreToolUse on a truncated history with an unattested pin, or an older copy behind the anchor log, is refused (exit 2)
- decisions.onAllow / onReadOnly "allow" opt into answering allow (H1)
- claude-code: Stop refreshes and SessionEnd finalises the handover record
- claude-code: an open duty recorded by the session shows up at the next SessionStart and in the handover
- codex: the same wire shape, no decision on ALLOW, ask degraded to askFallback
- codex: askFallback allow lets an unmapped tool through with the reason
- cursor: permission answers on the shell, MCP and preToolUse hooks; stop and sessionEnd write the handover
- protected paths: the history, keys, sessions, handovers and the config cannot be referenced, whatever the policy says
- protected commands: IronTrellis writing subcommands are refused in shell calls
- malformed tool events fail closed (H2); non-tool events do not block
- missing or invalid configuration: tool events fail closed, session events fail open
- private files: names are sha256 of the host session id, and symlinks are refused (L7)
- check dry-runs a decision without a host
- A-41 / A-85 / A-185.3: init writes format 2 without the opt-in; it refuses to reuse a format-1 history; a format-1 config opted in by hand warns on every open and is read-only (SessionStart refused, tool calls denied, nothing recorded), without the opt-in it is refused (exit 2; with failOpen still refused on macOS and Linux, a non-blocking error on Windows); a fenced history is refused whatever the config says, on macOS and Linux also with failOpen approved
- A-38 / A-42 (format 2): a grant DENY is recorded as a CORE refusal of the host session; past recordBudgetMs it is spooled and the next call drains it; a rule that renders tool input is recorded as a CONNECTOR refusal by digest only
- A-22.4: a side-effecting call is denied with CLOCK_AHEAD_OF_READER when the history's head is dated more than 300 s past the host clock
- A-22.4 with a clock that stepped back between the guard's two readings: the call is decided at the later (lower) reading, so the head 400 s ahead is still CLOCK_AHEAD_OF_READER (never decided at the earlier, future reading)
- INDETERMINATE: past the evidence bound a revoked grant is denied and its refusal recorded (INDETERMINATE OUTPUT_LIMIT_EXCEEDED), not referred to the user; an ungranted action too; a granted call still passes
- INDETERMINATE (Codex, askFallback allow): an ungranted call past the evidence bound is denied; it was allowed with no one asked. An unmapped tool still gets askFallback
- INDETERMINATE: a head dated after this host's clock but inside the 300 s bound (CAUSAL_TIME_INVALID) is refused, not referred to the user
- protective rules: a file tool's path that is not a string is refused, whatever it holds; every path key is checked; on path keys the file-tool check is never weaker than the generic scan
- tamper findings: with failOpen true, a rolled-back history (an unattested pin; an older copy behind the anchor log) and an unreadable anchor log still refuse a tool call (exit 2); a missing history still fails open
- A-38.4: a side-effecting call of an agent whose session was released is refused and recorded as a CONNECTOR refusal of the hook's own session; init admits that session once and reuses it
- codex: an agent cannot rewrite Codex's or Cursor's configuration (shell or apply_patch); reads and unrelated config.toml files stay allowed
- cursor: an agent cannot rewrite Cursor's or Codex's configuration through the shell or a file tool
- KI 60: install codex and install cursor write the absolute-path entry; an irontrellis-hook earlier on PATH receives nothing; a missing node blocks only the guard events
- KI 60 (KI60-R1): a guard exit 2 with a silent or whitespace-only stderr still carries a reason; the guard's own reason is kept
- KI 60, failOpen through the installed Codex entry: the host's permissions decide (exit 0, a warning); without failOpen, and on a crash, it blocks with a reason; Cursor stays refused

### `lock-reclaim.test.mjs` (4)

- a crashed writer's lock (dead PID, this host, this PID namespace) does not drop the hook's next refusal
- a live writer's lock still holds: the call is refused, and the lock is left alone
- SessionStart after a SessionStart killed while admitting: the restart is admitted at once, not after a 20 s wait
- a refusal whose write fails at once (another writer holds the lock) is spooled, and the next refusal drains it

### `mr458-win32-guard-paths.test.mjs` (2)

- MR-458 (b) forced win32: the same cases through protection() are PROTECTED_PATH, and the PowerShell tool is a shell (control commands) **[forced win32: Windows coverage debt]**
- MR-458 (b) forced win32: rule 1 keeps working (IronTrellis's own state, in Windows spellings, from a shell and an MCP tool) **[forced win32: Windows coverage debt]**

### `mr460-uncheckable-input.test.mjs` (16)

- MR-460 (3) POSIX reading: Bash: one segment past the cap writing the guard's own dist/cli.js is refused UNCHECKABLE_INPUT
- MR-460 (3) forced win32: Bash: one segment past the cap writing the guard's own dist/cli.js, Windows spelling, is refused UNCHECKABLE_INPUT **[forced win32: Windows coverage debt]**
- MR-460 (3) POSIX reading: Bash: one segment past the cap writing .claude/settings.json is refused UNCHECKABLE_INPUT
- MR-460 (3) forced win32: Bash: one segment past the cap writing .claude/settings.json, Windows spelling, is refused UNCHECKABLE_INPUT **[forced win32: Windows coverage debt]**
- MR-460 (3) POSIX reading: Bash: a long command reading the history by a relative path (rule 1) is refused UNCHECKABLE_INPUT
- MR-460 (3) forced win32: Bash: a long command reading the history by a relative path (rule 1), Windows spelling, is refused UNCHECKABLE_INPUT **[forced win32: Windows coverage debt]**
- MR-460 (3) POSIX reading: PowerShell: one segment past the cap with Set-Content on dist/cli.js is refused UNCHECKABLE_INPUT
- MR-460 (3) forced win32: PowerShell: one segment past the cap with Set-Content on dist/cli.js, Windows spelling, is refused UNCHECKABLE_INPUT **[forced win32: Windows coverage debt]**
- MR-460 (3) POSIX reading: MCP move: a long value naming the project folder is refused UNCHECKABLE_INPUT
- MR-460 (3) forced win32: MCP move: a long value naming the project folder, Windows spelling, is refused UNCHECKABLE_INPUT **[forced win32: Windows coverage debt]**
- MR-460 (3): apply_patch longer than the cap adding the guard's own dist/cli.js is refused by name (POSIX and forced win32)
- MR-460 (3) contrasts: a long value that is content is not refused for its length; the path beside it is still checked
- MR-460 (3): a shell tool with no command at all has its other strings checked (Monitor naming .claude/settings.json)
- MR-460 (3) forced win32: a path word between 4,097 and 32,767 characters is checked (a Windows long path reaches the guard's dist/cli.js) **[forced win32: Windows coverage debt]**
- MR-460 (3) POSIX contrast: a word longer than 4,096 characters names no file (ENAMETOOLONG), so it is not a path to check
- MR-460 (3) contrasts: inspected calls stay as before (a long value under the cap; a long value for a tool that names no file)

### `mr461-concurrent-inspection.test.mjs` (2)

- MR-461 proof (in process): while protection() inspects a long call, no writer lock exists and another hook process records its refusal at once
- MR-461 proof (processes): a hook process on a long call near the limit and another hook process recording a refusal, side by side: both record, no conflict

### `mr461-heredoc-cap.test.mjs` (29)

- MR-461 (i): a long value under a content key is content (allowed), under any other key it is refused; the path beside it is checked
- MR-461 (ii) forced win32: a path whose existing part cannot be resolved (realpath throws) is refused UNCHECKABLE_INPUT **[forced win32: Windows coverage debt]**
- MR-461 (ii) POSIX contrast: the realpath seam is not used on POSIX (a path the OS cannot resolve fails the operation itself)
- MR-461 (iii) heredoc, POSIX reading: a long heredoc (past the limit) to an ordinary file is allowed
- MR-461 (iii) heredoc, forced win32: a long heredoc (past the limit) to an ordinary file is allowed **[forced win32: Windows coverage debt]**
- MR-461 (iii) heredoc, POSIX reading: a heredoc whose body names guarded paths stays content (cat &gt; ordinary file)
- MR-461 (iii) heredoc, forced win32: a heredoc whose body names guarded paths stays content (cat &gt; ordinary file) **[forced win32: Windows coverage debt]**
- MR-461 (iii) heredoc, POSIX reading: &lt;&lt;EOF, unquoted word, body naming a guarded path: content
- MR-461 (iii) heredoc, forced win32: &lt;&lt;EOF, unquoted word, body naming a guarded path: content **[forced win32: Windows coverage debt]**
- MR-461 (iii) heredoc, POSIX reading: &lt;&lt;"EOF": content
- MR-461 (iii) heredoc, forced win32: &lt;&lt;"EOF": content **[forced win32: Windows coverage debt]**
- MR-461 (iii) heredoc, POSIX reading: &lt;&lt;\\EOF: content
- MR-461 (iii) heredoc, forced win32: &lt;&lt;\\EOF: content **[forced win32: Windows coverage debt]**
- MR-461 (iii) heredoc, POSIX reading: &lt;&lt;-EOF with tab-indented terminator: content
- MR-461 (iii) heredoc, forced win32: &lt;&lt;-EOF with tab-indented terminator: content **[forced win32: Windows coverage debt]**
- MR-461 (iii) heredoc, POSIX reading: cat &lt;&lt;EOF &gt; .claude/settings.json is refused (the redirection target)
- MR-461 (iii) heredoc, forced win32: cat &lt;&lt;EOF &gt; .claude/settings.json is refused (the redirection target) **[forced win32: Windows coverage debt]**
- MR-461 (iii) heredoc, POSIX reading: tee .claude/x &lt;&lt;EOF is refused (the path the command names)
- MR-461 (iii) heredoc, forced win32: tee .claude/x &lt;&lt;EOF is refused (the path the command names) **[forced win32: Windows coverage debt]**
- MR-461 (iii) heredoc, POSIX reading: bash &lt;&lt;'EOF' with rm -rf .claude is refused (a shell's body is commands)
- MR-461 (iii) heredoc, forced win32: bash &lt;&lt;'EOF' with rm -rf .claude is refused (a shell's body is commands) **[forced win32: Windows coverage debt]**
- MR-461 (iii) heredoc, POSIX reading: sudo sh &lt;&lt;EOF writing the guard's dist/cli.js is refused
- MR-461 (iii) heredoc, forced win32: sudo sh &lt;&lt;EOF writing the guard's dist/cli.js is refused **[forced win32: Windows coverage debt]**
- MR-461 (iii) heredoc, POSIX reading: cat &lt;&lt;EOF \| bash: the body reaches a shell, inspected as commands
- MR-461 (iii) heredoc, forced win32: cat &lt;&lt;EOF \| bash: the body reaches a shell, inspected as commands **[forced win32: Windows coverage debt]**
- MR-461 guards, POSIX: the limit's boundary (the limit inspected, one more refused)
- MR-461 guards, forced win32: the limit's boundary (the limit inspected, one more refused) **[forced win32: Windows coverage debt]**
- MR-461 (iii): the limit: a command of exactly the limit is read word by word; one more character is refused
- MR-461 (iii): the limit is per call: values read word by word count together (keys and content do not)

### `mr463-heredoc-expansion.test.mjs` (12)

- MR-463 heredoc, POSIX reading: $( ) in an unquoted body is inspected as shell commands (refused); under a quoted delimiter, in any part, the same body is content (allowed)
- MR-463 heredoc, forced win32: $( ) in an unquoted body is inspected as shell commands (refused); under a quoted delimiter, in any part, the same body is content (allowed) **[forced win32: Windows coverage debt]**
- MR-463 heredoc, POSIX reading: backquotes in an unquoted body are inspected as shell commands (refused); quoted: content
- MR-463 heredoc, forced win32: backquotes in an unquoted body are inspected as shell commands (refused); quoted: content **[forced win32: Windows coverage debt]**
- MR-463 heredoc, POSIX reading: a variable or arithmetic expansion in an unquoted body is UNCHECKABLE_INPUT (with the advice); quoted, plain or escaped bodies are content
- MR-463 heredoc, forced win32: a variable or arithmetic expansion in an unquoted body is UNCHECKABLE_INPUT (with the advice); quoted, plain or escaped bodies are content **[forced win32: Windows coverage debt]**
- MR-463 heredoc, POSIX reading: a line ending in a backslash in an unquoted body is UNCHECKABLE_INPUT (the shell joins it to the next line, so the body may end elsewhere)
- MR-463 heredoc, forced win32: a line ending in a backslash in an unquoted body is UNCHECKABLE_INPUT (the shell joins it to the next line, so the body may end elsewhere) **[forced win32: Windows coverage debt]**
- MR-463 heredoc, POSIX reading: a command substitution this reading cannot follow to its end is UNCHECKABLE_INPUT
- MR-463 heredoc, forced win32: a command substitution this reading cannot follow to its end is UNCHECKABLE_INPUT **[forced win32: Windows coverage debt]**
- MR-463 heredoc, POSIX reading: the reader budget: a heredoc followed through 64 data commands is read; past 64 it is UNCHECKABLE_INPUT, never the last program seen
- MR-463 heredoc, forced win32: the reader budget: a heredoc followed through 64 data commands is read; past 64 it is UNCHECKABLE_INPUT, never the last program seen **[forced win32: Windows coverage debt]**

### `mr464-win32-path-lookup.test.mjs` (2)

- MR-464 forced win32: a node or irontrellis-hook planted in an earlier PATH folder, in any PATHEXT extension, .ps1 or bare, is refused **[forced win32: Windows coverage debt]**
- MR-464 POSIX contrast: the one node on PATH by its bare name; no extensions, no earlier folder

### `mr471-heredoc-forms.test.mjs` (6)

- MR-471 heredoc, POSIX reading: $[ ] (bash and zsh: arithmetic) is UNCHECKABLE in an unquoted body, content under a quoted delimiter; plain constants stay content
- MR-471 heredoc, forced win32: $[ ] (bash and zsh: arithmetic) is UNCHECKABLE in an unquoted body, content under a quoted delimiter; plain constants stay content **[forced win32: Windows coverage debt]**
- MR-471 heredoc, POSIX reading: zsh's parameter forms ($= $~ $^ $+) and any other unknown $ form are UNCHECKABLE; indirect and length forms are variables
- MR-471 heredoc, forced win32: zsh's parameter forms ($= $~ $^ $+) and any other unknown $ form are UNCHECKABLE; indirect and length forms are variables **[forced win32: Windows coverage debt]**
- MR-471 heredoc, POSIX reading: what bash and zsh both leave alone in an unquoted body stays content: dollar-quotes, tilde, process-substitution text, history, and a $ before punctuation, space or the end
- MR-471 heredoc, forced win32: what bash and zsh both leave alone in an unquoted body stays content: dollar-quotes, tilde, process-substitution text, history, and a $ before punctuation, space or the end **[forced win32: Windows coverage debt]**

### `mr471-win32-every-folder.test.mjs` (2)

- MR-471 forced win32: node and irontrellis-hook are guarded in every PATH folder and the project; a PATH or PATHEXT that cannot be read in full is UNCHECKABLE for those names **[forced win32: Windows coverage debt]**
- MR-471 POSIX contrast: PATH's node by its bare name only; a relative PATH entry changes nothing

### `mr477-sweep-examine.test.mjs` (2)

- MR-477 refusals.ts recordToolRefusal, EPERM: a pending rotation record that cannot be examined is never "none": the connector refusal is ROTATION_PENDING, the session refusal is refused READ_UNAVAILABLE by the runtime's own look; nothing is appended
- MR-477 refusals.ts recordToolRefusal, EACCES: a pending rotation record that cannot be examined is never "none": the connector refusal is ROTATION_PENDING, the session refusal is refused READ_UNAVAILABLE by the runtime's own look; nothing is appended

### `mr478-shell-tools-policy.test.mjs` (1)

- MR-478 claude-code end to end (check): without a run-shell grant a PowerShell or Monitor call is REFUSED (was ASK); with the grant it is allowed, as Bash

### `mr480-sweep-hooks.test.mjs` (6)

- MR-480 protect.ts hookPrograms, invalid content: a settings file that cannot be loaded refuses the check, never drops the programs it names
- MR-480 protect.ts runtime pin, invalid content: a pin that cannot be loaded refuses the check, never drops the guard's interpreter and launcher
- MR-480 protect.ts hookPrograms, open fails after stat (EPERM): a settings file that cannot be loaded refuses the check, never drops the programs it names
- MR-480 protect.ts runtime pin, open fails after stat (EPERM): a pin that cannot be loaded refuses the check, never drops the guard's interpreter and launcher
- MR-480 protect.ts hookPrograms, open fails after stat (EACCES): a settings file that cannot be loaded refuses the check, never drops the programs it names
- MR-480 protect.ts runtime pin, open fails after stat (EACCES): a pin that cannot be loaded refuses the check, never drops the guard's interpreter and launcher

### `mr481-config-lookup.test.mjs` (1)

- MR-481 item 1 controls: a config that is genuinely missing (ENOENT) walks up to the ancestor's, as before; a component that is not a folder (ENOTDIR) too; none at any level is absent

### `mr481-sweep-hooks.test.mjs` (3)

- MR-481 protect.ts extraction target, EPERM: a configuration name that cannot be examined refuses the call, named
- MR-481 protect.ts extraction target, EACCES: a configuration name that cannot be examined refuses the call, named
- MR-481 protect.ts extraction target, contrast: a folder with no configuration name in it is not refused for that

### `mr483-premise-hooks.test.mjs` (1)

- MR-483 protect.ts extraction target: a dangling .claude link in the folder counts as a configuration name (refused)

### `mr487-foreign-account.test.mjs` (1)

- MR-487 (3): every event is refused before anything is read, a tool event exit 2 (never failOpen), SessionStart not admitted

### `mr488-custody-classify.test.mjs` (1)

- MR-488 item 1 controls: a valid ssh-agent reference's custom socket is derived and protected; the init's own key material is valid; an ordinary write is not UNCHECKABLE

### `mr491-private-diagnostics.test.mjs` (8)

- MR-491 item 1, the hook: a retired reference with an unknown version of 41 characters: the call is refused (incomplete inventory), and no part of the hook's output holds the value
- MR-491 item 1, the hook: a retired reference with an unknown version of 64 characters: the call is refused (incomplete inventory), and no part of the hook's output holds the value
- MR-491 item 1, the hook: a retired reference with an unknown version of 96 characters: the call is refused (incomplete inventory), and no part of the hook's output holds the value
- MR-491 item 1, the hook: a retired reference with a short unknown version: the call is refused (incomplete inventory), and no part of the hook's output holds the value
- MR-491 item 1, the hook: a retired reference with an unknown signer kind: the call is refused (incomplete inventory), and no part of the hook's output holds the value
- MR-491 item 1, the hook: a retired reference with unknown field names: the call is refused (incomplete inventory), and no part of the hook's output holds the value
- MR-491 item 1, the hook: a retired reference with malformed JSON: the call is refused (incomplete inventory), and no part of the hook's output holds the value
- MR-491 item 1, the hook at SessionStart (control: the hook prints the code and the history, never the engine's text, at 9bb195ee too): an owner-key reference whose ssh-agent cannot be reached: refused, and its socket is not in the output

### `mr493-signer-values.test.mjs` (1)

- MR-493 control, the hook at SessionStart: an owner-key reference to a failing command signer (markers in its folder, its argument and its stderr): refused, and none of it is in the output

### `resume.test.mjs` (1)

- PreToolUse on a format-2 history resumes from the snapshot: no full replay (replay-call counter), the decision unchanged

### `rotated-resume.test.mjs` (1)

- ROTATED-RESUME-01 hook: SessionStart warns ROTATION_CHECKPOINT_MISSING after a key change with no checkpoint under the new key; the warning goes once one is written

### `route.test.mjs` (38)

- undecided: a notice at each session start (startup, resume, clear; not after a compaction), tool calls left to the host, and the agent cannot choose or set up
- the verified route is exactly what install writes: /bin/sh, the wrapper, absolute node and launcher, install's keys; async, an extra key, shell characters or an older form is not
- IronTrellis's own state, one path at a time: the config (also by IRONTRELLIS_HOOK_CONFIG), the choice file, the runtime pin, session keys, the owner key
- Claude Code's configuration, whole: settings files, .claude.json, .mcp.json, the .claude trees, plugins, the guard's packages, interpreter and launcher; parents too
- the route's project is protected too: a config found further up, one named by IRONTRELLIS_HOOK_CONFIG; the plugin forwards the route's config
- a session admitted under the plugin route whose config vanishes or changes is refused, never undecided; the event's cwd does not pick the project
- in undecided and declined the agent cannot set IronTrellis up: no irontrellis-hook.json, no runtime pin, no pin-runtime
- nested Claude Code configuration, the shell's read-only rule, package managers, Monitor and MCP moves, the checkout-only exemption
- hardening 4: node_modules anywhere, glued redirections, reading programs that write, extraction into the cwd, runners and shells before a package manager
- hardening 4: the guard failing on PreToolUse is a refusal on both routes (a crash, a deleted dist/); init warns about DYLD_ and LD_PRELOAD
- failOpen (the user's explicit choice) passes a load error on PreToolUse with a warning through both routes; off, it refuses; a guard that cannot start refuses either way
- failOpen never allows a missing pinned history: rollback is refused on both routes
- hardening 5: clustered sort and xxd options, npx and corepack before a package manager, more git commands that write the work tree
- failOpen comes from the config the session was admitted under: a config at the event's cwd or named in the environment later does not change it
- two copies of the guard: one admission (the key intact), one refusal per tool call, one handover per stop
- launcher (launch.sh): the pinned node and launcher by absolute path, exit 2 only for PreToolUse; without a pin it refuses only in a configured project **[launch.sh: disposable account only]**
- MR-479 (named for Astra): a session's route record that could not be loaded is refused on the plugin route before it is replaced: PreToolUse denies, SessionStart answers the reason, the record is unchanged
- MR-479 (named for Astra): on the HOOK route too, a session's route record that could not be loaded refuses the tool call (CONFIG_CHANGED) instead of skipping the sticky-config check; the record is unchanged
- MR-480 (Astra HIGH at ee58edb3, named): a session whose route record could not be loaded never fails open: with failOpen in the config, a malformed tool event is denied; with the record loadable it fails open, as configured
- MR-477 (2): a multibyte value crossing byte 200 is cut at a UTF-8 character boundary: the refusal and the notice stay valid UTF-8 JSON **[launch.sh: disposable account only]**
- MR-473 (1): launch.sh with a project folder that is not an absolute path never walks forever: PreToolUse is refused, other events get a notice **[launch.sh: disposable account only]**
- MR-473 (3): the plugin route is not supported on Windows: launch.sh refuses guard events and gives the others a notice (a drive-letter path everywhere; Git Bash on Windows) **[launch.sh: disposable account only]**
- live check 01: IronTrellis's own skill is not referred to the user (exact name); another skill is as the policy says
- live check 01 and BRAND-001: a refusal says IronTrellis · DENY, then the plain fact: grant denials, protected calls, a guard that cannot check (exit 2), the plugin's choice refusals
- item 4 (the coordinator's GO for proposal A): every Claude Code deny source exits 2, the reason on stderr and nothing on stdout, on both routes; none exits 0
- post5-10 F1: the notice says what leaving without a choice does (also on the hook-route path); the agent still gets the sign-off sentence
- post5-10 F2: plain init where the IronTrellis plugin is enabled is on the plugin route (no hook install step); with the hook route chosen it keeps the step
- post5-12 (independent review A, RA-01): a path through a symlink then .. is checked where the file system takes it (file tools and shell)
- post5-12 (independent review A, RA-01 and RA-07): in a project not set up, the choice file and the runtime pin are found from the event's cwd and through symlinks
- post5-12 (independent review A, RA-06): with failOpen and a history that cannot be read, protected calls are still refused on both routes; ordinary calls get failOpen
- post5-12 (independent review A, RA-03): on the hook route, a call under another config than the session was admitted with is refused (CONFIG_CHANGED)
- post5-12 (independent review A, RA-08, RA-09): a file tool's path is a literal name; on Linux a name in other case is another folder
- post5-12 (independent review A, RA-10, RA-11, D-01): a resource is 128 Unicode scalar values; the printed grant quotes --to; a symlinked spelling of the project renders the same resource
- post5-13 (independent review A, RA-14): before the choice file exists, a Write through a symlinked parent of the state home is refused, and a state home reached through a symlink still matches
- post5-13 (live check B of the Codex route): init --agent codex warns when a Codex config turns hooks off; install codex gives PreToolUse 120 s; Codex refusals say to use your own terminal
- S57 (Q1, Astra 20261213T074423Z): a plugin SessionStart whose launcher route value was lost before main: the unresolved busy answer (exit 1, no standard output), the history unchanged
- S57 (r3 section 3.2): a plugin SessionStart waits on the launcher's route: a pending mark of its session there gives the pending busy answer, the history unchanged
- S57 (r3 section 3.2): a mark only in the folder of the route worked out again from the forwarded configuration does not hold the plugin's start: it goes on

### `step1-budget.test.mjs` (3)

- BUDGET-1 (Part A, Astra's rule): a clock step never reopens a closed decision: the front's wall clock jumps past the limit right after it has written the worker's reply, while it waits for "done"; the host gets that reply only, never a refusal added after it
- BUDGET-2 (Part A, Astra's rule): no answer and still working always refuse, even with failOpen; the absence of a frame never means defer: a worker that leaves with exit code 0 and nothing written is HOOK_NO_ANSWER, exit 2, failOpen on or off
- BUDGET-3 (Part A, Astra's rule): intentional empty replies pass the front unchanged: an allowed call's defer (exit 0, nothing on standard output) and the plugin route stepping aside for a verified hook route (exit 0, nothing written), each through a worker

### `step1-clock-record.test.mjs` (1)

- m7: every measured trial has a unique trial id bound before timing and carries P, E and the child's pair; the report recomputes it (Linux: with its clock sampler, as plan 09's cells)

### `step1-deny.test.mjs` (5)

- S4 (Part A): verdict first: a recorded deny whose append is held back: the answer arrives before the record exists and the front leaves at most the allowance (250 ms) after it; the record arrives afterward; with the append not held, the front leaves at "done" with the record already there
- S24 (Part A): the operator line (-04 L10, row S24 as amended by STEP-1-DESIGN-04-AMEND-S24-01): the front's three refusals answered in order, and one line for each, in any order (each from its own detached helper): kind refusal, L10's class and code, effect none, the agent and history of the route's own configuration; the hashed host session in the lines of HOOK_TIME_LIMIT and HOOK_NO_ANSWER only from the call's own slot, never in HOOK_STILL_WORKING's; a second session's refused call carries nothing of the first; with the call's slot removed before the helper reads it, the line has no session
- S24 (Part A): one attempt, best effort (-04 L10): the front does not wait for its helper; a store that cannot be written and a helper that fails leave no line, and the answer is the same bytes
- S2 (Part A, control): parity: the agreement sequence, through front and worker, gives today's bytes and exit codes and, once every process has ended, today's writes: the history's events, the spool, the counts, the side log and the operator lines (fixtures/step1-s2-parity.json: calls 2 to 9 and 12 recorded from 1.0.0-rc.3.1 at c62cbf32, the other calls and the writes from 1.0.0-rc.4)
- S27 (Part A): failOpen and the limit: with the setting on and off a held check is refused at the limit; a "let through" that comes in time is relayed and its fail-open line is written; a "let through" that comes after the limit is not: the host has the refusal, no line says "let through", and there is one refusal line

### `step1-helper.test.mjs` (6)

- H1 (Part A, Astra 20261212T113231Z): a helper paused BEFORE it publishes itself, past two seconds, its front gone: its reservation stays held; never a third helper; later refusals get no helper and change nothing in their answer; after the pause the helper writes its one line
- H2 (Part A, Astra 20261212T113231Z): a wall jump never shortens the hold: a reservation made by a front whose wall clock is an hour behind is held while its helper lives; never a third helper
- H3 (Part A, control, Astra 20261212T113231Z): a helper paused AFTER it published itself, past two seconds, its front gone: held; never a third helper; then its one line
- H4 (Part A, Astra 20261212T113231Z): a failed publication: the helper does no work and writes no operator line; it leaves with exit code 2; the answer is the same bytes
- H6 (Part A, Astra 20261212T113231Z): two stale reservations and four claimants at once: never more than two helpers, never two generations in one reservation, each live helper owns the reservation of its nonce, one line per helper
- H7 (Part A, Astra 20261212T113231Z): helper saturation is independent of worker admission: a helper stopped while it holds the helpers' lock (right after its publication) holds up no worker: the next call is admitted and answered as usual

### `step1-hook-timing.test.mjs` (4)

- HOOK_TIMING: a session end with an earlier call still recording: its origin, the wait's start, each wake, the latched expiry and the end with its outcome, where they occur
- HOOK_TIMING: a session start with nothing before it: the session clock, clear wait and completed admission
- HOOK_TIMING: a guarded tool call: the front's entry (origin, limit, spent at the first pair) and its delivery (completion, reading, verdict)
- HOOK_TIMING: the shipped default: dist/seams-inert.js holds it frozen and empty, and without the test condition IRONTRELLIS_TEST_HOOK_TIMING turns nothing on

### `step1-l17.test.mjs` (4)

- S61 (red first) and S53 amended: the final end of a Codex session on a covered combination, while a live recorder holds the last record unfinished (100 records): Core's busy outcome at once, the third form of L15, nothing written
- S62 (5): a Codex stop, with the same unfinished record and a live writer, keeps Core's allowance (100 records)
- S62 (5): the end of Claude Code, with the same unfinished record and a live writer, keeps Core's allowance (100 records)
- S62 (5): the end of Cursor, with the same unfinished record and a live writer, keeps Core's allowance (100 records)

### `step1-late.test.mjs` (1)

- S8 (Part A): admission (-04 L8): a late held slot refuses at once and starts no worker; the slot is in L8's place and form while held and gone after; then normal; slots of gone or later-started processes are taken over; a held slot is never forgotten for its age; a forged live slot past its budget and an unreadable slot refuse; overlapping calls inside their budgets are normal; with every slot held, or many fronts at once, never more workers than slots and never two in one slot; an unbound worker's slot is held while its front lives; the wall clock moved back does not make a late holder young, moved forward it makes holders late

### `step1-limit.test.mjs` (35)

- S1 (Part A): the limit, for each listed combination's tool events (every host until the list exists): a worker held in its open; the front has answered by its limit (24 s, Codex 96 s) with the host's refusing form, exit code and the reason HOOK_TIME_LIMIT
- S3 (Part A): the front's own refusing forms for the three hosts equal what each host's reply code (protocols/*.ts replyError, blocking) gives for the same message
- the front's origin (A6): a front whose code begins 3 s after its process started still answers by its limit counted from the spawn (the host's view): HOOK_TIME_LIMIT, exit 2, the worker held in its open
- the front's origin (A6), mixed clocks: the same late start with the front's wall clock an hour behind: the monotonic clock still counts the start, and the answer comes by the limit from the spawn
- S55 (A6): over budget at entry: a front whose code begins after its whole limit has passed refuses at once, before admission: HOOK_TIME_LIMIT, exit 2, no slot taken and no worker started
- the published starts (Astra 20261212T210450Z section 1), the front's wall clock an hour behind: the wall start is near the parent's wall reading before the spawn, the monotonic start near its monotonic reading, and an ordinary observer does not judge the slot late
- the published starts (Astra 20261212T210450Z section 1), the front's wall clock 4 s ahead: the wall start is near the parent's wall reading before the spawn, the monotonic start near its monotonic reading, and an ordinary observer does not judge the slot late
- admission on the live remaining time (Astra 20261212T210450Z section 2): a front with about 4 s left whose holder check is slowed 1.5 s and whose route's lock is held answers HOOK_TIME_LIMIT by its own limit, exit 2, starts no worker; never HOOK_STILL_WORKING after it
- admission on the live remaining time, the control (Astra 20261212T210450Z section 2): the same front, the route's lock released 1 s after its spawn: it is admitted (its worker starts) and answers by its own limit
- the worker's publication is bounded by its front's remaining time (Astra 20261212T210450Z section 2): with about 2.5 s of its front's limit left and the route's lock held, the worker gives up by its front's limit, not 5 s later
- the helper is bounded by the host's timeout (Astra 20261212T210450Z section 2): a front whose code begins 1.5 s before its host's installed timeout refuses HOOK_TIME_LIMIT and starts no helper; it leaves before that timeout
- the delivery bound through the exit (Astra 20261212T221341Z section 1): a front spent at its entry, its refusal on stderr (claude-code), the host stream full: the parent sees exit 2 by the installed timeout from the front's start, before any drain
- the delivery bound through the exit (Astra 20261212T221341Z section 1): a front spent at its entry, its refusal on stderr (claude-code), the host stream draining: the parent sees exit 2 by the installed timeout from the front's start
- the delivery bound through the exit (Astra 20261212T221341Z section 1): a front spent at its entry, its refusal on stderr (claude-code), the host stream closed: the parent sees exit 2 by the installed timeout from the front's start
- the delivery bound through the exit (Astra 20261212T221341Z section 1): a front spent at its entry, its refusal on stdout (cursor), the host stream full: the parent sees exit 2 by the installed timeout from the front's start, before any drain
- the delivery bound through the exit (Astra 20261212T221341Z section 1): a front spent at its entry, its refusal on stdout (cursor), the host stream draining: the parent sees exit 2 by the installed timeout from the front's start
- the delivery bound through the exit (Astra 20261212T221341Z section 1): a front spent at its entry, its refusal on stdout (cursor), the host stream closed: the parent sees exit 2 by the installed timeout from the front's start
- the delivery with nothing left (Astra 20261212T221341Z section 1): a front spent at its entry with 150 ms left before the installed timeout (less than the 250 ms reserve) adds no minimum wait: it writes its refusal at once, best effort, and leaves; on an empty host stream the refusal arrives whole, and the parent sees exit 2 within 400 ms of the spawn
- S29 (Astra 20261212T230402Z), the completion seen BEFORE a clock step: the front's wall clock steps past its limit right after the reply's final write callback (before any promise continuation): the completion was in time, so "written" is sent once and the deny is recorded
- S29 (Astra 20261212T230402Z; r3 section 3.5, Astra 20261213T001306Z), a denial whose completion is seen past the limit through a wall step of about 24 s at the final write callback's entry: the delivery's age on the wall clock is past one second: blocking, no word, nothing recorded
- S29 (Astra 20261212T230402Z; r3 section 3.5, Astra 20261213T001306Z), Cursor's structured deny at exit 0, completion seen past the limit through a wall step of about 24 s: blocking (exit 2), no word, nothing recorded
- S29 (Astra 20261212T230402Z), controls: a denial completed with 250 ms or less left before the installed timeout, and a notification that comes after the one-second cap has won, stay blocking with no word: nothing recorded
- S29 (r3 section 3.5 point 3; Astra 20261213T001306Z, her table's row 2): a denial confirmed in time by the limit, but 1.15 s after its delivery began (the final callback held, the cap's timer starved): blocking, no word, nothing recorded
- S29 (r3 section 3.5 point 5), in real time: a Claude Code denial whose delivery began in time and was confirmed just past the limit (the callback held 700 ms across it, its timer starved), well inside one second and with seconds left: acknowledged at once (exit 2, recorded)
- S29 (r3 section 3.5 point 5), in real time: Cursor's structured deny at exit 0 confirmed just past the limit: acknowledged at once with the reply's own exit 0 (Astra: assert the actual Cursor exit), recorded
- S29 (r3 section 3.5 point 5), in real time: Codex's structured deny at exit 0 confirmed just past the limit: acknowledged at once with the reply's own exit 0, recorded
- S29 (r3 section 3.5 point 5), in real time: a late NON-denial (Cursor's allow) confirmed just past the limit: never a late grant: blocking (exit 2, not the reply's 0)
- S29 (r3 section 3.5 point 2; Astra 20261213T023659Z): cursor's structured deny with an empty standard error: the completion is captured at standard output's success, and an unused descriptor 2 is never set up (its fstat held 1.1 s if it were): exit 0, recorded once
- S29 (r3 section 3.5 point 2; Astra 20261213T023659Z): codex's structured deny with an empty standard error: the completion is captured at standard output's success, and an unused descriptor 2 is never set up (its fstat held 1.1 s if it were): exit 0, recorded once
- the worker does no protected work after a slow metadata wait that outlasts its front's limit (Astra 20261212T230402Z): it gives its slot back without opening the history
- S25 (Part A): the variable route is closed: no environment variable, whatever its name or value, makes a process a worker or changes the limit or the recording allowance (a source assertion and two runs)
- S26 (Part A): Linux and macOS: a plain parent in the host's place sees the end of the front's output and its exit while the worker still runs, also when the parent left further descriptors open (the twin of probe W2)
- S29 (Part A): the last instant: with the front's wall clock moved ahead 100 ms after its start so that its limit falls 2 s after its start, a worker whose reply is let go around that instant gives exactly ONE answer each time: its own reply, written and then recorded, or the front's HOOK_TIME_LIMIT with nothing written by the worker; never both, never neither
- S30 (Part A): the two clocks: the wall clock jumps past the limit while the worker is silent, and the refusal comes within a quarter second; the wall clock jumps back, and the monotonic clock ends the wait at the limit
- S29 (Part A): the last instant against the host's streams (-04 L4 points 2, 3): a reply on a stream that is full or closed: nothing more is written after what went out, no second decision, no "written" (no record), and the blocking exit code; the front's own HOOK_TIME_LIMIT refusal against a full or closed stream (MR-569 item 2 and its addendum): the blocking exit code; the decision at the front's limit, unchanged (on a closed stream, where no delivery time is spent, the front has left by its limit); on a full stream the whole delivery may take up to one second past that limit, within the host's remaining time less 250 ms; each on the stream that carries the host's reply (standard error for Claude Code, standard output for Cursor)

### `step1-matrix.test.mjs` (2)

- S28 (Part A): the matrix, before "written": a call held before the open, in the open, or just before the reply is handed over gets exactly one answer by the limit, the front's HOOK_TIME_LIMIT, also for a call the hook would allow; the worker writes none of the call's records; afterward the files are whole, a reader opens, a writer appends, nothing exists twice; with both failOpen settings, with and without a host call id
- S28 (Part A): the matrix, after "written": a denied call held in the drain of the spool, inside the append, between the line and its sync, at the pin, at the side log, at the counts, at the operator line or at "done" gets exactly one answer, the hook's own, well before the limit; when the hold is released every write completes once; with both failOpen settings, with and without a host call id

### `step1-order.test.mjs` (24)

- S44 (r3 L14 (a), L15; Q2): a session start while an earlier tool call of its session is still recording waits up to its ceiling, then does not begin: the busy answer with the pending-mark observation, and the history unchanged
- S44 (r3 L14 (a)): a session start whose predecessor finishes within its ceiling goes on once, with today's result
- S44 (r3 L14 (a), L15): a stop while an earlier tool call is still recording goes on once, after its ceiling, with one fixed sentence
- S46 (r3 section 3.1): the end of a Codex session waits for nothing: one observation, no process asked; it goes on at once with the sentence that it saw a mark
- MR-530 (Astra 20261214T091350Z): claude-code SessionEnd with an earlier call still recording: its wait ends by 3,000 ms from its origin (not 4,000), leaving 5,000 ms of its 8,000 ms deadline; it goes on with the sentence
- MR-530 (Astra 20261214T091350Z): cursor sessionEnd with an earlier call still recording: its wait ends by 3,000 ms from its origin (not 4,000), leaving 5,000 ms of its 8,000 ms deadline; it goes on with the sentence
- S60 (r3 L14 (a), P1): a session start with the history's writer lock held by a live holder of this host and namespace: waits up to its ceiling, then the busy answer
- S60 (r3 L14 (a), P1): a session start with the history's writer lock held by a lock that names no process id, made just now: waits up to its ceiling, then the busy answer
- S60 (r3 L14 (a), P1): a session start with the history's writer lock held by a holder that is gone, of this host and namespace: free (left to Core): the start goes on
- S58 (r3 section 3.1): a start whose admission lock is held by a live other copy ends its wait by the deadline less the reserve (16 s from its origin), not after a fixed 20 s; nothing is admitted
- Q1 (Astra 20261213T074423Z): a session start whose launcher route value was lost before main: the unresolved busy answer (exit 1, no standard output), the history unchanged
- B5 (r3 L15): a start's busy answer leaves one operator line: operation session-start, code STORE_BUSY, effect none
- L16 / S52 (r3; Q3): the session released between the answer and the recorder's read (a verified release): the captured capability signs this decision's one refusal
- L16 / S52 (r3; Q3): the key file replaced by another session's at the same path: nothing is recorded (no widened signing authority)
- L16 / S52 (r3; Q3): the key file made unreadable (a folder in its place): nothing is recorded (no widened signing authority)
- L15 release forms (r3): a final end that releases the session says so (released by this event); a second final end finds it already released, with nothing left to do
- L15 release forms (r3): a final end that leaves the handover to another copy cannot know the release: it says so, with the command for this one session
- L16 (Astra 003250Z): a decision without a host tool id allocates its one refusal id once: across a verified release, exactly one refusal is recorded
- L16 / S52 (r3): a session fenced by a newer session before the recording: the capability gives no right to sign across a fence: nothing is recorded
- S53 (r3; Astra 003250Z): "already released" needs evidence: a key file without its key but without a release time is not a release that can be told: the final end says the release is not known, with the command
- S59 (r3): a Cursor start carrying both conversation_id and a different session_id finds the predecessor that a tool call with only conversation_id left (the protocol's own reading on both ends)
- S59 (r3): an event without a session id has no predecessors and does not wait: a Claude Code start without session_id gets today's answer at once
- S60 parity (r3): the hook's judgment of the writer lock agrees with Core's own handling of it, state by state (a link to the history included)
- r3 L15 (F4 residue): with the history's writer lock held throughout, a connector refusal (a call of a session never started) is not recorded and not spooled, and its operator line says lost-to-conflict; an agent-session refusal goes to the spool and its line says spooled; each host

### `step1-pins.test.mjs` (4)

- AS-2-front (Part A): for a tool call the front's process evaluates the start set, then the front's modules (the event and timeout table, the hosts' reply forms, the front) and nothing else: no command module and not Core's main module (2.1)
- S34 (Part A): entries (-04 L12): the doctor's finding for a Codex and a Cursor guard entry with an old, a lowered and a missing timeout, none for the exact installed entry; the session start's line for all three hosts; the comparison changes no file; the plugin stepping aside for a verified hook route gives no warning of its own (since 22 December on Windows only)
- S34 (Part A), rc.4: a guard entry with an old (Codex and Cursor), a lowered or a missing timeout: the session start and the tool call after it are refused with the account's sentence and recorded as CONFIG_INVALID, the doctor names the timeout for Codex and Cursor, no file is changed; the unchanged entry starts normally, its tool call is not refused and the doctor names no timeout
- S35 (Part A): what is inherited: the worker's and the helper's environment equal the front's, name by name; the packed core and hooks packages hold no test folder, and a hook started from the packed files with the test condition forced refuses a guard event

### `step1-planted.test.mjs` (11)

- planted lock (Part A, RA14-CAUSE-02 finding 2): a .lock in the route's folder that is a dangling link, a folder or an unreadable file: the front answers at once with HOOK_STILL_WORKING (the host's blocking form, exit 2) for Claude Code, Codex and Cursor, never hangs to the host's timeout, starts no worker, and leaves the planted .lock as it is
- planted lock (Part A, RA14-CAUSE-02 finding 2): a .lock that links to a file elsewhere naming a dead holder is not read through: the lock is not broken (the link stays, its target is unchanged), and the call is refused at once with HOOK_STILL_WORKING
- planted folder links (Part A, RA14-CAUSE-02 finding 1): a link at run, at run/workers or at the route's folder: nothing is created at the link's target, the link is left as it is, and the call is refused at once with HOOK_STILL_WORKING
- planted files are guarded paths (Astra, the RA-14 ruling): a Write tool call naming the front's runtime files under the state home is refused as a protected path, under the configured home and its other spelling (a link to it); a neighbouring path outside the state home is not
- planted FIFO (Part A, the Linux run of c2e16beb): a slot replaced by a FIFO while the admission checks its holder (the re-read of its text) does not block the front: it answers by its limit with HOOK_STILL_WORKING
- planted FIFO (Part A, controls): a FIFO at a slot file, at both helper reservations or at the route's lock: the front never blocks on it: a FIFO slot or lock refuses at once with HOOK_STILL_WORKING; FIFO reservations leave the front's own refusal (HOOK_NO_ANSWER) as it is, with no helper
- planted FIFO (Part A, the Linux run of c2e16beb): the helper never blocks on the configuration path its call's worker published: a FIFO there ends the helper, its reservation is released and no line is written from it
- the sweep (STEP1-PATH-SWEEP.md): a slot file and the route's lock planted as each kind (a dangling or live link, a directory, a FIFO, a socket, an unreadable or oversize file): the front never blocks, never reads through, answers at once with HOOK_STILL_WORKING; a live link's target is unchanged
- the sweep (STEP1-PATH-SWEEP.md): both helper reservations planted as each kind: the front's own refusal (HOOK_NO_ANSWER) is as always, no helper starts, nothing is read through or written at a link's target
- the sweep (STEP1-PATH-SWEEP.md): the state home, its run folder and the project's configuration planted as each kind: the front and the worker never block; the call is refused (exit 2) by the limit; nothing is created at a link's target
- the sweep, the strace cross-check (STEP1-PATH-SWEEP-03.md): the helper's own paths planted as each kind: the helpers' lock (.helper-lock), the operator cache (operator-state.json) and this account's operator store file: the front's refusal is as always, the helper never blocks and ends, nothing is written at a link's target

### `step1-s29-steer.test.mjs` (1)

- S29 steering sweep (MR-539 addendum 30 item 1; addendum 32 M8): 2 trials, each with exactly one injected clock step proven at the host writer's first write of the reply: every trial is valid, and none fails (after: the worker's deny stands and is recorded once; entry: blocking, nothing recorded)

### `step1-timeout-delivery.test.mjs` (10)

- MR-569 item 2 (N1 a, b): the front's own HOOK_TIME_LIMIT refusal on a full stderr (claude-code), bound one second. Read only from 400 ms past the limit: the front is still there, and the refusal arrives whole in the host's blocking form, exit 2, within one second past the limit on the front's own clock. Never read: the same exit by the same bound, nothing of the hook on the stream, no allow form on either stream
- MR-569 item 2 (N1 a, b; past the absolute end): a front spent at its entry 1100 ms before its installed timeout is already past its limit plus one second, so its HOOK_TIME_LIMIT refusal (claude-code, stderr) gets no extra time and is attempted at once as before: whole in the host's blocking form on a stream that takes bytes, exit 2; on a full stderr never read the same exit, nothing of the hook on the stream, no allow form, and the front leaves at once, with no wait
- MR-569 item 2 (N1, the decision stays closed): the worker's allow is let go 250 ms past the limit, while the front's HOOK_TIME_LIMIT refusal waits on a full stderr (claude-code): the host gets the refusal only, whole, exit 2, never the allow; the worker handed in its reply and got no "written"
- MR-569 item 2 (N1 a, b): the front's own HOOK_TIME_LIMIT refusal on a full stdout (cursor), bound one second. Read only from 400 ms past the limit: the front is still there, and the refusal arrives whole in the host's blocking form, exit 2, within one second past the limit on the front's own clock. Never read: the same exit by the same bound, nothing of the hook on the stream, no allow form on either stream
- MR-569 item 2 (N1 a, b; past the absolute end): a front spent at its entry 1100 ms before its installed timeout is already past its limit plus one second, so its HOOK_TIME_LIMIT refusal (cursor, stdout) gets no extra time and is attempted at once as before: whole in the host's blocking form on a stream that takes bytes, exit 2; on a full stdout never read the same exit, nothing of the hook on the stream, no allow form, and the front leaves at once, with no wait
- MR-569 item 2 (N1, the decision stays closed): the worker's allow is let go 250 ms past the limit, while the front's HOOK_TIME_LIMIT refusal waits on a full stdout (cursor): the host gets the refusal only, whole, exit 2, never the allow; the worker handed in its reply and got no "written"
- MR-569 item 2 (N1 c, a session event): a Claude Code SessionStart whose worker is held past the limit answers HOOK_TIME_LIMIT in the session form, exit 1; on a full standard error never read it leaves at its limit as before, not up to a second later
- MR-569 item 2 (N1 c, HOOK_NO_ANSWER): a worker that is ended 400 ms before the limit with half a reply written: the front answers HOOK_NO_ANSWER, exit 2; on a full standard error never read it leaves by its limit as before (the cap is the time left to the limit), not a second after the refusal began
- MR-569 item 2 (N1 c, a bound of zero): a front spent at its entry 150 ms before its installed timeout (host time less 250 ms is under zero): its HOOK_TIME_LIMIT refusal is attempted at once as before: whole on a stream that takes bytes, exit 2; on a full standard error never read the front leaves at once, with no wait
- MR-577 M4: with an injected shorter host timeout (4 s; limit 3200 ms) the delivery of the front's own HOOK_TIME_LIMIT refusal stops at the host timeout less 250 ms (3750 ms), not at the limit plus one second (4200 ms). Full standard error never read: the front leaves at 3750 ms on its own clock, before the host's end, exit 2, nothing of the hook on the stream. Read from 3500 ms: the front was still there and the refusal arrives whole in the host's blocking form

### `step1-worker.test.mjs` (26)

- S5 (Part A): the front gone before "written" (after a good handshake): the worker writes nothing (no record, no count, no spool entry, no operator line) and its exit code is the blocking one, never 0
- S9 (Part A): frames (-04 L3): a printed answer, a malformed, cut, oversized or other-version frame, a short write, bytes after the reply and a second reply before the commitment are each a refusal by the front (HOOK_NO_ANSWER); a frame in several reads is read rightly; a second reply after the commitment and a reply after the limit make no second answer
- S9 (Part A, Astra 20261215T045525Z; -04 L3, L4): an invalidation DURING the delivery, before the commitment: a second reply, while no byte of the answer is out: the front fails closed: the blocking exit code, no "written", nothing more of the answer; the host writer adds its fixed reason for the begun state on standard error, once (MR-539 addendum 19 H1)
- S9 (Part A, Astra 20261215T045525Z; -04 L3, L4): an invalidation DURING the delivery, before the commitment: bytes that are no frame, while no byte of the answer is out: the front fails closed: the blocking exit code, no "written", nothing more of the answer; the host writer adds its fixed reason for the begun state on standard error, once (MR-539 addendum 19 H1)
- S9 (Part A, Astra 20261215T045525Z; -04 L3, L4): an invalidation DURING the delivery, before the commitment: a second reply, while half of the answer's bytes are out: the front fails closed: the blocking exit code, no "written", nothing more of the answer; the host writer adds its fixed reason for the begun state on standard error, once (MR-539 addendum 19 H1)
- S9 (Part A, Astra 20261215T055241Z; -04 L3, L4): the installed Codex PreToolUse entry blocks on the invalidation during the delivery: exit 2 with a nonblank reason on standard error, through the bare front and through the installed entry alike: the host writer's fixed reason for the begun state (MR-539 addendum 19 H1), which the installed wrapper may follow with its own line
- S22 (Part A): the handshake (-04 2.2): the normal pair IS front and worker; a marked process that is not bound refuses with the host's refusing form and the blocking exit code, starts nothing and changes nothing: the word with no pipes (whatever the parent), a descriptor of the wrong kind on 3 or 4, no nonce in half a second, other bytes or end of file, the front ended before the worker's checks, a malformed word or a word given twice, and the helper's word without its nonce on standard input (no line)
- S23 (Part A): no answer (-04 L2, L3): a worker ended by a signal, one that exits with a code and no reply, and one that cannot be started each give HOOK_NO_ANSWER with the fixed sentence of its cause (the signal's name or the exit code in it); nothing the worker printed appears in the front's output or in a line; a worker that writes a complete reply and leaves at once: the reply counts; a child that still holds the worker's pipes does not delay the refusal past the worker's end
- S31 (Part A): a lost or odd word: the front ended after the delivery and before "written": the worker writes nothing and the next call is normal; a second "written": nothing is written twice; a "written" with another SHA-256 counts as none; an append complete while its "done" is not heard: the record exists once; a cut last line with no live writer is refused as today and left as it is
- S32 (Part A): the request to stop (-04 L6): ten minutes pass on the worker's clocks (a) between two units: it begins no further unit, frees its slot and leaves; (b) while the side log's write is pending: the line is whole, then it leaves; (c) with the writer lock held inside the append: the line, its sync and its pin are finished and the lock is released; (d) held inside a synchronous call past ten minutes it is retired by no one: its slot stays, the route stays refused, then it finishes and leaves; and after the front has left, a warning to a closed pipe ends no write
- the handshake under load (-04 2.2 (c), the Linux reds of item 6): a worker, and a helper, descheduled for 800 ms right after arming the half-second wait, with the nonce already in its pipe, is still bound: the half second counts the nonce's arrival, not the process's scheduling; the call is answered as usual and the helper writes its line
- the route's lock under load (the Linux and Mac reds of item 6 and S8 (10)): a worker that finds the route's lock busy when it publishes itself waits for it within the front's budget and is bound; the call is answered as usual
- the route's lock under load, at admission (the Mac reds of the daemon's agreement and route's undecided notice): a front that finds the route's lock busy for 2 s waits for it within its budget, then admits the call; it is answered as usual
- a slot released during the admission's scan (the Mac reds of the daemon's agreement under load): a front whose scan finds a slot gone by the time it reads it treats it as free and admits the call, never refuses for it
- S9 (Part A, Astra 20261212T173725Z, -04 L3): a SHORT load-failure reply (the bound worker's one frame goes out half) is unsuccessful: the front refuses with its own HOOK_NO_ANSWER in the host's blocking form, the worker writes no second frame, nothing is recorded
- S9 (Part A, Astra 20261212T173725Z, -04 L3): a SHORT "done" (the worker's second frame goes out half) leaves the committed answer and the completed work as they are: the deny reaches the host, its record is in the history, the worker writes nothing more
- B3 (r3 section 3.2): the worker publishes the hash of the protocol's own session id: a Cursor event carrying both conversation_id and a different session_id is published under conversation_id, as Cursor's reading keys the session
- S49 (r3 section 3.2): a deny (writes follow): the slot carries the mark (1, with its hashed host session) before the reply is handed over, and nothing of the verdict
- S49 (r3 section 3.2): an allowed call (no write follows): no mark
- S49 (r3 section 3.2, B1): the mark stands while the refusal's append is held, and is cleared once it has settled, while an unrelated handle keeps the worker (and its slot) alive
- S49 (Astra 20261213T043440Z, 1), a real worker: the close of its marking's route lock fails (EIO): no mark, and the reply stands unchanged (the policy deny, exit 2), never HOOK_NO_ANSWER
- S47 (3) a call of the same session whose look comes after the earlier call's mark: waits for the recording, and goes on once the mark is gone
- S47 (1) a call of another host session during the recording: does not wait
- S47 (2): a call of the same session whose look comes before the earlier call's mark (A held before it marks) does not wait
- S47 (3), the exact order (Astra 20261213T060353Z): B of the same session begins BEFORE A's answer, is held before its look, A then marks (held before its answer); B's look comes after A's mark: B waits, and answers only after A's answer, with its own allow
- S47 (Astra 074006Z, 1): a worker whose slot is lost during its wait (b) does no protected work: no allow after the wait

### `step1b-deny.test.mjs` (3)

- S12 (Part B): the denied call through the agent's session, per call (-04 section 3): where the remaining opens can resume, without a spool full replays 0 and resumes 2, with a spool full replays 1 and resumes 2; where they cannot resume (no snapshot), one full replay less than today in each case; the record is today's record
- S13 (Part B, control): with a spool, the recorded refusals read from the decision's handle equal those a fresh inspection open gives: a spooled refusal is recorded once, and an entry already recorded is never recorded again
- S37 (Part B): the deny path, path by path (-04 section 3, the Builder's numbers for today): opens of the whole history and full replays per denied call, with nothing to sign with (no session and no connector key), through the connector's own session, and with a configuration that does not name the domain (whose inspection open stays)

### `step1b-handoff.test.mjs` (1)

- S14 component: the hook hands off a grants denial before recording it exactly once

### `step1b-late.test.mjs` (3)

- S6 (Part B): nothing is ended: the worker is held inside an append (half a RUNTIME_SESSION_ADMITTED line written) when the session start's limit passes; the front answers, the worker lives; released afterward, the line is complete and the next open succeeds
- S7 (Part B): a late open times out without beginning admission, then an ordinary retry admits once and the next tool call is granted
- S7 budget (Part B): expiry of the admission allowance precedes the front deadline

### `tripwire-hardening.test.mjs` (3)

- a file tool's path under a key the rules do not know is checked (filePath, targetPath, …)
- a file whose content merely mentions IronTrellis can still be written (content and prose are not paths)
- inputs within the limits are checked as before: ordinary ones pass, protected ones are PROTECTED_PATH

### `tripwire.test.mjs` (1)

- rule 1 sees protected paths through quote splicing too

### `witness.test.mjs` (7)

- a hook-triggered write submits its head statement to the remote witness before the hook exits
- a history rolled back behind the witness makes the hook fail closed
- at maxUnwitnessedEvents after runtime events, the next session start flushes, then fences and admits
- the same with the witness down: the fence is written, the admission refused (MAX_UNWITNESSED) naming the remedy; "queued" only for the fence's real statement
- while a prepared rotation is pending, the recorder spools a session refusal and records no CONNECTOR refusal; nothing is appended
- a rotation prepared between the recorder's check and its locked append: the refusal is spooled, nothing appended (Astra's reproducer)
- the spool drain under the same race: a rotation prepared during the drain keeps the spooled entries, nothing appended

### `write-bound.test.mjs` (11)

- item 6 control: 3 x maxPerMinute FRESH hook processes of one agent with distinct, non-coalescing keys within a minute record at most maxPerMinute refusals (plus the bucket's refill over the run) and no more count events; a refused process writes neither the history nor the bucket file, at most one pending count line, claims nothing, no side line; every answer is the same deny
- item 17: calls beyond the route's WORKERS_PER_ROUTE slots, all at once, are each refused with HOOK_STILL_WORKING and change nothing: no record, no count, no spool entry, no file beside the history, no operator line but the refusal's own
- item 6 side log (A-42, the gateway's rule): under the same flood, with Write calls whose template renders the path alternating with distinct MCP calls, a side line is appended exactly for each template refusal that was recorded (none for a COALESCED or RATE_LIMITED one), owner-only, and no rendered path enters the history
- item 6 side-log custody (as the gateway's item 5): a symbolic link, a hard-linked file, a pre-existing 0644 file or a FIFO at the hook's side log: the refusal is recorded by its template and digest, nothing is written there and nothing re-permissioned, the FIFO is never waited on, and the hook's answer is the one it gives with no file planted
- item 6 limiter state fails toward fewer writes: absent on a fresh history a full bucket (maxPerMinute, then one per 10 s); deleted, damaged or stale (older than the actor's latest refusal) it is rebuilt from that refusal (empty then, refilling), never full; a file whose custody fails (symbolic link, hard link, 0644, FIFO) is never trusted or touched and every decision is RATE_LIMITED; a refused decision never writes the file; every RATE_LIMITED answer is counted
- item 6 G2 controls: (a) two refusals at the same millisecond, then the earlier valid bucket image restored: not trusted (it names an earlier refusal), rebuilt empty, recording again one refill interval later; (b) a well-formed full current entry and a future entry: rebuilt, not trusted; (c) zero tokens with a far-future time: rebuilt, recording again one refill interval after the latest refusal, not at that time; (d) a writer that resets the file to full after every refusal: the history still shows no more than the policy's rate
- item 6 G2 (iii): a bucket that fails custody (a symbolic link to a full, well-formed bucket) makes every hook refusal RATE_LIMITED (counted, not recorded), and the hook's reply is byte-identical to its reply without it
- item 6 G5: a refusal append that loses to a head move (another writer appends while this one signs) re-snapshots and retries within the same recordBudgetMs, its token taken under the lock again: recorded once, CONNECTOR and the session's CORE path alike
- item 6 G2 amend: a bucket take whose write or close fails after the temporary file's exclusive create leaves no &lt;bucket&gt;.&lt;pid&gt;.&lt;random&gt;.tmp and appends nothing to the history (the refusal fails closed: RATE_LIMITED, counted)
- MR-474 (5) hook refusals.ts 155-&gt;158, clock lag: a template refusal recorded, its side line's wait decided by its timer: the counts get no budget (only made durable), no count event is signed
- MR-474 (5) hook refusals.ts 191-&gt;195, clock lag: the drain recorded a spooled entry, then the refusal's own bound was decided by its timer (spooled): the counts get no budget (only made durable), no count write is started

## 0d73eb80 (lock-reclaim, Node 24): fixed as a test race (21 Dec 2026)

- **Cause:** two top-level `await import(...)` calls in `lock-reclaim.test.mjs` let Node 24 finish the file's first two tests (skipped on Linux) during the await and run the file-level `after()` from `support/tmp.mjs`, which removed this test's freshly made `irontrellis-lockfile-*` folder (ENOENT on the next write). Not a product race: `withLockFile` (`src/paths.ts:286`) never removes it. Not the PID-namespace skip of 0b5d1da3.
- **Fix:** 38ef0c89 (static imports). Forced-Linux simulation: whole file 20/20 on Node 24.22.3 and 22.18.0 (was 0/5 on Node 24). Real-Linux confirmation at the next rental.
- **Latent class, not failing today:** 14 other test files combine a top-level await with `tracked()` folders (f25-hook, hook, lock-create-race, mr465-plugin-shell, mr476, mr477 x2, mr478, mr479, mr481 x2, mr483, mr485, mr488). They pass in every run so far; a file whose earlier tests all skip on a platform could hit the same early cleanup. Watch the next rental's results for this pattern.

## Lesson: seam-only coverage (S36, 21 Dec 2026)
The start-env check (guard-entry accountStartToken) was tested only through the ACCOUNT_START seam. On macOS a real host run always has __CF_USER_TEXT_ENCODING in the process env, so every account-entry call was refused, and no test saw it. Rule: every platform gate carries at least one no-seam real-entry admission row (env -i + node + installed launcher).

## Rows in other packages

The counts above are for `packages/hooks`. Three rows elsewhere have the same account reason. They are skipped by name on Linux and must pass in the Mac series.

| File | Row | What still runs on Linux |
| --- | --- | --- |
| `packages/cli/test/g4-path.test.mjs` | G4: one hook dry-run on a format-2 history the hook created | The format of the history the hook creates, now a row of its own |
| `packages/witness/test/e2e-rollback.test.mjs` | (1, hook) a Claude Code tool call on a history rolled back behind the real witness fails closed | Nothing of this row. The command line and the library refuse the same attack in row (1) |
| `packages/witness/test/e2e-rollback.test.mjs` | the hook refuses the restored copy (exit 2), a part of the row on a copy from before `irontrellis witness add` | The rest of that row |

So in the ordinary Linux run, no test runs the hook against a real witness after a rollback. One row does so on a disposable Linux account with a real installation: `packages/witness/test/rollback-installed-disposable.test.mjs`. Everywhere else it is a named skip, and a skip is not a pass. It must pass on both Node versions before the release.

Nine tests in `packages/hooks/test/account-*.test.mjs` were skipped on Linux without a reason and were not counted above. They now say "the checkout account binding is macOS only". They too must pass in the Mac series.

## Added after the final Linux run

One row more has the account reason. It is in none of the counts above and must pass in the Mac series.

| File | Row | What still runs on Linux |
| --- | --- | --- |
| `packages/hooks/test/claude-tool-names.test.mjs` | each tool added to the list is refused by the real protection() when its input names Claude Code's settings or the history, and left to the host otherwise | The rule for Claude Code's settings, on the same inputs, in the next row of that file |
