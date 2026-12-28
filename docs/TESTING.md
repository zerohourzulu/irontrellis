# How IronTrellis was tested

*For developers and operators. Updated 26 December 2026. This page explains how to check the test coverage of a release and how to read the results of earlier runs.*

**Start with the [release page](https://github.com/zerohourzulu/irontrellis/releases).** Select the version you installed. Use its results and the workflow runs for that commit to check the platform, Node.js version, tests passed, failures and skips. A successful job can include skipped tests. A step that never ran provides no result.

**Where to look.** On Linux and macOS, open the `Test` log and check which packages ran, including Hooks. On Windows, check each package step separately. If an earlier step failed, later suites may have been skipped. Check the fresh installation jobs separately to see whether the packed packages installed and ran. The workflows are [Linux and Windows](../.github/workflows/ci.yml), [macOS on Node.js 22](../.github/workflows/ci-macos-22.yml), [macOS on Node.js 24](../.github/workflows/ci-macos-24.yml) and [macOS installation](../.github/workflows/ci-macos-install.yml).

**Earlier results.** The final release checks below cover 1.0.0-rc.3. The summary table covers 1.0.0-rc.2 unless a row identifies another version. Development runs apply only to the builds and environments named. See [Evidence](#evidence) for the files under `verification/testing/` and their SHA-256 digests.

**What testing can show.** Testing finds bugs but cannot establish that none remain. There has been no external security audit. See [known issues](records/KNOWN-ISSUES-r4.md) and the development results below for limitations and open questions.

## Linux package results during development of 1.0.0-rc.4

On 22 December 2026, we ran 16 package commands on each Node.js version at commit `44f5eadd`. Fourteen commands reported test counts, including subtests. The two reference commands finished successfully without reporting counts. The table excludes separate runs and source checks.

| Node.js | Results | Passed | Failed | Skipped | TODO |
| --- | ---: | ---: | ---: | ---: | ---: |
| 22.18.0 | 9,388 | 8,668 | 1 | 716 | 3 |
| 24.22.3 | 9,388 | 8,669 | 0 | 716 | 3 |

The only command that failed was Core on Node.js 22.18.0. The three checks of the file inventory that failed on both versions in the earlier Linux run at `4917f877` passed on both at `44f5eadd` after the inventory was updated.

### Linux Core results during development of 1.0.0-rc.4

Core accounted for 4,681 results per version in the table above. On Node.js 22.18.0, 4,563 passed, one failed and 117 were skipped. On Node.js 24.22.3, 4,564 passed and 117 were skipped.

The shared witness check with a planned pause (Core result 1,521, `h2-shared-witness-staged.test.mjs`) failed on Node.js 22.18.0. It passed on Node.js 24.22.3 in the same run. It also passed on both versions in the earlier Linux run at `4917f877` and on Windows under an administrator account at `41d9f2b6` with Node.js 24.22.3. The macOS virtual machine recorded a pass at `44f5eadd` with Node.js 24.22.3. The failure came from a test that relies on real time. The original report did not give the reason. On both versions, a separate copy reproduced the same sequence of events when the witness information expired earlier than planned. The operation left the history unchanged and made no further request to the adapter.

The original check passed alongside the new check on each version. It also passed in 20 repeats under load on Node.js 22.18.0. Those repeats ran just that check. The 22 commands reported 24 passes in total. Each test wrapper exited with code 1 because a temporary folder remained. An earlier copy stopped during setup. These separate runs leave the original failure in the table.

**Refusal records on Linux.** At `44f5eadd`, the coding-agent hook refused access to a protected path with exit code 2. Separately, `irontrellis status` reported a missing history. Both commands showed the refusal but saved neither a record nor a count in [four cases involving the local cache](reference/operator-briefings.md#how-irontrellis-tries-to-record-refusals). With a valid or absent cache, both saved the record and count. These checks covered only those two commands.

Each check passed once on Node.js 22.18.0 and once on 24.22.3. All four wrappers exited with code 1 after detecting changes in the Linux test account. These results are separate from the package counts above.

**Where these checks write.** By default, the history-corpus test, the fuzz smoke test, the asynchronous signer tests and `bench:quick` write to `~/.irontrellis` in the account that runs them.

**Other Linux checks on 22 December 2026.** At `44f5eadd`, we also ran the following suites on Node.js 22.18.0 and 24.22.3. The counts apply to each version separately. They overlap with other runs. For example, all 53 passes from the 12 script files in the separate source checks appear here too. Keep these counts separate from the package results above.

| Suite | Results | Passed | Failed | Skipped |
| --- | ---: | ---: | ---: | ---: |
| Scripts | 209 | 203 | 2 | 4 |
| History corpus | 28 | 28 | 0 | 0 |
| Rekor anchor | 19 | 16 | 0 | 3 |
| Reference 0.3 | 130 | 129 | 1 | 0 |
| Reference 0.3, slow checks | 55 | 55 | 0 | 0 |
| Version 1, edition 2 | 7 | 7 | 0 | 0 |
| Asynchronous signers | 595 | 539 | 0 | 56 |
| Total reported | 1,043 | 977 | 3 | 63 |

The same three checks failed on both versions. One script expected 92 entries in a list after an obsolete entry had been removed, leaving 91. Another expected the earlier wording of a skip reason. The condition and number of skips it checked were unchanged. One Reference 0.3 test needed two folders missing from the repository. They were `integrations/agent-work-proposal` and `integrations/agent-gateway`. None of the five GitHub workflows runs that suite. The earlier package command for that reference checked the frozen files and reported no individual test results.

The identical counts conceal six changes in the script suite. Three checks passed only on Node.js 22 and three passed only on Node.js 24. Each was skipped on the other version. The remaining script skip was common to both.

**Python checks on Linux.** The first installation and test commands failed on Python 3.10.12, below the required 3.11 minimum. They reported no test counts. We repeated the checks on the supported versions at the same commit. Each row covers 483 results.

| Python | Node.js | Passed | Skipped |
| --- | --- | ---: | ---: |
| 3.11.18 | Python only | 469 | 14 |
| 3.12.16 | 22.18.0 | 479 | 4 |
| 3.12.16 | 24.22.3 | 479 | 4 |
| 3.13.18 | Python only | 469 | 14 |

**Installation checks on Linux.** We verified the 11 packaged files and repeated the check with fresh builds on both Node.js versions. Each of the four runs passed all 79 checks. All four reported the same package names, sizes and SHA-512 digests. The four runs omitted the installed hook checks.

We then checked the same 11 packages on Node.js 24.22.3 followed by 22.18.0 in the same disposable Linux account. Each run passed all 105 checks, including the original 79 and 26 more covering confirmed installation, event delivery through the installed hooks and removal. Removal left project history and records in the account.

**Separate Linux runs on the same two Node.js versions.** The following counts apply to each version. They overlap with the earlier results and leave the original counts unchanged.

Both doctor checks involving two operating system users passed. A separate script run reported 16 passes and three skips. The two doctor checks and one of the 16 script checks had been skipped in the earlier runs.

**Vault on Linux.** The first attempt was invalid because the server was removed during the run. On the second attempt, Core passed all nine checks, the CLI passed 16 and skipped two, and Witness passed its one check. Of these 26 passes, eight had been skipped in the earlier package runs. One of the two CLI skips passed in a separate doctor run as root. Both skips remain in the Vault results.

**Other command failures.** On each Node.js version, the working tree check failed twice. Both times it found 22 ignored files in a temporary folder under `packages/reference-0.3/integrations/`. The frozen files passed verification. The release notes check failed because the changelog still had draft fields at this commit. These command failures are separate from the three failed tests in the table.

**Fresh Linux checkout.** On 22 December 2026 at `44f5eadd` with Node.js 24.22.3, the working tree was clean after the build, after `pnpm -r --no-bail test` and after the script, history, fuzz and format 1 checks. The same two script tests failed again.

The package summaries for this separate run reported 9,388 results. Of these, 8,668 passed, none failed, 717 were skipped and three were marked TODO. One Hooks check passed in the earlier run with a tracing tool. The fresh run skipped it because the tool was not configured. We could compare 9,386 individual outcomes. One earlier Hooks TODO had no matching result line, and one MCP Gateway result had an unreadable status.

**Linux checks with newer Node.js versions.** On 22 December 2026, we ran the Linux test commands from the GitHub workflow on a rented Ubuntu 22.04 machine at `44f5eadd`. On both Node.js 22.24.0 and 24.24.0, `pnpm -r test` passed on the first attempt. Each run reported 9,388 results. Of these, 8,668 passed, none failed, 717 were skipped and three were marked TODO. The shared witness check passed on both versions. Both skipped the Hooks check that requires tracing. We matched all 9,388 individual results on both versions.

One of the checker's 59 tests failed on each version. The local run continued after this failure, which would normally stop the GitHub job. The separate script suite included this failure and the earlier failure involving the wording of a skip reason. On each version, both checks with two operating system users passed separately, the Python tests reported 479 passes and four skips, and the working tree was clean at the end. On 24.24.0 alone, all 79 installation checks passed without testing the installed hooks.

On all four Node.js versions tested on Linux, 19 checks verified that packed packages disabled test features. All nine checks for reproducible packing also passed on each version.

## Windows checks during development of 1.0.0-rc.4

On 22 December 2026, we ran 14 package suites on Windows under two accounts. We tested Node.js 24.22.3 at commit `41d9f2b6` and Node.js 22.23.5 at `44f5eadd`. An administrator installed the dependencies for both standard account runs. The standard account checked out the code, built it and ran the tests. Each row counts parent tests and subtests.

| Node.js | Account | Results | Passed | Failed | Skipped | TODO |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 24.22.3 | Administrator | 9,284 | 8,045 | 171 | 1,065 | 3 |
| 24.22.3 | Standard | 9,285 | 8,007 | 166 | 1,109 | 3 |
| 22.23.5 | Administrator | 9,284 | 8,049 | 167 | 1,065 | 3 |
| 22.23.5 | Standard | 9,285 | 8,011 | 162 | 1,109 | 3 |

On Node.js 24.22.3, the two accounts had 162 failures in common. Nine checks failed only as administrator and four failed only under the standard account. On Node.js 22.23.5, 159 failed under both accounts, eight only as administrator and three only under the standard account.

At `44f5eadd`, the three Core checks of the updated file inventory passed under both accounts. Witness result 43 also passed as administrator and Core result 464 passed under the standard account. Neither account had a new failure. The commit and Node.js version both changed, so the comparison cannot isolate the effect of either change.

The following checks failed only under the standard account on Node.js 24.22.3. CLI result 206 and MCP Gateway results 189 and 345 also failed under that account on Node.js 22.23.5.

- **Core result 464.** IronTrellis refused the request with the expected code and saved no record. The cause of the failure is unknown. The check passed in ten separate repeats.
- **CLI result 206 and MCP Gateway result 189.** On this machine the standard account could not follow a directory junction, even outside IronTrellis. A copy of the CLI test using a regular folder passed. The Gateway check passed as administrator. We did not repeat it separately.
- **MCP Gateway result 345.** The test tried to read the lease file while recovery still held it. The expected refusals all held.

Core result 637 passed in all four runs. The cause of its failure on 16 December 2026 on Node.js 24 remains unknown.

All four runs reported 8,835 top-level results. The administrator reported 449 subtests and the standard account reported 450. The extra MCP Gateway subtest was skipped. Its parent passed on both accounts.

On each version, 44 checks that passed as administrator were skipped under the standard account. One check skipped as administrator passed under the standard account. In each report, 132 skips lacked a reason, including 65 in Hooks, 53 in Core, ten in CLI and four in Witness. The table excludes the machine-state checks.

In all four runs, the machine-state check failed before and after the first six package suites. Eight more suites ran after the second check. The final check of the working tree passed each time.

On Windows, Anchor Outbox cannot open and Remote Tools cannot set up the protected-evidence profile. Managed Agents skips its POSIX ownership and permission check for the journal. Reading the journal can follow a symbolic link at the file itself, an exception to the package README. The Windows update test left the target unchanged and replaced the link. Check access to the journal and its folder. See [Windows package limits](PLATFORMS.md#windows-package-limits).

**What GitHub runs on Windows.** For Node.js 22 and 24, the job schedules six package suites in order. Core runs first, followed by CLI, Hooks, MCP Gateway, MCP Evidence and Witness. When a suite fails, the remaining suites for that Node.js version are skipped. Cleanup can still run. The job lists a separate Python test step. It runs no other Node.js package suites on Windows.

Before tagging, the release process waits for CI to finish. Only the Windows jobs for Node.js 22 and 24 may fail. A canceled job stops the release. After tagging, the [release workflow](../.github/workflows/release.yml) verifies the tag and runs its own tests on Ubuntu. Publishing to npm depends on those checks.

On Node.js 24.22.3, 11 of the 14 package commands failed as administrator and 12 failed under the standard account. MCP Gateway accounts for the difference. On Node.js 22.23.5, 11 package commands failed under each account. Core passed under the standard account and MCP Gateway passed as administrator. All tests in Agent Shims and Remote passed in all four runs.

The table counts failed results, including subtests. The notes describe the administrator run on Node.js 24.22.3 unless they specify another run. Separate runs leave the original counts unchanged.

| Package | 24.22.3 administrator | 24.22.3 standard | 22.23.5 administrator | 22.23.5 standard | What we found |
| --- | ---: | ---: | ---: | ---: | --- |
| Anchor Outbox | 86 | 86 | 86 | 86 | The outbox rejected the Windows paths it built. This accounts for most of the failures. |
| Hooks | 44 | 42 | 44 | 42 | See [the Hooks results](#windows-hooks-results-on-22-december-2026) for all 44. |
| Policy Composition | 12 | 12 | 12 | 12 | Eleven failures involved POSIX permissions on the policy journal. One test imported a Windows path instead of a file URL. |
| Core | 6 | 4 | 3 | 0 | Three results depended on the administrator being unable to read a file. Three checks used an outdated inventory. All three passed with the updated inventory at `44f5eadd`. |
| Protected Evidence MCP | 6 | 6 | 6 | 6 | The server checks POSIX permissions on its configuration file. That check prevents startup on Windows. |
| Witness | 6 | 5 | 5 | 5 | Four recovery tests passed separately with project approval. A fifth check stopped during setup and passed on rerun. A clock change may explain the setup failure. The sixth imported a Windows path instead of a file URL. The corrected copy passed. |
| CLI | 4 | 2 | 4 | 2 | Three results, including a parent and child, depended on files the administrator could read. The corrected doctor test passed with a warning that the direct hook still needed installation. |
| LangChain Evidence | 4 | 4 | 4 | 4 | The server checks POSIX permissions on its configuration file, which prevents startup on Windows. |
| MCP Gateway | 0 | 2 | 0 | 2 | The two standard-account failures are described above. Both checks passed as administrator. |
| Managed Agents | 1 | 1 | 1 | 1 | The journal omitted the POSIX permission check. |
| MCP Evidence | 1 | 1 | 1 | 1 | The test looked in the wrong folder for a Windows record. A corrected copy passed. |
| Remote Tools | 1 | 1 | 1 | 1 | Setup of the protected-evidence profile failed. |

Policy Composition, Protected Evidence MCP and LangChain Evidence are outside the published package set.

## macOS Hooks checks during development of 1.0.0-rc.4

On 22 December 2026, we tested commit `44f5eadd` under a dedicated account in a macOS 27.3 virtual machine on Apple silicon. Node.js 22.18.0 and 24.22.3 gave the same results. The table shows counts for each version. The two shorter Hooks commands repeat checks from the full suite, so their counts overlap.

| Command | Results | Passed | Failed | Skipped | TODO |
| --- | ---: | ---: | ---: | ---: | ---: |
| Hooks | 1,408 | 1,246 | 2 | 150 | 10 |
| Exchange checks in Hooks | 3 | 0 | 0 | 0 | 3 |
| Guard checks in Hooks | 14 | 9 | 0 | 0 | 5 |
| Selected Core checks | 16 | 9 | 0 | 7 | 0 |
| Witness | 153 | 150 | 0 | 3 | 0 |
| CLI | 977 | 948 | 0 | 29 | 0 |

The Hooks suite failed on both versions. Both original failures remain in the table. Separate copies of the two tests passed on both versions after we corrected their setup.

- **Home folder access.** The comparison included three accesses from the test helper. The corrected copy excluded those accesses. The check that the real settings folder stayed untouched passed in the original run.
- **Held worker.** The test stopped during setup, before the hook could answer. This case had never run to its end before 1.0.0-rc.4. After we corrected the loading order, the hook returned exit code 2 in both cases without accessing the account's real settings folder.

**Additional macOS runs at the same commit.** On Node.js 24.22.3, the full Core suite reported 4,681 results, with 4,555 passes and 126 skips. These include all 16 selected Core checks in the table. MCP Gateway reported 1,908 results, with 1,878 passes and 30 skips. Neither suite had a failure.

Four separate checks of the account’s startup environment passed on both Node.js 22.18.0 and 24.22.3. They cover only the conditions for starting the program.

**Installed hook on macOS.** In the virtual machine on Node.js 24.22.3, the installed hook admitted two sessions. Both session starts and both session ends returned exit code 0. With the timing variable set for the second start, the timing folder stayed empty. These checks are separate from the package counts.

## Final release checks of 1.0.0-rc.3

The full Linux run below tested commit `5360ce77`. The release keeps its implementation and updates documentation, tests and the known-issues data shown by the CLI. The full Linux set ran again on 09 December 2026 at commit `5cc6f6bc`, which holds those updates: 7,811 of 7,986 package tests passed, 174 were skipped and one failed. The one failure is a check in the core package that pins a hash of every package's files, the READMEs and the CLI's known-issues data among them; the updates changed those files, so the pin had to be renewed. The release commit differs from `5cc6f6bc` only in that renewed pin, wording corrections to this page, the changelog and one known-issues entry, and the data file generated from that entry. On Windows, as both accounts, the CLI's known-issues, briefing and documentation tests ran with the files of `5cc6f6bc`: 123 tests, 109 passed, 14 skipped, none failed.

- **Linux.** One run of the full test set on 09 December 2026, on a Linux test machine (Ubuntu 24.04, 8 virtual CPUs, 45 GiB of memory, Node 24.19.0): the tests of 11 packages (7,986 tests), the repository's own tests (99), the Python verifier's tests and the repository's checks (the refusal table, document coherence, the frozen vectors, the suite indexes and the test assertions).
- **Windows.** On a Windows virtual machine, as an administrator account and as a standard account: the CLI and hooks tests (879 and 525 tests) on 09 December 2026 at commit `dbb95333`, which differs from `5360ce77` only in tests, then the hooks tests (526) again at `5360ce77`.
- **Results.** Linux at `5360ce77` had 7,812 package tests pass and 174 skipped. Of the repository tests, 98 passed and one was skipped. None failed. The follow-up at `5cc6f6bc` had one package test failure. Windows had no failures on either account.
- **Skips.** Most skips are tests for another platform (123 are Windows-only). 12 are the Vault and Rekor tests (8 and 4): this run had no Vault server and no local Rekor log, so the tests that need them were skipped. The run was not made as root, so the tests that need root did not run (known issue 46).
- **Evidence.** The [published evidence](#evidence) does not include the result files for these runs.

## Summary

| Kind | Scale | Why it matters | Result | What it found |
|---|---|---|---|---|
| Final release checks of 1.0.0-rc.3 | Two Linux runs and Windows checks on administrator and standard accounts on 9 December 2026 | The second Linux run included updated guides and CLI data covered by a package hash check. | Linux at `5360ce77` had 7,812 package tests pass and 174 skipped. Of the repository tests, 98 passed and one was skipped. None failed. The follow-up at `5cc6f6bc` had one package test failure. Windows had no failures on either account | See [details](#final-release-checks-of-100-rc3) |
| Unit and integration tests | 1,800 tests in 14 packages, plus a 70-step fresh-install check | Rules, refusals and error codes, and that the packages work as the READMEs say once installed | Linux: 1,787 pass, 0 fail, 13 skipped; install check 70/70 | Nothing new |
| Private-function inventory | 909 files and 158 call sites, scanned on an earlier commit of 1.0.0-rc.3 whose source is the same as the tested commit's | Only the code meant to call the engine's private replay and memory-budget functions may call them; a new caller fails the check until it is reviewed | Passed: every call site matches the pinned list; 6 of 6 deliberately added callers were refused; the two tests that check who may call the receipt scans passed, with no skips | Nothing new |
| Large history | A history of 40,000 admitted calls (120,016 events in 80,004 files), run twice, on two machines, with the same result, on an earlier commit of 1.0.0-rc.3 | Verification must finish within bounded memory on a large history, and the other operator commands must leave the history unchanged | Passed on both machines: verify used at most 461,029,376 bytes (about 440 MiB) of memory; snapshot and inspect finished without error; the history was unchanged afterwards | Nothing new |
| Memory growth | 7 checks comparing a history of 40,000 calls with one of 158,512 calls, on an earlier commit of 1.0.0-rc.3 | Memory may grow with a history only by a small amount for each entry, never with the whole history at once | Passed, 7 of 7: the engine's memory grew by 5,884,392 bytes from the smaller history to the larger; snapshot needed 34.57 bytes and verify 13.38 bytes for each entry stored on disk | Nothing new |
| Packing finished calls | 4,096 calls packed, on an earlier commit of 1.0.0-rc.3 | Packing moves the record files of finished calls into one pack; it must take exactly the calls in its scope and refuse damaged input | Passed: 6 of 6 scope checks; 9 of 9 control cases, built to fail, failed as they must | Nothing new |
| Mutation testing | Linux: 159 mutants (149, plus 10 for fixes made in December), then reruns on changed files (43, 50, 58 and 4 mutants). Windows: 58 mutants, including runs on real FAT32 and exFAT disks and as a standard account. All on 1.0.0-rc.3 commits from December | A mutant is a deliberately broken copy of the code. A mutant that no test catches shows a gap in the tests | Linux: every mutant made a test fail on the behavior it breaks; the reruns caught 43 of 43, 50 of 50, 58 of 58 and 4 of 4. Windows: every mutant ran and none was skipped; each made a test fail on the behavior it breaks, except one shown to change nothing on any platform, which was replaced by one that does | Nothing new |
| Conformance vectors | 706 vectors in 7 suites | Each vector fixes the exact expected result for one input; any implementation must match it field by field | 706 of 706 match | Nothing new |
| A separately written checker | 4 suites, re-checked on 24 October 2026 | A second implementation, written by Claude using the specification and its cited sources, including engine code, catches ambiguities in the spec as well as bugs | v2-regenerated 446 of 460 checks agree; the other 3 suites agree in full | The 14 differences are the newest vectors (session time horizon), which the checker predates. Its own gaps are listed in KI 91 |
| Comparison with the earlier engine | 53,984 authorization decisions, 8,932 incremental ones and 773 queries | On Continuity 0.2 histories, the engine must decide exactly as the frozen Continuity 0.2 engine did | All agree | The old engine crashed 7 times on unsorted grants; the tests cover those inputs |
| Fuzzing, first campaign | 336,201,610 iterations over 7 targets, 23 hours | Random, structure-aware damage to histories, files, commands and network requests: nothing may crash untyped or accept an altered signature | 27 failure records; on re-check 22 pass and 5 still differ | 3 bugs, fixed (a command-line option order, a line-splitting rule, a `-0` position); 3 code differences kept as KI 72, 74 and 75 |
| Fuzzing, format 2 against the separately written checker | 880,839,324 iterations, 23 hours | Two readers must never disagree on whether a history is valid | 327 failure groups | **1 engine bug:** a migrated history could carry a version list that contradicts its own source. Fixed in this release, with 4 test vectors. The rest are gaps in the separately written checker, or refusal-code differences from the Python verifier (KI 88–90) |
| Crash recovery: every crash point | 3,088 cases | A crash at any save point must never lose a record, send twice or corrupt the history | 0 violations | Nothing in the shipped outbox |
| Crash recovery: random kills | 200 `kill -9` at random moments | The same, at moments nobody chose | 1 violation | A kill in a window of microseconds left an empty journal file in the **experimental** sending tool, and resume then stopped. Nothing was sent twice. Fixed in the tool's next version, under review |
| Earlier crash runs | 1,002 cases, then 868 on later versions | The same checks on earlier versions of the sending tool | 0 violations | The first 12-case trial found 2 resume bugs, fixed before the full run |
| Public test network | 64, then 219 transactions on Etherlink Shadownet | The real chain: fees, delays and node errors | Both readers agree; 21, then 93 negative controls pass | A gas cap and a posting-lag stop, both fixed |
| Mainnet, chapter 1 | 219 transactions on Etherlink mainnet | The [chapter 1 record](examples/chapter-1-record.md), checkable by anyone | VERIFIED; all six statements also matched through a second Tezos node, one we run ourselves | A node error mid-send (resumed), a funds check that stopped safely, and a wrong label in the summary file; none affected the record |
| Rehearsals before mainnet | 15, then 60 offline runs | The full sending sequence, repeated until clean | 60 of 60 clean | 2 of the first 15 failed on a false conflict in the shipped outbox (a signature value with a leading zero byte). Fixed |
| Security reviews | 7 reviews before and after the first commit | Attackers' view: custody, installation, witnesses and key rotation, release checks, the agent plugin | Findings with proof-of-concept attacks, re-run after the fixes | Listed below |
| Rebuilding the proof program | 2 fresh builds with the pinned recipe; 1 rebuild on Linux at the earlier macOS build's exact paths | Validity proofs mean something only if the proved program comes from the published source | Two pinned-recipe builds of an earlier candidate, on one machine, gave the identical program (SHA-256 `b9efb822…`) and the same derived identity | Our Linux rebuild did not reproduce the earlier macOS build byte for byte, even at the same paths, because Cargo mixes the build machine's platform into crate hashes. The release therefore uses the pinned Linux recipe at fixed paths that anyone can rerun. The release version of the program, with regenerated test inputs, changes the program; its own matching rebuilds are in the next row |
| Rebuilding the proof program in the published container | 2 clean rebuilds of the 1.0.0-rc.3 program, on 07 and 08 November 2026, each on a fresh virtual machine with its network closed, from 22 package files: the ones this release publishes, except two license-notice files, which have since been reissued | Validity proofs mean something only if the proof program comes from the published source. A rebuild that uses only the published inputs, with no network, tests that | Both gave all five expected identity values, equal to `release-assets/pins.json`: the guest program (SHA-256 `c81dc6c2…`), its executable form (`f9bd355d…`) and three commitments. A separate check confirmed that the two results came from two different executions | Three defects in the package, found in rehearsals and fixed before the package was frozen: the base image loaded without its name on a clean machine; the recipe's own self-test could not write its test file; and archives unpacked by an ordinary user lost their recorded file modes. Both machines were fresh copies of one template on one computer of ours, so this is not yet an independent rebuild |
| Machine-checked proofs (Lean) | 15 headline theorems in 32 source files, selected from larger checked editions (2,048 theorems in the 17 October edition) | The core rules stated precisely and proved, not sampled | The source editions were kernel-checked and rebuilt by a second AI agent on a separate Linux virtual machine; the published selection was then built from clean on Linux, and each theorem uses only Lean's standard axioms | See `verification/SelectLeanProofs/` |
| Validity proofs | 7 workloads | The program build released with 1.0.0-rc.2 ran its checks correctly on test data | Seven proofs of that build, each verified twice; published as `SelectZKProofs-demo-01.zip` on the [v1.0.0-rc.2 release](https://github.com/zerohourzulu/irontrellis/releases/tag/v1.0.0-rc.2), with a published recipe for verifying them yourself. A hundred-event proof of the current build is not published yet. A container that rebuilds this release's proof program from source and checks its identity values, with its input archives and the guest-source archive, is published as files of the [v1.0.0-rc.3 release](https://github.com/zerohourzulu/irontrellis/releases/tag/v1.0.0-rc.3), with [steps to follow](../release-assets/REBUILD-IT-YOURSELF.md); it checks no proof | They are not designed to hide their inputs, and we make no privacy claim yet; our intention is to continue research and testing, ending in verifiable privacy confirmed by an outside audit |

## Owner key recovery

These checks covered 1.0.0-rc.3. They ran in the full test runs of the code that adds the recovery writer (`irontrellis owner recover`) and the witness recovery signer. Both runs were all green. Their result files are not yet listed under [Evidence](#evidence).

**The recovery writer.**
- **Programming-interface cases checked:** the read-only preview and a writing handle give the same verdict in every combination of the witness setup (no witness policy, a valid minimum policy, a malformed minimum policy, a malformed side file, a bound witness with its side file removed, a policy passed to open) and the current key (a surviving current key, or none). In each case: the identical refusal (code, reason, details) or the identical plan, and the preview writes and sends nothing.
- **Every command-line case checked:** `--dry-run` matches the programming interface's verdict for the same rows, except the policy passed to open, which the command line has no option for. A refused `--yes` refuses alike.
- **Also checked:** the pinned head (missing, malformed), the plan shown before any signature, the thief cases, a lost witness answer, and the classification guard.
- **Each new test was shown to fail on the code before its fix.**
- **Limits of the review by a second AI agent:** that reviewer's command-line checks ran on our build. The bound-witness command-line cases are covered only by our own tests. A later test, `packages/witness/test/e2e-recovery.test.mjs`, runs a recovery under `requireOnOpen` (the default with `--witness`) against the real witness server, pure and mixed: with the witness down it refuses before anything is signed, with it up the dry run sends nothing, the recovery is accepted and the recovered history opens. The review covered the validation, witness-read and preview paths; it is not a claim of complete parity.

**The witness recovery signer.**
- **The witness:** the computed-head binding (a different head at the same position is refused), substituted references, a gap before the previous head, with and without a thief's head at it, supersede, equivocation after a recovery, a torn version-2 HEAD retried, planted logs, seven malformed rotations (never an exception), standing under `DECLARED` and `ATTESTED`, and the format guard.
- **The client:** verified-evidence checks for every witness before any signature, an older witness refused, and the revealed key's supersede chain.
- **End to end** against the real witness through the command line, with `check-log` and `verify`.
- **Review and limits:** a scoped review of the client by a second AI agent found no new blocker; its own two-witness controls are not a complete network or failure matrix.

## Notes for developers

**Coverage to restore.** During development of 1.0.0-rc.4, the Linux runs at commits `4917f877` and `44f5eadd` each reported all 28 checks we tracked in four Hooks test files. Node.js 22.18.0 and 24.22.3 each passed 14. Each skipped 12 checks for the unsupported Cursor route and two that require the macOS test account setup. In the macOS virtual machine at commit `44f5eadd`, each version passed 16 of the same 28 checks, including the two that need the macOS account. The same 12 Cursor checks were skipped. Other Hooks test files also skip their Cursor and plugin checks, each by name. See [known issue 148](records/KNOWN-ISSUES-r4.md). Record each missing or skipped check by name and reason. Restore its coverage before supporting that route. A separate check found that the Cursor wrapper can exit with code 2 without giving a reason if the guard crashes. Fix this and restore the Cursor check before supporting Cursor. The counts above exclude that separate check. Five support programs also cover fewer routes without adding a skip. Four run fewer checks in their loops (step1b-input-cross, step1b-input-frames-cross, step1b-clock-cross and step1b-entry-cross). The fifth, step1b-feeder-cross, runs inside guard-native-feeder.test.mjs. It makes nine comparisons per enabled event. On a system with no enabled events, the test can pass without comparing any. These counts do not measure that loss of coverage.

**Mac versus Linux in 1.0.0-rc.2.** The Linux run is the reference for the 1,800 unit and integration tests in the summary above. On a Mac with an arm64 processor, 1,760 tests passed and 26 failed. All 26 passed on Linux. The Mac sandbox blocked the Unix sockets needed by 24 tests. The other two missed their timing budgets under load (KI 43).

**Skipped tests.** Some tests skip when their environment is missing. The report sometimes omits the reason. Twelve tests skip when run as root. The Vault tests need a Vault server (Docker, or `IRONTRELLIS_VAULT_ADDR` and `IRONTRELLIS_VAULT_TOKEN`). The ssh-agent tests need OpenSSH. POSIX-only tests skip on Windows. So the skip count in the summary is that run's, and depends on the host (KI 46).

**Node versions.** CI runs the tests on Node 22 and 24, and the fresh-install check on Node 24 and on 22.18.0, the oldest version the packages accept (`.github/workflows/ci.yml` and `ci-macos-*.yml`; `engines` is `>=22.18.0`).

**The conformance suites** were generated by the engine, except the legacy suite (Continuity's own vectors) and v2 (made by the specification's generator). Every run without `--json` prints "Finite selected-vector evidence, not full protocol certification", and we mean it.

**The separately written checker** provides a second opinion. Claude wrote it in October 2026 using the specification and the sources it cites. The duty rules cite two files from an earlier engine. Claude had also worked on the engine, so both implementations can share a misunderstanding. Claude corrected the checker after comparing its results with the engine’s. OpenAI Codex tested the corrected checker on 14 October 2026. All 446 checks agreed on that revision of the 234-vector suite. The summary table records a later comparison with a different set of checks. When the implementations disagree, we review the specification and record the decision.

**Fuzzing.** The fuzzer is in the repository (`fuzz/`). A format-2 extension of the fuzzer is in the repository from this release: format-2 seeds and re-signing, and a comparison with the Python package's format-2 subset (`fuzz/README.md`). The second campaign ran an earlier, separate version of it, not this code. A third campaign is still running and isn't counted here.

**The proof package's own wording.** The package published with 1.0.0-rc.2, `SelectZKProofs-demo-01.zip`, keeps its original file name and README, and that README calls its contents "zero-knowledge proofs" (a quote). That label was wrong. They are validity proofs: they show that the program ran its checks correctly on test data, and they are not designed to hide their inputs. We have left the package as it was published, so that the file and its checksums do not change; this note is the correction.

**Rebuilding the proof program.** The recipe pins Linux x86-64, the toolchain release, the sources and four fixed build paths (`/src/irontrellis`, `/src/registry`, `/toolchain/rust`, `/build/irontrellis`). Two fresh builds of an earlier candidate with it, on one machine, gave the identical program. The release version of the program, whose regenerated inputs change it, was rebuilt twice in the published container (next note). An outside rebuild by someone else is what would make that independent, and the published recipe allows one. We don't claim the program rebuilds identically on other platforms or at other paths, or that the earlier macOS build and the Linux build are equivalent: their identities differ. The tool that derives the program's identity gave the same result on Linux as on macOS for the same program.

**Rebuilding in the published container.** On 07 and 08 November 2026 we rebuilt the 1.0.0-rc.3 proof program twice with the published recipe, each time on a fresh virtual machine with its network closed, from 22 package files: the ones this release publishes, except two license-notice files, which have since been reissued. Both runs reported all five identity values equal to `release-assets/pins.json`. In both, the recipe's time guard stopped its test container as designed. The limits: both machines were fresh copies of one template on one computer of ours. The project's AI agents ran the rebuilds, and a second agent reviewed the records of each without running the build again. The recipe reports "match observed, review required" and leaves the verdict to that review. The rebuild checks no proof. No outside party has rebuilt it yet; the steps are in [Rebuild the proof program yourself](../release-assets/REBUILD-IT-YOURSELF.md). We have not yet followed that guide exactly on a new machine. The record files of the two rebuilds above were not kept after their review, so they are not published.

**Crash recovery.** Each case stops the sending tool at one recorded save point, or kills it at a random moment, then resumes it up to three times. A case passes when every sending account's nonce (its transaction count) equals the clean run's and the rebuilt history verifies, or when the tool stops safely in a documented way. The harness is ours, and it is not in this release; the results are under `verification/testing/crash/`.

### Tests that need their own run

These tests need extra setup or a separate run. “Last tried” gives the latest result on file, including failures. “Last passed” gives the latest successful run. Dates are in UTC. All four Gateway and Core scale checks passed on Linux on 22 December 2026 at `41d9f2b6` with Node.js 22.18.0 and 24.22.3. The ordinary package runs at `44f5eadd` skipped the two Gateway checks, `at049` and `at087`.

**Windows checks with special requirements.** We followed 24 checks that the Windows suites skipped on 16 December 2026. Six passed under the standard account on 22 December 2026 at `41d9f2b6` with Node.js 24.22.3. Core result 720 passed in the package run. The other five passed separately, as shown in the policy, link and temporary file rows below. The other 18 still had no new result after both Node.js 22.23.5 runs at `44f5eadd`.

For two other subtests, the last run is unknown. On Node.js 24.22.3, the MCP Gateway reports show a skip at line 1,917 for the administrator and line 1,941 for the standard account. The parent passed both times. Neither Hooks report gives a separate result for the child of the check that failed at lines 5,592 and 5,568 respectively.

**Linux checks that require root.** Of the 16 checks in [known issue 46](records/KNOWN-ISSUES-r4.md), 15 passed and one failed during development of 1.0.0-rc.4. Each result was the same on Node.js 22.18.0 and 24.22.3. These checks ran separately.

At `41d9f2b6`, nine account checks passed and three of six briefing checks failed. After the first correction, all six briefing checks passed but the command still failed. After the second correction, all six passed and the command succeeded both with and without an existing record store. The corrected test file matches the one in `b3fe740e`.

| Tests | What they need | Last tried | Last passed |
| --- | --- | --- | --- |
| Linux account checks for foreign-owned keys, `doctor` as another user, snapshot folders and `sudo` (9) | Root and several test accounts | 22 December 2026 at `41d9f2b6`. All nine passed. | 22 December 2026 |
| Linux briefings and account records (6) | Root and several test accounts | 22 December 2026 with the corrected test file. All six passed. | 22 December 2026 |
| Linux Hooks account check for a second user (1) | Root and a second account | 22 December 2026 at `41d9f2b6`. Failed because the test setup lacked approval for the second account. | No pass in the reports checked for 1.0.0-rc.4 |
| `doctor` with a missing or damaged installation record (2) | A Linux account made for the test | 22 December 2026, during development of 1.0.0-rc.4 (Linux): passed | 22 December 2026, during development of 1.0.0-rc.4 (Linux) |
| Gateway snapshots (9) and `doctor` (1) in a private temporary folder | A temporary folder that no other account can write to | 22 December 2026, during development of 1.0.0-rc.4 (Linux): passed | 22 December 2026, during development of 1.0.0-rc.4 (Linux) |
| Vault (8) | A Vault server | 22 December 2026, during development of 1.0.0-rc.4 (Linux): passed | 22 December 2026, during development of 1.0.0-rc.4 (Linux) |
| Rekor (4) | A local Rekor log | 22 December 2026, during development of 1.0.0-rc.4 (Linux): passed | 22 December 2026, during development of 1.0.0-rc.4 (Linux) |
| Histories read by 1.0.0-rc.2.3 (3) | A build of 1.0.0-rc.2.3 | 22 December 2026, during development of 1.0.0-rc.4 (Linux): passed | 22 December 2026, during development of 1.0.0-rc.4 (Linux) |
| Comparison with 1.0.0-rc.1 (2) | A build of 1.0.0-rc.1 | 22 December 2026, during development of 1.0.0-rc.4 (Linux): passed | 22 December 2026, during development of 1.0.0-rc.4 (Linux) |
| Damaged history lines (2) | The files of an earlier damage test | 22 December 2026, during development of 1.0.0-rc.4 (Linux): passed | 22 December 2026, during development of 1.0.0-rc.4 (Linux) |
| Gateway: recovery after a start by 1.0.0-rc.3 was interrupted (1) | A build of 1.0.0-rc.3 | 22 December 2026, during development of 1.0.0-rc.4 (Linux): passed | 22 December 2026, during development of 1.0.0-rc.4 (Linux) |
| Gateway comparison of 200 interrupted operations with the relay on and off (`at049`) | A machine of its own, about an hour | 22 December 2026 at `41d9f2b6` on Linux. Passed on Node.js 22.18.0 and 24.22.3. | 22 December 2026 at `41d9f2b6` |
| Gateway relay with 9,200 calls (5,000 closed and 4,200 open at the end) (`at087`) | A machine of its own, up to three hours | 22 December 2026 at `41d9f2b6` on Linux. Passed on Node.js 22.18.0 and 24.22.3. | 22 December 2026 at `41d9f2b6` |
| Core signed history with 1,000 closures | A machine of its own, up to two hours | 22 December 2026 at `41d9f2b6` on Linux. Passed on Node.js 22.18.0 and 24.22.3. | 22 December 2026 at `41d9f2b6` |
| Core test of 16,000 signed chains | A machine of its own, up to four hours. CI runs this test too | 22 December 2026 at `41d9f2b6` on Linux. Passed on Node.js 22.18.0 and 24.22.3. | 22 December 2026 at `41d9f2b6` |
| All Windows suites | Windows, as an administrator and as a standard account | Some tests failed on 16 December 2026. On 22 December 2026 at `41d9f2b6` with Node.js 24.22.3, 171 failed as administrator and 166 under the standard account. At `44f5eadd` on Node.js 22.23.5 the same day, 167 failed as administrator and 162 under the standard account. | No full run has passed here or in CI. On 09 December 2026, the successful runs for 1.0.0-rc.3 covered only CLI and Hooks. |
| Windows: disks that can't replace a file safely (1) | FAT32 and exFAT disks and a network share | 09 December 2026, for 1.0.0-rc.3: passed | 09 December 2026, for 1.0.0-rc.3 |
| Windows: a policy for the whole machine (1), and a path through another account's link (1) | A set-up made by an administrator | 22 December 2026 at `41d9f2b6` under the standard account, Node.js 24.22.3. Both passed. | 22 December 2026 |
| Windows: temporary files that another account must not reach (3) | A second standard account that can run Node | 22 December 2026 at `41d9f2b6` under the standard account, Node.js 24.22.3. All three passed. | 22 December 2026 |
| Windows: approval by an administrator, the record folder and restricted PowerShell, by script | Two standard accounts and an administrator | 05 December 2026, for 1.0.0-rc.3: passed, except that one process was still running at the end | Earlier the same day, in full |
| Windows: the system's approval prompt, answered yes or no | A person at the screen | 05 December 2026, for 1.0.0-rc.3: passed | 05 December 2026, for 1.0.0-rc.3 |
| Windows: the system's approval prompt, left unanswered | A person at the screen | 06 December 2026, for 1.0.0-rc.3: failed, as an administrator and as a standard account | 05 December 2026 as an administrator. No pass on file as a standard account. IronTrellis's own prompt is switched off in this release |
| Windows: the briefing at sign-in | A person at the screen | 06 December 2026, for 1.0.0-rc.3: passed | 06 December 2026, for 1.0.0-rc.3 |
| Windows: briefings and records in the shared folder (5) | An approval prepared by an administrator | 08 December 2026, for 1.0.0-rc.3: passed | 08 December 2026, for 1.0.0-rc.3 |
| Windows: two accounts signed in at once (2), a rotation handed from one account to another (1), and who owns a file made by an administrator (1) | Two connections, or a person at the screen | No result on file | Never |
| Windows: a disconnected Remote Desktop session | A real Remote Desktop sign-in | Never | Never |
| macOS session lookup with `/bin/ps` (1) | A Mac account outside the sandbox | 22 December 2026, during development of 1.0.0-rc.4. Passed on Node.js 22.18.0 and 24.22.3. The test also accepts the time rule if the lookup fails. | 22 December 2026 on both versions |

### Windows Hooks results on 22 December 2026

The Hooks counts for each Windows account were the same on Node.js 24.22.3 at `41d9f2b6` and 22.23.5 at `44f5eadd`. Of the 1,372 results per version as administrator, 823 passed, 44 failed, 502 were skipped and three were marked TODO. The command failed. For 65 of the 502 skips, the tests supplied only a platform condition, so the report printed no reason.

The standard account reported 1,372 Hooks results per version. Of these, 821 passed, 42 failed, 506 were skipped and three were marked TODO. All 42 failures also appeared under the administrator account. The timing check failed under both accounts because it expected stages recorded only on Linux and macOS. On Windows, the host sets the time limit (known issue 61).

The following details refer to the administrator run on Node.js 24.22.3.

Nine tests stopped at a check of the Claude Code plugin launcher's message. Three of them ended before they could check the direct hook. In a separate check, all three ways of writing the launcher path returned exit code 2 and a message for `PreToolUse`. That check recorded the launcher's output. It did not show what a running host received. One other test stopped because the administrator could read a file that the test expected to be unreadable.

In a separate run on this account, the nine corrected launcher checks passed. In another check, the folder for operator records was missing. The local cache counted one missed entry and `doctor` gave a warning.

The other 34 failures are grouped below. The Claude Code plugin is unsupported on Windows. Use the direct hook there.

| Checks | Failed | What the run showed |
| --- | ---: | --- |
| Declining setup, installation instructions and the Claude Code status line | 7 | The tests expected earlier wording or plugin coverage. Windows named the project, requested installation or reported that the direct hook was unverified. |
| Startup with Core missing and the order of module loading | 2 | The expected lists included five modules that load early on Linux and macOS. The Windows lists omitted those five modules. |
| Reserved prefixes in owner, controller, agent, role and connector names | 10 | The tests found the local `operator-state.json` cache. On this machine it held a count and cause without the name or input. Windows stores operator records separately. |
| Worker admission, time limits and recording order | 11 | Ten checks concern a launcher feature disabled on Windows. Three involve Windows paths. A folder check may explain seven others. One further test expected a POSIX path. |
| Exception for a temporary Linux test account | 1 | The test expected the exception to apply. The check returned false on Windows. |
| Expiration after a clock change | 1 | All 40 trials expired. Only 36 reported the clock change. The check passed under the standard account. |
| Timing report for each trial | 1 | The hook gave the expected answer and exited with code 0 in all three trials. The Windows report contains no timing stages for the test to count. |
| Clock sampling outside Linux | 1 | The test received no exit code for Python. The virtual machine had no Python interpreter. |

## Security reviews

| Review | When | What it found | Status |
|---|---|---|---|
| Independent code review | September 2026 | 2 blocking, 3 high, 10 medium, 12 low | Fixed, with four qualifications: 2 are documented limitations ([M5](history/2026-09-24-independent-review.md#medium), [L6](history/2026-09-24-independent-review.md#low), in SECURITY.md); [L4](history/2026-09-24-independent-review.md#low) is fixed for format 2, and format-1 files, which still accept an unsigned declaration, can now only be read; [M9](history/2026-09-24-independent-review.md#medium) (Windows directory sync) is tested only by simulating Windows |
| Release verification | September 2026 | 1 high ([R1](history/2026-09-24-release-verification.md#3-regressions-and-new-findings-ranked)): a history could be opened from a pin without a valid owner attestation | Fixed: the opener refuses such a pin; tests named for R1 pass |
| Witness and key rotation | September 2026 | 11 proof-of-concept attacks | [B1](history/2026-09-25-witness-and-rotation-review.md#b1-a-witness-bound-history-is-silently-rolled-back-with-no-owner-key-and-no-tls-break--the-witnesss-latest-is-not-proven-to-be-the-latest-and-the-attacker-writable-side-file-can-relocate-a-bound-witnesss-endpoint) and [H1](history/2026-09-25-witness-and-rotation-review.md#h1-the-attacker-writable-side-file-can-inflate-quorum-and-add-witnesses-so-the-honest-bound-witnesss-answer-is-no-longer-required--defeating-the-bound-witness-without-removing-it) fixed; [M2](history/2026-09-25-witness-and-rotation-review.md#m2-a-retired-owner-key-is-still-accepted-by-any-witness-that-has-not-yet-recorded-the-rotation-and-the-attacker-can-keep-it-that-way) closed as designed; [N1](history/2026-09-25-witness-and-rotation-review.md#n1-medium-the-owner-seal-on-a-cached-latest-is-not-bound-to-the-witnesss-identity-and-a-fresh-reader-maps-a-witness-to-its-cache-entry-through-the-side-file-this-is-a-possible-bypass-of-the-latest-note-protection-for-requireonopen-readers), [N2](history/2026-09-25-witness-and-rotation-review.md#n2-low-the-residual-the-fixer-flagged-is-confirmed-from-the-code-a-bound-witness-without-a-registration-receipt-that-answers-with-an-unsigned-404-counts-as-answered-no-head-for-readers) and [F1](history/2026-09-25-witness-and-rotation-review.md#f1-medium-the-one-supersede-per-epoch-rule-plus-the-1024-head-cap-lets-a-leaked-key-holder-pin-a-forged-head-as-a-witnesss-latest-defeating-supersede-recovery-for-that-witness) fixed, with tests named for them passing |
| Custody | September 2026 | 7 cross-user attacks, 16 malicious-agent cases, 12 findings | All 12 fixed; attacks re-run |
| Installation and migration | September 2026 | 1 high, 4 medium, 5 low | All fixed |
| Production readiness | September 2026 | 0 blocking, 0 high, 3 medium, 5 low; about 450,000 authorization comparisons | All fixed |
| Agent plugin and hook | 23 October 2026 | 13 findings | Fixed, except one kept as KI 70 |

A code such as M5 or B1 is the finding's number in that review's published report; each links to the finding.

Where a fix is shown by tests named for the finding rather than by a second review, the table says so.

One measure of the readiness review: a deliberately broken engine (a mutant) made 618 wrong decisions in 12,600, while all 23 tests that existed then still passed. That is why the comparison tests above exist.

## Run it yourself

Use a clean checkout of the commit you want to test. The [release checklist](../CHECKLIST.md#c-before-tagging) lists the build and test commands. The fresh-install check also needs [Python and `venv`](PLATFORMS.md#1-where-it-runs). For each run, record the commit, platform, Node version and how many tests passed, failed or were skipped.

```sh
pnpm install --frozen-lockfile && pnpm build
pnpm test
pnpm verify:install
node scripts/with-test-seams.mjs conformance/run.mjs --suite v2-regenerated --adapter conformance/adapters/node.mjs
node scripts/with-test-seams.mjs fuzz/run.mjs …
```

These build, then run the package tests (1,800 at 1.0.0-rc.2), the fresh-install check, one conformance suite and the fuzzer (formats 1 and 2).

The chapter 1 check is on [its own page](examples/chapter-1-record.md).

## Evidence

The [testing manifest](../verification/testing/MANIFEST.md) lists SHA-256 hashes and redactions for 43 published files. These cover Linux and Mac tests and installation checks, conformance, the separate checker, two fuzzing campaigns, the crash and kill audit, and network runs. The manifest covers only those files.

The [selected Lean proofs](../verification/SelectLeanProofs/) include commands to rebuild them and print each theorem’s axioms.
