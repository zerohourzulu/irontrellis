# Windows test classes

This page classifies the failures from the Core and Gateway run of 29 November 2026 and the reasons tests give for skipping on Windows. A **POSIX-only feature** is something Windows does not have; the product's Windows behavior is in [PLATFORMS.md](../PLATFORMS.md). A **harness** reason is a test that cannot run on Windows as written (a frozen reference copy the test compares against, called an oracle; a figure pinned on Linux; a missing tool), while the product path it covers is tested by the other Windows tests. A **product fault** is never a skip: it is fixed, or listed under "Open" below.

`scripts/windows-test-classes.test.mjs` keeps this page current: every named reason in the test trees must be a row of the first table with its number of test files, every row must still be used, and the second table's groups must add up to its totals.

## Named skips

| Reason (constant) | Class | What it stands for | Test files |
|---|---|---|---|
| `WIN_SKIP_SYMLINK` | POSIX-only feature | Creating a symbolic link on Windows requires administrator rights or developer mode. IronTrellis refuses these links on Linux and macOS. See [PLATFORMS.md](../PLATFORMS.md#3-windows-acls-instead-of-modes-and-full-paths) for the Windows exceptions. | 17 |
| `WIN_SKIP_MODES` | POSIX-only feature | The test asserts or relies on POSIX mode bits (0600, 0700, 000). On Windows the access list decides who can read a file (PLATFORMS.md section 3). | 14 |
| `WIN_SKIP_EXECVE` | POSIX-only feature | The operator commands restart themselves in place with heap and young-generation flags through `process.execve`; Windows has no such call, so they run without them. | 10 |
| `WIN_SKIP_DIRSYNC` | POSIX-only feature | The test injects a failing folder fsync. Windows has no folder fsync (NTFS journals folder changes), and the product does not call one there. | 2 |
| `WIN_SKIP_SIGTERM` | POSIX-only feature | The test stops the gateway with SIGTERM. Windows delivers no SIGTERM to a Node process; the process ends outright (PLATFORMS.md section 4). | 1 |
| `WIN_SKIP_FIFO` | POSIX-only feature | The test makes a FIFO; Windows has none. | 1 |
| `WIN_SKIP_CGROUP` | POSIX-only feature | The test reads Linux cgroup files; memory limits come from cgroups on Linux only. | 1 |
| `WIN_SKIP_SCRIPTPROG` | POSIX-only feature | The signer program is a `#!` script. On Windows a program must be an executable (`node.exe` with the script as an argument). | 2 |
| `WIN_SKIP_SHELLFAKE` | POSIX-only feature | The fake gcloud and aws programs are `#!` scripts, which Windows cannot start as programs. | 1 |
| `WIN_SKIP_POSIXPROG` | POSIX-only feature | The reference names `/bin/true` as the signer program, a POSIX path. | 1 |
| `WIN_SKIP_POSIXREF` | POSIX-only feature | The test expects the POSIX root and PATH (`/`, `/usr/bin:/bin`) and checks references written with POSIX absolute paths. | 1 |
| `WIN_SKIP_ORACLE03` | harness | The frozen Continuity 0.3 reference (packages/reference-0.3), the oracle of these tests, cannot write or read a history on Windows. Core itself reads those stores there (continuity-directory.test.mjs, the no-oracle test). | 3 |
| `WIN_SKIP_ORACLEWF` | harness | The frozen work-file copies used as the oracle (packages/core/test/support/fcab393 and packages/core/test/support/aa004ae) predate Windows work files and refuse there. | 4 |
| `WIN_SKIP_GOLDACL` | harness | The pinned ledger figures are Linux figures; on Windows each new work-file folder adds the ACL-note scopes and bytes of the Windows work files. | 3 |
| `WIN_SKIP_PERF` | harness | A Linux-calibrated append-time bound; file appends on the Windows test machine are several times slower. | 1 |
| `NO_OPENSSL` | harness | The TLS fixture makes its certificates with the openssl program; a machine without it on PATH skips (on any platform). | 3 |

## Core and Gateway failures on 29 November 2026

The full Windows suites (Core and Gateway, a Windows 11 virtual machine, a standard user, Node 24.19.0) had 471 failing tests on 29 November 2026, before the Windows fixes: 163 in Core and 308 in Gateway. Each is in one group below. The last column follows these 471 failures through the run after the fixes (Core 3,749 tests: 3,549 pass, 167 skip; Gateway 1,654: 1,526 pass, 126 skip).

| Group | Class | Tests at start (Core, Gateway) | What was done | After: pass, skip, fail |
|---|---|---|---|---|
| X1 witnessed key rotation replaces history.jsonl while it is open (EPERM) | product fault | 31 (31, 0) | fixed later in 1.0.0-rc.3: published by the Windows helper (see the changelog) | 0, 0, 31 |
| X2 Continuity 0.3 reader refused POSIX source paths on Windows (+ oracle) | product fault | 7 (7, 0) | fixed (product); the 7 compare with the frozen reference, so they skip on Windows; a new no-oracle test reads every corpus store on every platform (Windows: pass; contrast on the unfixed tree: MANIFEST_INVALID) | 0, 7, 0 |
| X3 remote-tools fsynced a folder on Windows (EPERM) | product fault | 22 (0, 22) | fixed (product) | 22, 0, 0 |
| X4 gateway fsynced a file through a read-only descriptor on Windows (EPERM) | product fault | 6 (0, 6) | fixed (product) | 6, 0, 0 |
| X4 gateway fsynced a file through a read-only descriptor on Windows (EPERM); tests also inject folder fsyncs | product fault | 10 (0, 10) | fixed (product); folder-fsync injections: named skip | 6, 4, 0 |
| X5 disposition rollback cut an O_APPEND descriptor (EPERM) | product fault | 4 (4, 0) | fixed (product) | 4, 0, 0 |
| P1 symbolic links need privileges on Windows | POSIX-only feature | 22 (3, 19) | named skip | 0, 22, 0 |
| P2 FIFOs | POSIX-only feature | 1 (0, 1) | named skip | 0, 1, 0 |
| P3 #! scripts and POSIX program paths as signer programs | POSIX-only feature | 5 (5, 0) | named skip | 0, 5, 0 |
| P4 POSIX mode bits (Windows: ACLs) | POSIX-only feature | 35 (7, 28) | named skip | 3, 32, 0 |
| P5 Linux cgroup files | POSIX-only feature | 2 (1, 1) | named skip | 0, 2, 0 |
| P6 process.execve restart in place | POSIX-only feature | 31 (0, 31) | named skip | 0, 31, 0 |
| P7 SIGTERM | POSIX-only feature | 3 (0, 3) | named skip | 1, 2, 0 |
| P8 injected folder fsync failures (Windows has no folder fsync) | POSIX-only feature | 8 (0, 8) | named skip | 0, 8, 0 |
| H2 bare Windows path used as an import specifier or URL pathname | harness fault | 123 (6, 117) | fixed: pathToFileURL / fileURLToPath | 123, 0, 0 |
| H3 cleanup of read-only files or briefly held folders | harness fault | 1 (1, 0) | fixed: tmp.mjs clears read-only, retries | 1, 0, 0 |
| H4 openssl missing on the Windows VM | harness fault | 8 (0, 8) | named skip when openssl is not on PATH | 0, 8, 0 |
| H5 fake ssh-agent listened on a socket file | harness fault | 4 (4, 0) | fixed: named pipe on Windows | 4, 0, 0 |
| H6 frozen Continuity 0.3 oracle cannot run on Windows | harness fault | 57 (57, 0) | named skip | 0, 57, 0 |
| H7 frozen fcab393/aa004ae work-file oracles predate Windows work files | harness fault | 8 (8, 0) | named skip | 0, 8, 0 |
| H8 Linux-pinned ledger figures; Windows adds ACL-note scopes | harness fault | 14 (14, 0) | named skip | 0, 14, 0 |
| H9 source scans keyed paths with backslashes | harness fault | 6 (6, 0) | fixed: / keys | 6, 0, 0 |
| H10 kill assertions expect a signal (Windows: none) | harness fault | 38 (3, 35) | fixed: platform-aware assertion | 38, 0, 0 |
| H11 file names cut with split("/") | harness fault | 5 (0, 5) | fixed: basename (except files pinned by hash in earlier evidence records) | 5, 0, 0 |
| H11 file names cut with split("/") or joined twice | harness fault | 3 (1, 2) | fixed: basename; replace retried as the product does | 3, 0, 0 |
| H12 chmod 0600 does not move ctime on Windows | harness fault | 1 (0, 1) | fixed: set and clear read-only | 1, 0, 0 |
| H13 NTFS file IDs exceed 2^53 (bigint fallback by design) | harness fault | 1 (0, 1) | fixed: expectation | 1, 0, 0 |
| H14 Linux-calibrated append time bound | harness fault | 1 (1, 0) | named skip | 0, 1, 0 |
| H16 POSIX absolute-path literals in reference checks | harness fault | 1 (1, 0) | fixed: platform form | 1, 0, 0 |
| H17 10 s child bound under full-suite load | harness fault | 1 (1, 0) | passes alone and in the rerun; no change | 1, 0, 0 |
| H18 a 900 s child bound around two full replays | harness fault | 1 (1, 0) | fixed: 45 min on Windows (rerun alone) | 1, 0, 0 |
| E1 a source-pin check in a gateway test file pinned by hash in earlier evidence records (red on Linux base too) | not Windows | 1 (0, 1) | not Windows; unchanged | 0, 0, 1 |
| E2 test files pinned by hash in earlier evidence records: bare --import path and split("/") | harness fault | 2 (0, 2) | fixed: pathToFileURL, basename (the files' hash pins must be renewed) | 2, 0, 0 |
| U1 a stale-lock reclaim whose rename another reclaimer overtook (MoveFileExW renames by handle) refused STORE_BUSY with no live holder; exclusion held throughout | product fault | 1 (1, 0) | fixed (product, store.ts #reclaimLock); a forced-interleaving test shows the live holder keeps the lock | 1, 0, 0 |
| U2 the MCP SDK's version probe ends its gateway outright on Windows, which leaves the host lease; the next start refuses HOST_ALREADY_OWNED | product fault | 1 (0, 1) | fixed (product): the probe is answered without taking the lease, and a start takes over a lease whose holder provably ended on the same machine, boot and PID and time namespaces (after: gateway.test.mjs alone on Windows) | 1, 0, 0 |
| U3 the lock-race test's read observer matched only / paths | harness fault | 2 (0, 2) | fixed: either separator | 2, 0, 0 |
| U4 the refusal bucket was replaced while its descriptor was open (EPERM), so hook refusals came back RATE_LIMITED | product fault | 2 (0, 2) | fixed (product, refusal-counts.ts) | 2, 0, 0 |
| U6 cooperative and task file names held a colon, which names an NTFS alternate data stream | product fault | 2 (0, 2) | fixed (product, cooperative.mjs, tasks.mjs) | 2, 0, 0 |

Totals: product fault 86, POSIX-only feature 107, harness fault 277, not Windows 1; 471 in all.

The Windows checks for 1.0.0-rc.3 covered the CLI and Hooks suites. Both passed. See [the testing page](../TESTING.md#windows-checks-during-development-of-100-rc4) for failures during development of 1.0.0-rc.4.

## Open

- Witnessed key rotation renames over the history file while it is open (EPERM): the f5-publication, f5-q, f5-twin and two-phase-rotation tests (31 reds in that run). Product fault; fixed later in 1.0.0-rc.3 (see the changelog).
- The review of 09 December 2026 reported that timing checks in `h2-shared-witness-staged.test.mjs` with pauses of 1.1 and 1.6 seconds sometimes failed under full-suite load, including on Linux. They passed when the file ran alone. See the [Linux Core results](../TESTING.md#linux-core-results-during-development-of-100-rc4) for 1.0.0-rc.4.

*Last reviewed: 22 December 2026. This page is revisited at each release.*
