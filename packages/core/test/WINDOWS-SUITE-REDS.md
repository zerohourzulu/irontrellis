# Windows full-suite reds, classed (f21 round 3)

This is the classification of every test that failed in the full Windows suites of the f21 round, kept beside the tests so
that docs/TESTING.md can point to it (Coordinator ruling MR-198, item 4). It is copied unchanged from the f21 build notes 03,
section (d) (BUILD-NOTES-03.md, sha256 `7b38f009…51fc5ad`, written 2026-11-30T01:40:43Z), on Windows 11 build 26200 with
Node 24.19.0.

The group ids, in plain words: **X** a fault in the product on Windows; **P** a feature that only Linux and macOS have, so
the test skips on Windows with its reason named; **H** a fault in the test harness, not the product; **E** a test whose
file is pinned by its hash in the E05 evidence records, so it is not changed here; **U** not classed yet (still open).

Source: the full Windows suites at the start of the round (`win-suite-r3b-core.tap`: 3,787 tests, 168 fail; `win-suite-r3b-mcp-gateway.tap`: 1,639 tests, 308 fail; full install and build), 471 failing tests in all. Final column: the final full runs (win-suite-r3final-core.tap: 3,740 tests, 3,538 pass, 35 fail, 167 skipped; win-suite-r3final-mcp-gateway.tap: 1,639 tests, 1,497 pass, 16 fail, 126 skipped).

| Group | Class | Tests at start (core, gateway) | What was done | Final run: pass, skip, fail |
|---|---|---|---|---|
| X1 witnessed key rotation replaces history.jsonl while it is open (EPERM) | product fault | 31 (31, 0) | NOT FIXED: open | 0, 0, 31 |
| X2 Continuity 0.3 reader refused POSIX source paths on Windows (+ oracle) | product fault | 7 (7, 0) | fixed (product); the 7 compare with the frozen reference, so they skip on Windows; a new no-oracle test reads every corpus store on every platform (Windows: pass; contrast on the unfixed tree: MANIFEST_INVALID) | 0, 7, 0 |
| X3 remote-tools fsynced a folder on Windows (EPERM) | product fault | 22 (0, 22) | fixed (product) | 21, 0, 1 (the 1 is in U6) |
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
| H8 Linux-pinned ledger figures; Windows adds f21 ACL-note scopes | harness fault | 14 (14, 0) | named skip (stage-3A rows) | 0, 14, 0 |
| H9 source scans keyed paths with backslashes | harness fault | 6 (6, 0) | fixed: / keys | 6, 0, 0 |
| H10 kill assertions expect a signal (Windows: none) | harness fault | 38 (3, 35) | fixed: platform-aware assertion | 38, 0, 0 |
| H11 file names cut with split("/") | harness fault | 5 (0, 5) | fixed: basename (except E05-pinned files) | 5, 0, 0 |
| H11 file names cut with split("/") or joined twice | harness fault | 3 (1, 2) | fixed: basename; replace retried as the product does | 3, 0, 0 |
| H12 chmod 0600 does not move ctime on Windows | harness fault | 1 (0, 1) | fixed: set and clear read-only | 1, 0, 0 |
| H13 NTFS file IDs exceed 2^53 (bigint fallback by design) | harness fault | 1 (0, 1) | fixed: expectation | 1, 0, 0 |
| H14 Linux-calibrated append time bound | harness fault | 1 (1, 0) | named skip | 0, 1, 0 |
| H16 POSIX absolute-path literals in reference checks | harness fault | 1 (1, 0) | fixed: platform form | 1, 0, 0 |
| H17 10 s child bound under full-suite load | harness fault | 1 (1, 0) | passes alone and in the rerun; no change | 1, 0, 0 |
| H18 a 900 s child bound around two full replays | harness fault | 1 (1, 0) | fixed: 45 min on Windows (rerun alone) | 0, 0, 1 |
| E1 E05 AT110(e) source pin (red on Linux base too) | not Windows (red at base on Linux too) | 1 (0, 1) | not Windows; unchanged | 0, 0, 1 |
| E2 E05-pinned test files: bare --import path and split("/") | harness fault | 2 (0, 2) | NOT FIXED: the files are sha-pinned E05 evidence | 0, 0, 2 |
| U1 stale-lock reclaim race: retry got in (exclusion held) | not classed: open | 1 (1, 0) | OPEN | 0, 0, 1 |
| U2 MCP stdio client: "Connection closed" (gateway child exits) | not classed: open | 1 (0, 1) | OPEN | 0, 0, 1 |
| U3 retained-request precheck passed before SIGN (RCR-TEST-02) | not classed: open | 2 (0, 2) | OPEN | 0, 0, 2 |
| U4 hook refusal RATE_LIMITED where one is expected | not classed: open | 2 (0, 2) | OPEN | 0, 0, 2 |
| U6 cooperative tasks: TASK_CONFLICT / GATEWAY_UNAVAILABLE after X3 | not classed: open | 2 (0, 2) | OPEN | 0, 0, 2 |

Counts: of 471 failing tests: **product faults** 80 in 5 faults, 4 fixed (49 tests: X2 to X5) and 1 not fixed (X1, 31 tests); **POSIX-only features** 107 tests in 8 kinds, each a named skip with its PLATFORMS.md sentence (section 3 "What Windows lacks", section 3's modes table, section 4's signals; folder fsync is section 3's table); **harness faults** 275: 185 fixed so the test runs, 88 named skips where the test cannot run on Windows as written (frozen oracles, Linux-pinned figures, no openssl, a Linux time bound), 2 not fixed (E2, sha-pinned E05 files); 1 not Windows (E1, red at base on Linux too); **8 not classed** (U1 to U6, open).

Open at the time of writing: X1 (witnessed key rotation replaces `history.jsonl` while it is open, which Windows refuses;
docs/PLATFORMS.md section 3 says so) and U1 to U6. MR-198 rules both fixed in this release (X1 as fix f24); this table is
updated when they are.
