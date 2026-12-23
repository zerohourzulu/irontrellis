# Benchmarks

IronTrellis (formerly Continuity) checks a history whenever it reads one: every signature, every hash, every event's rules. This page records what that costs, as measured on named machines on known dates.

There are two sets of numbers. The **format-2** set was measured on the 1.0.0-rc.2 engine on 12 October 2026. The **September 2026** sets measured legacy and format-1 implementations; they are kept as historical evidence, not relabeled as current performance. The figures in the format-2 table are those of 12 October 2026; none has been replaced since. Later measurements are narrower: a hook-call profile of 31 October 2026, quoted in the table's hook row, and further down the [resident guard](#the-resident-guard) figures of 01 and 09 November 2026, the [opens after an owner key change](#opens-after-an-owner-key-change) of 09 November 2026, the [three gateway commands on a 557 MiB history](#three-gateway-commands-on-a-557-mib-history) of 24 November 2026, and the [small histories](#small-histories) of 24 November 2026.

## One check, in numbers

A coding agent asks to write a file. The IronTrellis hook opens the history and checks the call against the agent's grants. Its budget is 20 ms; on a 10,000-event history the check took 871 ms, before process start-up (see the table).

The hook never replayed the history from the start (0 of 14 checks did). It resumed from a saved snapshot, and the cost is that resume: it recomputes every leaf of the state root from the snapshot's records, and the format forbids trusting a saved root instead. Meeting 20 ms at this size needs a format change or a hook process that stays running between tool calls.

## Format 2 on the 1.0.0-rc.2 engine

Measured on 12 October 2026: Intel Xeon @ 2.80 GHz, 2 vCPU, no SHA-NI, Firecracker VM, ext4 on virtio, Node v22.22.2. Medians of 7 runs over one 10,000-event history (13,552 state records, 12,466,632 bytes), except three rows: the append is the median of 21 appends, the incremental update of 100 changed records, and the rollover of 101 calls. The command:

```sh
node --experimental-strip-types packages/core/bench/budgets.mjs --events 10000 --runs 7 --dir <dir>
```

The code was development commit `e2991bf`, which predates this repository's history; its engine is that of `c240673`, and `e2991bf` changed only the benchmark script. A budget is an engineering target, not a service-level promise.

| Path | Budget | Measured | Result |
| --- | --- | --- | --- |
| Control-event append at 10,000 events, fsync on, signer latency excluded | ≤ 5 ms | 4.10 ms | met |
| Hook `PreToolUse` check (one budget, two cases) | ≤ 20 ms | 871 ms with the snapshot at the head; 1,182 ms with 256 events after the snapshot's signed root. These time the check inside a running process. A real hook call also starts a new process, which was not timed on this machine. A profile of 31 October 2026 timed both on another machine and on later code: an Apple M3 Ultra Mac (28 cores, busy with other work), Node 24.19.0, a development build from late October 2026. There the 871 ms case took 260 ms in-process (354 ms in a second, busier run), and a real hook call took 480 ms (410 to 570 ms across four runs). The profile is not published | **missed** |
| Full replays during those hook checks | never with a valid snapshot | 0 of 14 | met |
| Full replay (`core.replay`) | ≤ 0.30 ms/event | 0.562 ms/event | **missed** |
| State root from scratch, 12,000 records | ≤ 5 ms | 173.1 ms | **missed** |
| Incremental root update, one record changed | ≤ 0.1 ms | 0.0501 ms | met |
| Export view, last 1,000 events, both ends cold | ≤ 80 ms | 44.6 ms | met |
| Budget rollover at period 1,000,000 | ≤ 0.1 ms | 0.0062 ms | met |

**Of the eight budgets in this table, five are met and three are missed:** the hook check (in both cases), the full replay, and a state root from scratch. Each path keeps every validation step; no check was weakened to save time.

Ed25519 signature checks alone take about 0.17 ms per event of the full replay; a state root from scratch spends about 4.4 ms on the tree and the rest on each record's canonical text and two SHA-256 hashes, on a CPU without SHA-NI.

Later engine changes, including later owner-approval-policy work, were not re-measured, so the table's figures describe commit `e2991bf`, not every later commit. The one exception is the profile quoted in the hook row, which says which build it ran.

## The resident guard

The C client shown in these historical measurements is excluded from 1.0.0-rc.4. Use the ordinary `irontrellis-hook` for host events. This version does not offer the client route. The daemon in 1.0.0-rc.4 keeps no history open and makes no tool decisions. The timings and estimates below for cached decisions do not describe its performance.

The resident guard (`irontrellis-hook daemon`) is experimental and off by default; [how it works](reference/hooks-resident-guard.md). The figures below are measured on an 8-core arm64 Linux VM with Node 24.19. This page does not give the build or the number of runs behind them. The first table is one allowed tool call on a 10,000-event history, as a host runs it, measured on 01 November 2026.

| One allowed tool call | Median |
|---|---|
| the ordinary hook in the measured build (`irontrellis-hook`) | 493 ms |
| the daemon, with the Node client (`irontrellis-hook-client`) | 22 ms |
| the daemon, with the experimental C client in the measured build | 3.2 ms |

In that build, the Node client was about 22 times faster than the ordinary hook. Only the C client met the 20 ms budget on that machine. An empty Node process alone took 15 ms there.

Those figures predate the content check of 09 November 2026. Before reusing an open history, the daemon with that check read and hashed the history file and the side files a fresh open trusted. That added the following to each event, measured on the same kind of VM:

| History | Added per event (median) |
|---|---|
| 10,000 events (8.2 MiB) | 8.9 ms (from 0.06 ms; p90 16.8 ms) |
| 100 MiB | about 52 ms |
| 557 MiB | about 258 ms |

Adding that cost to the earlier measurements gave an estimate of about 31 ms per call for the Node client and 12 ms for the C client on a 10,000-event history. The measured cost grew by about 0.5 ms per MiB.

## Three gateway commands on a 557 MiB history

From 1.0.0-rc.3, the MCP gateway's operator commands `irontrellis-mcp-ops snapshot`, `verify` and `inspect` read a format-2 history in bounded memory. They were measured on 24 November 2026, in three rounds of the three commands, one after the other.

- **Source and build:** commit `b68970f0`, in the build that its release checks made and tested, run with Node v24.19.0. The commits after it, up to the 1.0.0-rc.3 release, change only documentation, not code.
- **Workload:** one gateway case: a format-2 history of 273,028 events (584,063,101 bytes, 557 MiB) and its record directory of about 182,000 files for 91,006 jobs. Each round copied the case afresh, ran `snapshot` on it, `verify` on that snapshot, then `inspect` on the case. The opt-in progress line was on (`IRONTRELLIS_REPLAY_PROGRESS=1`), and `TMPDIR` was on the same disk.
- **Machine:** a Linux virtual machine (x86-64, kernel 6.8) with 8 virtual CPUs and 30 GiB of memory, otherwise idle.
- **Flush and witness modes:** the commands append nothing to the history; `snapshot` syncs every file it writes. The case has no witness state, so no witness was asked.
- **Sample distribution:** every run is in the table below: the wall-clock time of the whole command, and its peak memory (`maxRss`).

| Round | `snapshot` | `verify` | `inspect` |
|---|---|---|---|
| 1 | 962.6 s; 352,680 KiB | 844.4 s; 351,712 KiB | 837.3 s; 339,632 KiB |
| 2 | 955.8 s; 351,200 KiB | 857.9 s; 346,192 KiB | 837.7 s; 347,744 KiB |
| 3 | 958.6 s; 354,236 KiB | 852.0 s; 349,644 KiB | 838.0 s; 347,332 KiB |
| Median time | 958.6 s (16.0 min) | 852.0 s (14.2 min) | 837.7 s (14.0 min) |

The peaks of the nine runs were 339,632 to 354,236 KiB (331.7 to 345.9 MiB); the largest was in the third `snapshot`. Every command exited 0, and each round's snapshot held the same files, with the same contents, as a snapshot of the same case taken earlier in development. The commands keep at most 16 MiB of record bodies in memory, and their lookup tables in a memory area of 32 MiB. That area filled on this history, so some lookups read from disk (known issue 110). No time budget is set for these commands. These runs say nothing about other histories or machines, or about the `irontrellis` command and the programming interface, which still read a history into memory.

## Small histories

From 1.0.0-rc.3 the three gateway commands read a format-2 history in bounded memory (the section above). On small histories that way of reading is slower than 1.0.0-rc.2.3's, which read the whole history into memory. Both releases were measured on 24 November 2026, in three rounds of the three commands, the two releases taking turns within each round.

- **Source and build:** this release at commit `b68970f0`, in the build that its release checks made and tested; 1.0.0-rc.2.3 at commit `cd34ad7`, built from that commit. Both ran with Node v24.19.0.
- **Workload:** two gateway cases written by 1.0.0-rc.2.3's own gateway, so that both releases can read them: 1 MiB (500 events) and 10 MiB (4,916 events). For this release only, a 100 MiB case (49,043 events) in this release's history format, which 1.0.0-rc.2.3 cannot read. Each run copied the case afresh, ran `snapshot` on it, `verify` on that snapshot, then `inspect` on the case. The progress line was off.
- **Machine:** the Linux virtual machine of the section above (x86-64, 8 virtual CPUs, 30 GiB of memory), otherwise idle.
- **Sample distribution:** the median of three runs: the wall-clock time of the whole command, and its peak memory (`maxRss`).

| History | Command | 1.0.0-rc.2.3 | 1.0.0-rc.3 |
|---|---|---|---|
| 1 MiB | `snapshot` | 1.07 s; 125,200 KiB | 2.85 s; 141,252 KiB |
| 1 MiB | `verify` | 0.60 s; 128,340 KiB | 2.64 s; 141,168 KiB |
| 1 MiB | `inspect` | 0.57 s; 126,792 KiB | 2.60 s; 139,688 KiB |
| 10 MiB | `snapshot` | refused (`SNAPSHOT_TOO_LARGE`) | 16.8 s; 174,452 KiB |
| 10 MiB | `verify` | no snapshot to verify | 15.2 s; 171,008 KiB |
| 10 MiB | `inspect` | 2.57 s; 352,824 KiB | 14.9 s; 170,044 KiB |
| 100 MiB | `snapshot` | cannot read this history | 152.8 s; 236,616 KiB |
| 100 MiB | `verify` | cannot read this history | 137.9 s; 239,660 KiB |
| 100 MiB | `inspect` | cannot read this history | 135.6 s; 236,116 KiB |

A straight line through the 1 MiB and 10 MiB medians puts `inspect` at about 1.2 s plus 2.8 ms for each event in this release, against about 0.34 s plus 0.45 ms in 1.0.0-rc.2.3 (known issue 116). 1.0.0-rc.2.3 refuses a snapshot whose manifest would pass 131,072 bytes: about 650 record files, about 2 MiB of history in these cases. Where both releases report a field, they report the same value, apart from the limit on record entries that `inspect` reports and this release no longer has. These runs say nothing about other histories or machines.

## Opens after an owner key change

Measured on 09 November 2026 on an 8-CPU aarch64 Linux virtual machine (Linux 6.8), with development builds from just before and just after the change that makes an open after an owner key change resume from a checkpoint: one such pair for the hook call and another for the resident guard. The history had 10,000 events (about 8.6 MB) and one owner key rotation. Each figure is the median of three runs of 20 calls; the three run medians are in brackets.

| Path | Before the change | After the change |
| --- | --- | --- |
| Hook call (`SessionStart` through the built hook) | 1.29 s (1,287.1, 1,304.4 and 1,293.6 ms); every call rewrote the 9.4 MB snapshot | 0.57 s (573.5, 573.6 and 576.1 ms); no rewrite |
| Resident guard, a tool call answered in its process | 1.12 s (1,094.3, 1,121.2 and 1,118.1 ms); every call reopened the history | 12 ms (11.9, 12.0 and 11.8 ms); every call answered from the guard's cache |

Without a rotation, the same hook call took about 0.56 to 0.57 s and the guard about 11 to 12 ms, before and after the change. These are development builds, not the released code: the table shows the size of the change, not this release's performance.

## Historical sets: legacy and format 1

| Measurement set | Machine and method | Retained result |
| --- | --- | --- |
| 2026-09-24 microbenchmarks | 2 vCPU Xeon 2.10 GHz, 7 GiB RAM, Linux 6.18, ext4 virtual disk; Node 22.22.2 sources, Python 3.11.15. Shared machine; the report asks readers to treat figures as approximately ±20%. | Format-1 replay at 10,000 events: 2.1–2.3 s; warm authorization: 16–20 µs. These measure distinct operations. |
| 2026-09-26 scale study | 2 vCPU Xeon 2.10 GHz, 8 GiB RAM, 5.8 GiB process memory cgroup; Node 22.22.2 built packages; fresh child processes. Median of three runs unless a row says otherwise. | Format-1 open: 1.57 s at 10,000 events, 12.9 s at 100,000, 123 s at 1,000,000; peak RSS at one million: 3,140 MiB. |

The [original microbenchmark report](history/BENCHMARKS-2026-09-24.md) keeps per-type costs, append and durability modes, the reference comparison, execution-path variants and the Python results. The [original scale report](history/PERFORMANCE-2026-09-26.md) keeps workload construction, memory limits, witness measurements, exceptions and reproduction commands. Both are unchanged; their links were written relative to their original `docs/` location, as the [history index](history/README.md) explains.

Don't combine the sets as one run. The scale report used worker-thread signature verification and cached-open verification, unlike the earlier implementation. Node and Python rows have their own algorithms, crypto paths and sample counts. An unopened history is not a warm decision, and a retained service reply is not a measured real-world outcome.

## What these numbers show, and what they don't

**Established:** these dated, finite measurements. **Not established:** a rerun of the format-2 table, the performance of commits after `e2991bf` beyond the later dated measurements on this page, a ranking against other products, behavior under production load, or a service-level agreement. Other pages must not claim measurements that aren't on this page, except that the release notes and the [changelog](../CHANGELOG.md) may quote a headline figure, with a link to this page for the method.

## Measure it yourself

Use a disposable checkout, the runtime you mean to measure, and enough scratch storage. For format 2, run the `budgets.mjs` command above. The historical scripts are `packages/core/bench/{replay,authorize,append,reference-grants}.mjs`, `python/bench/replay_bench.py` and `bench/{generate,run}.mjs`; read the dated report before running a large generator.

A measurement of a current release must name its source and build, format, workload, machine, flush and witness modes, and sample distribution. Keep failures and resource ceilings visible.

*Last reviewed: 23 November 2026. This page is revisited at each release.*
