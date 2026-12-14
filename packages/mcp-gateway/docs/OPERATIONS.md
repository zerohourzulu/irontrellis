# Operating a gateway case

A case is one history file plus one private record directory (`storage`). The history is the signed record of what the agent may do; the record directory holds the bytes behind each job: the attempt written before an upstream call, the reply kept after it, and the host lease. This page covers the operator command `irontrellis-mcp-ops` and the limits a running gateway keeps. Each command is built so that you can look at a case, revoke, copy it and recover it without sending any job twice.

| Command | What it does | While a gateway runs |
| --- | --- | --- |
| `inspect` | Counts and capacity of a case | Can run alongside |
| `revoke` | Revokes one recorded authority as the owner | Can run alongside; the gateway sees it on its next call |
| `snapshot` | Writes an offline private copy into a new directory | Stop the gateway and every history writer first |
| `verify` | Checks a snapshot | Reads only the snapshot |
| `recover-dead-host` | Removes the lease a crashed host left behind, when a start cannot prove that host ended; with `--confirm-all-stopped`, also an empty lease file | Only once that process has stopped; for an empty lease file, only once every gateway and operator command for the storage directory has stopped |

`--config <gateway.json>` stands in for `--history <file>` and `--storage <dir>`. Every result is JSON on stdout; a refusal is one JSON line on stderr, `{"status":"REFUSED","reason":<CODE>,"errorReason":<subreason>,"detail":<why>,"nextStep":<what to do>}`, with exit code 2. `errorReason` is there when the refusal has a lower-level cause, `detail` ends with what the refusal did to the case, and a path it names is a field of its own (`path`, `target`, `storageDirectory` or `leaseDirectory`). [The refusal reference](../../../docs/reference/REFUSALS.md) in the repository lists every code with its meaning and next step.

## Private paths for inspection and snapshots

The held-directory walk used by bounded `inspect` and snapshot operations refuses symbolic links in the ancestry on both platforms. The walk root itself must be a private directory owned by the current user.

On macOS, and when Linux's `/proc/self/fd` route is unavailable or a test forces the fallback, every ancestor must also be owned by root or the current user, have no group/other write permission, and have no sticky bit. A case below `/tmp` therefore refuses with `PRIVATE_FILE_INVALID` in this mode, even if the case directory is mode `0700`. The refusal identifies the unsafe ancestor and explains the remedy. Move the case to a private location with safe ancestry; do not change permissions on shared `/tmp`.

Normal Linux `/proc/self/fd` mode opens children relative to held directory descriptors. It does not impose the fallback's sticky/group/other-write restriction on ancestor directories, but still rejects links and requires private owned walk roots. This is not a blanket Linux `/tmp` prohibition.

On Windows the walk refuses a symbolic link or a junction anywhere above or inside the case, and a case reached through a mapped drive or a short (8.3) name, and reports `"walk": "windows-ancestry"`. It does not check modes or owners there, because Windows has none that Node can read: the folders' access control lists decide who else can write them.

On Windows `snapshot` flushes each file it writes but not the folders, which Windows cannot flush; NTFS journals folder changes. If Windows itself crashes as a snapshot finishes, run `verify` on it before relying on it; `verify` refuses a snapshot with a missing file.

For portable operation and test runners, place both temporary files and case fixtures below a private directory in the user's home, whose full ancestry meets the fallback rule. For example, for a new directory:

```sh
mkdir -m 700 "$HOME/irontrellis-private"
mkdir -m 700 "$HOME/irontrellis-private/tmp" "$HOME/irontrellis-private/cases"
export TMPDIR="$HOME/irontrellis-private/tmp"
```

Use the `cases` directory for fixture/case paths as well; setting `TMPDIR` does not relocate an existing case. If these directories already exist, verify their ownership, mode and ancestry before reuse. The fallback is path-based, not an `openat` equivalent: a same-user process that changes and restores an ancestor between checks remains a documented limitation.

**Work files on Windows.** `snapshot`, `verify` and `inspect` keep part of their working data in a temporary file under `TEMP` (or `TMP`, if `TEMP` is not set; `TMPDIR` is not read on Windows). The command makes a new folder there, named like `W2f4-winAb12Cd`, and before putting anything in it restricts it to you, administrators and the system. It uses Windows' `icacls.exe` and checks the result; if that fails, the command stops. It then creates the file and removes its name and the folder before writing any data. So the file is private in two ways: no other account can reach it while it has a name, and it has no name while it holds data. A command that is stopped or killed leaves no data behind. At most it leaves an empty folder of that shape, or one holding a small file named `acl` or an empty file named `body`; the next of these commands removes them if they are among the first 4,096 names it reads in `TEMP`; otherwise it says what to do. You may delete such a folder yourself while none is running. That cleanup removes only folders and files of this exact shape whose process has ended and that hold no data; it cannot tell which account made them, and it trusts other programs running under your own account. `TEMP` must be on an NTFS disk on the same computer, on Windows 10 version 1709 or later or Windows Server 2019 or later; otherwise the command stops with `WORK_SPACE_UNAVAILABLE` and says what to change. If antivirus or indexing holds the new file over 3 seconds, the command stops; run it again. Do not point `TEMP` at a folder where other accounts can delete or rename things, such as one shared with full control for everyone. Administrators and the system can always read your files.

## One host per case

Run one gateway host per case: the host claims `storage/gateway-host.lock.json` before serving, and a second host using the same directory refuses to start (`HOST_ALREADY_OWNED`). Embedded users of `createGateway` in exactly-once mode wrap their host with `acquireHostLease(storage)` and release it after all work stops. The lease is a process-ownership guard, not core authority and not a distributed lock.

The host reads `gateway.json`, opens the history and takes the lease when the first request of a session arrives, not when it is started, so it serves what is there at that moment. Before a client connects with the 2026-07-28 protocol, MCP clients start a short-lived second copy of the server and ask it only which protocol versions it speaks (`server/discover`), then end it, on Windows outright. The gateway answers that question without taking the lease, so ending that copy leaves nothing behind.

A lease left by a host that ended without releasing it (a crash, a kill, the system ending it for lack of memory) is taken over by the next start, but only when that start can prove that the old process has ended. A process id means something only in the process table it came from, so the lease records where its holder ran: the platform, the machine, the boot, the PID namespace and the time namespace. A start takes a lease over only when all of these are its own and the host name matches. Then:

- On every platform: no process has the recorded process id.
- On Linux, also when the process id has been reused: the lease records when its process started, as the kernel counts it, and a process with the same id but another start time is a different process.
- On Windows, also when the process id has been reused: a running host keeps its lease file open, and Windows refuses to replace an open file, so a lease that no process holds open belongs to a process that has ended. Each start first checks, in the storage directory, that replacing a closed file works and replacing an open one is refused; if not, it takes no lease over on that machine.
- On macOS a running process with the recorded id is never taken over: macOS does not report a process's start time to a program without running another program. There the machine, boot and namespaces are not recorded, so the host name stands for the machine.

A lease recorded on another machine, boot, container or PID namespace, by another host name, or by a gateway older than this rule (a lease without that record) is never taken over. In every case that is not proven, the start, and every operator command that takes the lease (`snapshot`, `pack`, `recover-storage`, `reconcile-fenced`), refuses with `HOST_ALREADY_OWNED`. The refusal names the holder (`holder`: its host, process id, start time and account, when the lease records them) and one next step:

- The holder is running on this machine: wait for it to finish, or stop it first.
- The lease is of another place, of an older format, or this machine has no readable machine id: neither a start nor `recover-dead-host` can judge it. Once you have confirmed the holder has stopped, stop every gateway and operator command for this storage directory, delete `gateway-host.lock.json` from it, and start again.
- Its process id is absent here and the place is this one, but the takeover lost a race: run `recover-dead-host` ([Recover a stopped host](#recover-a-stopped-host)), or start again.
- A process here has its process id, and nothing proves it is another process: `recover-dead-host` refuses too. Once you have confirmed the holder has stopped, stop every gateway and operator command for this storage directory, delete `gateway-host.lock.json` from it, and start again.
- Another host name: check and recover from that host.

A lease file that does not hold a lease record this gateway can read is never taken over either, and nothing is removed. The start, and every operator command that takes the lease, refuses with `HOST_ALREADY_OWNED`, names no holder, and says what it found:

| What is at `gateway-host.lock.json` | What to do |
| --- | --- |
| An empty file. A gateway that is starting leaves it empty for a moment, and one killed while starting can leave it empty. | Wait a few seconds and start again. If it is still refused, follow [An empty lease file](#an-empty-lease-file). |
| JSON that is not a lease record (it may be from another version of the gateway) | If a newer gateway uses this storage directory, use that version. Otherwise stop every gateway and operator command for this storage directory, keep a copy of the file, delete it, then start again. |
| Bytes that cannot be read as a lease, such as a record cut short | Stop every gateway and operator command for this storage directory, keep a copy of the file, delete it, then start again. |
| Not a private regular file (a link, more than one name, the wrong mode, too large); the refusal names which | Stop every gateway and operator command for this storage directory. Have its owner check the file, delete or repair it, then start again. |
| A file that could not be examined | Check that this account can read the storage directory and that no other program holds the file, then try again. |
| A file that changed while it was being checked | Something still uses this storage directory: wait for it to finish or stop it, then try again. |

A start that has just created the lease file checks that the name still holds the file it created before it writes. If the name holds another file, or cannot be examined, the start refuses with `HOST_ALREADY_OWNED` and writes nothing to it. Wait for any other gateway or operator command for this storage directory to finish, then start again. If the refusal repeats while none is running, have the owner of the storage directory check `gateway-host.lock.json` before anything is removed.

A start or a stop that ended between two steps can leave a temporary lease file beside the lease (`gateway-host.lock.json.new-…`, `.ended-…` or `.released-…`). The next start removes it when the process recorded in it has provably ended, by the same rules. Otherwise it refuses with `HOST_ALREADY_OWNED`, naming the file (`leftover`) and the process recorded in it, with the next step: wait for that process to finish; if no gateway or operator command for this storage directory is running, delete the named file, then start again. A temporary lease file that cannot be read is never removed by a start: the refusal names it, and if no gateway or operator command for this storage directory is running, delete it, then start again. On Windows, a start whose write or sync of its own temporary file (`gateway-host.lock.json.new-…`) fails removes that file only when it proves it is its own: the same file at the name, with one link and this start's own complete record, checked before and after the file is closed. Its refusal keeps the error of the write or sync. When the gateway is started with `irontrellis-mcp-gateway`, the refusal also says whether the start removed the file or did not remove it (on Windows the folder is not synced, so "removed" means the removal itself succeeded); an HTTP server start keeps the same error without these words. `recover-dead-host --confirm-all-stopped` removes only an empty `gateway-host.lock.json` (see [An empty lease file](#an-empty-lease-file)): it is not a general cleanup for temporary lease files, and each refusal that names such a file in leftover says so: --confirm-all-stopped does not override this leftover check.

A start that finds a lease to take over, and `recover-dead-host`, first create `gateway-host.lock.json.guard`, holding their own lease record, so that no two of them judge and replace or remove a lease at once; each removes the file when it is done. A start or recovery that finds the guard refuses with `HOST_ALREADY_OWNED`, naming it (`leftover`). A guard left by one that ended is handled like the temporary files above: the next start or recovery removes it when the process recorded in it has provably ended; otherwise the refusal names it, with the same next step.

A start or `recover-dead-host` that has set a lease file or the guard aside and must not remove it puts it back at its name, never replacing a file that is there now. It then looks at the name once: it must hold that same file (the same device and file number) with one link, at that moment. If the name is missing or holds another file, or that look or the folder's sync fails, it stops with `HOST_ROLLBACK_INCOMPLETE` and changes nothing more: stop every gateway and operator command for this storage directory, and have the owner of the storage directory check `gateway-host.lock.json` and `gateway-host.lock.json.guard` before starting again. A different file that the file system gave the same file number (some file systems reuse a number just freed) passes that look; the command then refuses from what is at the name, as a start does.

If the file cannot be put back, because another lease file is now at its name or the file system has no hard links, the command keeps the set-aside file and names it (`leftover`). Wait for every gateway and operator command for this storage directory to finish; if the named file is still there, delete it, then start again. A start or recovery that stopped while putting a file back leaves two names for one file. Every start and recovery then refuses and names the extra name: stop every gateway and operator command for this storage directory, check again that both names are still one file, and delete only the name in `leftover`, never `gateway-host.lock.json` or `gateway-host.lock.json.guard`. When the two names cannot be verified as one file, or what a temporary lease file is cannot be determined, the refusal says so and asks you to keep both as they are for the owner of the storage directory to inspect. It never says to delete them.

Owner administration (`irontrellis` commands, `irontrellis-mcp-ops revoke`) may run alongside a live host: the store serializes writers through the history's own writer lock, and the gateway reads the history afresh on every call.

## Inspect a case

```sh
irontrellis-mcp-ops inspect --config /private/case/gateway.json
```

Reports counts only:

| Fields | What they report |
| --- | --- |
| `eventCount`, `maxEvents`, `mode`, `declaredJobs`, `canDeclareJob`, `capacity` | Events and capacity: mode `OPEN` or `CONTROL_ONLY` (a format-2 history at a reserve threshold reports `RESERVED`, and at an absolute limit `FULL`), declared jobs, reserved lifecycle slots |
| `observedHeadHash`, `chain`, `pinnedHeadStatus`, `rollback` | The observed head hash, the chain and pinned-head status; `rollback: true` when the file is behind its pin |
| `recordFiles`, `recordBytes`, `leasePresent` | Record files and bytes in `storage`, and whether a lease is present |
| `stoppingFiles` | Filenames matching local STOPPING entries in the supplied storage directory |
| `duties` | The case's attempt duties, counted by their current view |
| `warnings` | `CAPACITY_CONTROL_ONLY`, `ROLLBACK_DETECTED`, `REMOTE_WITNESS_NOT_CHECKED`, `LOCAL_STOPPING_FILES_PRESENT` |

No identities, tool arguments, replies, keys or paths appear in the output. It is a point-in-time diagnostic, never an authorization decision.

`stoppingFiles` counts filenames; it does not validate their contents or establish they belong to the supplied history. A STOPPING entry is a local observation, not a signed outcome or proof about a provider. Unsafe record files make inspection refuse rather than report a zero count.

## Reconcile a lapsed admission

When an admitted operation has not started locally and its original session is no longer current, the owner may run
`irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>` on the host that holds the
case's private records. The command checks the accepted history and the local attempt file under the history writer lock,
records or verifies the bound stop, and checks it again before an owner-signed closure. It refuses if an attempt or
contrary history evidence exists. It requires an exactly-once configuration with a matching `historyId` and configured
operation; history and storage are taken from that configuration. If the session is still current, the command also
requires that the admitted authority has lapsed or the original request is currently denied, the configured session
matches the admission, the configured local key file is absent, and it can hold the exclusive host lease. It checks
those facts again before appending. A missing file does not establish that another host or a programmatic signing handle
cannot use the credential; see [known limitations](KNOWN-ISSUES.md).

Core execution without the host's `recordVisibleStop` hook does not write a session-signed lapse closure; it leaves the
admission open. Replay of an imported signed history checks the history's validity but cannot inspect this host's
attempt files or establish whether a provider performed an effect. If current accounting or authority identity cannot
be established, the gateway records a distinct AMBIGUOUS local stop without a lapse list, refuses dispatch and leaves the
admission open. Run the same `reconcile-fenced` command to recheck the current head. A verifiable lapse follows the
normal closure path; an established allow writes a local, single-use permit and clears this ambiguous stop without dispatching; a still-indeterminate or
non-allowing check retains it. The permit expires after 15 minutes and binds the admission, checked history head and storage generation.
The next owner permit creation or renewal, under the history writer lock, removes orphaned owner-private single-link regular files named `.recovery-permit-<UUIDv4>.tmp` left by an interrupted renewal, including incomplete files. Symlinks, hard links, non-private or foreign-owner files and other names are left for operator review; the storage directory is synced after removals.
An unanchored gateway may resume only that admission after rechecking the permit and its ordinary authority and attempt guards.
The attempt file is made durable before the permit is consumed. Once an attempt exists, including after an interruption before permit consumption, the outcome is uncertain and the gateway does not automatically retry. Review the attempt and external outcome; `reconcile-fenced` refuses to assert no dispatch when an attempt exists. Missing, stale, expired, changed-generation, used or unreadable permits do not authorize resumption. When a missing permit causes `NOT_DISPATCHED / RECOVERY_PERMIT_REQUIRED`, that describes the current call and the checked local records only; `mayHaveCommitted: true` and `externalOutcome: NOT_PROVEN` preserve uncertainty about any earlier external outcome.
Expiry is calculated using the operations host clock and checked using the gateway clock; keep them consistent. Any history append changes the bound head and requires another check. An explicit `reconcile-fenced` recheck can renew an existing unused expired or stale-head permit if its admission and storage generation still match and all current checks allow it. A used or unreadable permit requires review of the attempt and external outcome; it is not renewed automatically.
The operator may retry the admitted operation after an allow clears the marker. A current
session cannot be owner-closed unless the host's credential-absence and lapse-or-denial checks make it eligible.

When an attempt file exists, the action may have reached the provider and cannot be closed as not dispatched. Inspect the case with `irontrellis-mcp-ops inspect --config <gateway.json>`. Repeat the same exactly-once gateway job with its original arguments to retrieve the recorded result or an unknown outcome; resolve any remaining uncertainty with the provider. The gateway has no command that records a provider observation as an outcome.

The result reports `externalOutcome: NOT_PROVEN`: the closure describes this host's observation and does not establish
what a provider did. `markerCleanup: PENDING` means retain the record and investigate; `WRITTEN_PENDING` means a closure
was recorded but settlement still needs attention. Re-running after settlement checks the existing closure and its marker
without creating another closure. `WRITE_UNCONFIRMED` means the append may have reached storage; retain the stop and
inspect the history before retrying. This command does not recover an unavailable signer for a still-current session.

## Remote witnesses

`inspect`, `snapshot` and `verify` are offline tools: they never ask the history's remote witnesses ([docs/WITNESS.md](../../../docs/WITNESS.md) in the repository), so they never establish that the history is the latest copy the owner vouched for. Evidence the store already holds still refuses `inspect` and `snapshot`: a rollback remembered in `<history>.witness.json` (a witness head the file lacks) or a recorded split view makes them fail with `ROLLBACK_DETECTED` / `WITNESS_SPLIT_VIEW`. `verify` reads the copied history without the witness side file, so it does not check that evidence.

When the witness policy sets `requireOnOpen` (readers must confirm with the witnesses first), they do not wait for that check; instead they read the history without its witness session and say so:

| Command | What it reports |
| --- | --- |
| `inspect` | The warning `REMOTE_WITNESS_NOT_CHECKED`: the counts describe the file on disk, which the witnesses have not confirmed in this run |
| `snapshot` | `remoteWitnessCheck`: `"NOT_REQUIRED"` (no `requireOnOpen` policy: the history was read through its normal witness guards) or `"SKIPPED"` (a `requireOnOpen` policy whose witness check was not waited for); and always `currentnessEstablished: false` |
| `verify` (of a snapshot) | Always `currentnessEstablished: false`: it checks the copy's integrity (checksums, chain, copied pin), never that it is current |

To establish currentness, run `irontrellis verify` on the live history (it asks the witnesses) or `irontrellis witness status`.

## Young-generation bound

`snapshot`, `verify` and `inspect` run Node with a bounded young generation (`--max-semi-space-size=8`) and a libuv pool of 16 threads. The ops CLI applies both by restarting its own process in place (same process id, arguments and standard streams) before it reads any input. Your own `--max-semi-space-size` (as a node option, in any spelling V8 accepts such as `-max_semi_space_size=16`, or in `NODE_OPTIONS`) and `UV_THREADPOOL_SIZE` win; the CLI then never adds its own value. If you start the CLI with a preload or loader (`-r`/`--require`, `--import`, `--loader` or `--experimental-loader`, in any spelling Node accepts, such as `--experimental_loader`), or with a startup configuration that can carry one (`--experimental-config-file`, `--experimental-default-config-file`, `--env-file`, `--env-file-if-exists`), on the command line or in `NODE_OPTIONS`, it does not restart, so your hooks run once, and the command runs without the bound. In that case only a `--max-semi-space-size` on the node command line is read, because the hook may have changed `NODE_OPTIONS`.

A hook can change `NODE_OPTIONS` before the CLI starts reading it, and a preload given with `--import` leaves no other trace inside the process. On Linux the CLI therefore reads `NODE_OPTIONS` as the process was started with, from `/proc/self/environ`: it reads the file into buffers of its own, decodes only the `NODE_OPTIONS` entry, and fills every buffer with zeros before it goes on, so no copy of your other environment entries is kept. Elsewhere, such as on macOS, it cannot, so a `--max-semi-space-size` that comes only from `NODE_OPTIONS` is reported as unverifiable (below) when the CLI did not restart. When the CLI restarts for the thread pool, it passes `NODE_OPTIONS` on itself, so the value is reported on every platform.

Each result has the key `youngGenerationBound`, next to `memory`. It is always present, and its value is one of three forms:

| Value | Meaning |
| --- | --- |
| `"applied:<n>"` | The ops CLI restarted itself with `--max-semi-space-size=<n>` (8). A marker inherited from your environment never counts as this. |
| `"operator:<value>"` | You gave `--max-semi-space-size`. `<value>` is the number V8 uses, written as V8 writes it: the last value V8 accepted (`0016` is 16). V8 refuses a negative or too large value with a message on stderr and keeps the value before it, or its default 0 if there is none. An empty value is refused the same way on macOS and the BSDs; on Linux V8 reads it as 0, so the readout is `"operator:0"` there. `"operator:0"` keeps V8's default young generation (no bound). |
| `"not applied:<reason>"` | The CLI applied no bound, and no value of yours could be confirmed or is in effect. The reason is one of the nine below. |

| Reason | What happened | What to do |
| --- | --- | --- |
| `operator preload present; set --max-semi-space-size=8 on the node command line` | A preload or loader was given, so the CLI did not restart. | Add `--max-semi-space-size=8` to the node command line (and `UV_THREADPOOL_SIZE=16`) yourself. |
| `operator startup configuration present; set --max-semi-space-size=8 on the node command line` | A Node config file or env file was given; it can carry preloads, so the CLI did not restart. | As above. |
| `re-exec unavailable; set --max-semi-space-size=8` | This Node cannot restart a process in place (for example on Windows or an older Node). | As above. |
| `the operator asked V8 to stop on contradictory flags, so IronTrellis adds none of its own` | You gave `--exit-on-contradictory-flags` or `--abort-on-contradictory-flags` (in any spelling V8 accepts) on the node command line. V8 then stops a process whose flags contradict each other, which a flag added by the CLI could do (for example against an option of yours that implies a semi-space size), so the CLI adds no V8 flag and does not restart. | Put `--max-semi-space-size=8` on the node command line yourself if it does not contradict your other options. |
| `re-exec unavailable: the probe could not start <path>; set --max-semi-space-size=8` | The CLI could not start its own Node executable, `<path>`, for the check run before restarting (see "Old-generation growth"), so a restart would fail too; the command runs without the bound. | Check that `<path>` exists and can be run, or set the flag yourself. |
| `marker set without the flag; set --max-semi-space-size=8` | The private marker `IRONTRELLIS_OPS_YOUNG_GENERATION` was already set in the environment. | Unset it, or set the flag yourself. |
| `original NODE_OPTIONS unverifiable; set --max-semi-space-size=8 on the node command line` | Outside Linux (or where `/proc/self/environ` cannot be read): `--max-semi-space-size` came only from `NODE_OPTIONS`, the CLI did not restart (you set `UV_THREADPOOL_SIZE`), and it cannot check that `NODE_OPTIONS` is what the process started with. Your value may be in effect. | Put the flag on the node command line, or leave `UV_THREADPOOL_SIZE` unset so the CLI restarts and reports your value. |
| `<option> overrides it; V8 uses <n>` | You gave a V8 option that fixes the semi-space size whatever else is given: `--predictable-gc-schedule` (4) or `--optimize-for-size`, `--lite-mode` or `--stress-compaction` (1), in any spelling V8 accepts. Neither the CLI's 8 nor a `--max-semi-space-size` of yours is in effect; V8 uses `<n>` (measured with V8's `--print-flag-values` on Node 24.19.0). | Leave the option out if you want the bound. |
| `not started by the ops CLI` | The command was called from code, not through `irontrellis-mcp-ops`. | Start Node with the flag if you want the bound. |

The value is the same for the same invocation (same command line, node options and environment) on the same platform. The libuv pool size is not part of the value. The `memory` report (`irontrellis-memory/1`) is unchanged.

## Old-generation growth

When the ops CLI restarts itself for `snapshot`, `verify` or `inspect` (above), it also gives V8 `--heap-growing-percent=30`: the old generation may grow to 1.3 times its live size, plus V8's minimum step, before the next full collection. Without it, V8 sometimes picks a factor of 2 to 4, and the pages freed afterwards stay with the process, so peak memory varies from run to run. The value is fixed; it is not a setting. Your own `--heap-growing-percent` wins, in any spelling V8 accepts (one or two leading dashes, `_` or `-` in the name, such as `-heap_growing_percent=45`); the CLI then never adds its own. It works only on the node command line: Node refuses it in `NODE_OPTIONS` (`--heap-growing-percent= is not allowed in NODE_OPTIONS`, exit 9). When the CLI does not restart (a preload or startup configuration, or your own `--max-semi-space-size` together with `UV_THREADPOOL_SIZE`), put `--heap-growing-percent=30` on the node command line yourself.

Node stops with exit 9 at startup when its V8 does not know a flag, and a restart cannot be taken back. So, just before it restarts, the CLI starts the same Node executable once with the flags it is about to add and `-e 0` (its output is discarded, `NODE_OPTIONS` is removed so no preload of yours runs, and it is stopped after 2 seconds). Only if that exits 0 does the restart carry `--heap-growing-percent=30`; otherwise the CLI restarts without it, reports `"not applied:unsupported by this Node (<version>)"`, and the command runs as before. The check costs one start of Node: a median of 28 ms on macOS (arm64, Node 24.19.0, 31 runs). If the executable cannot be started at all, the CLI does not restart, and both readouts say `"re-exec unavailable: the probe could not start <path>"`, with the executable's path.

Each result has the key `oldGenerationGrowth`, right after `youngGenerationBound`. It is always present, and its value is one of three forms:

| Value | Meaning |
| --- | --- |
| `"applied:<n>"` | The ops CLI restarted itself with `--heap-growing-percent=<n>` (30). |
| `"operator:<value>"` | You gave `--heap-growing-percent` on the node command line. `<value>` is the integer V8 uses: the last one given, read as V8 reads it (an empty value is 0, and V8 keeps only the low 32 bits of a larger number, so `4294967326` is 30). |
| `"not applied:<reason>"` | The CLI's flag and yours are not in effect, or neither was given. The reason is one of the ten below. |

| Reason | What happened | What to do |
| --- | --- | --- |
| `operator preload present; set --heap-growing-percent=30 on the node command line` | A preload or loader was given, so the CLI did not restart. | Add `--heap-growing-percent=30` to the node command line. |
| `operator startup configuration present; set --heap-growing-percent=30 on the node command line` | A Node config file or env file was given, so the CLI did not restart. | As above. |
| `re-exec unavailable; set --heap-growing-percent=30 on the node command line` | This Node cannot restart a process in place. | As above. |
| `the operator asked V8 to stop on contradictory flags, so IronTrellis adds none of its own` | As in the young-generation table: with V8 told to stop on contradictory flags, the CLI adds no V8 flag of its own and does not restart. | Put `--heap-growing-percent=30` on the node command line yourself if it does not contradict your other options. |
| `re-exec unavailable: the probe could not start <path>; set --heap-growing-percent=30 on the node command line` | The check run of the Node executable `<path>` could not be started, so the CLI did not restart. | Check that `<path>` exists and can be run. |
| `marker set without the flag; set --heap-growing-percent=30 on the node command line` | The private marker `IRONTRELLIS_OPS_YOUNG_GENERATION` was already set in the environment. | Unset it, or add the flag yourself. |
| `operator route does not add it (--max-semi-space-size and UV_THREADPOOL_SIZE given); set --heap-growing-percent=30 on the node command line` | You gave both settings of the young-generation bound, so the CLI did not restart, and only its restart adds this flag. | Add the flag to the node command line. |
| `unsupported by this Node (<version>)` | The check run of this Node with the flag did not exit 0 within 2 seconds, so the CLI restarted without the flag. | None needed. |
| `--predictable-gc-schedule overrides it; V8 uses 30` | You gave `--predictable-gc-schedule` (in any spelling V8 accepts). It fixes the growth at 30 whatever else is given, so neither the CLI's flag nor a `--heap-growing-percent` of yours is in effect. | None needed; leave the option out to use your own value. |
| `not started by the ops CLI` | The command was called from code, not through `irontrellis-mcp-ops`. | Start Node with the flag if you want it. |

The value is the same for the same invocation on the same Node. A second private marker, `IRONTRELLIS_OPS_OLD_GENERATION_GROWTH`, carries the CLI's decision into the restarted process; it counts only in the CLI's own restart. The flag changes only when V8 collects garbage: snapshot files are the same with and without it, and so are the results, apart from this key and the measured memory figures (`maxRss`).

## Heap for large histories

`revoke`, `recover-storage` and `reconcile-fenced` open the whole history. When it needs more JavaScript heap than the command's Node process allows, the command restarts itself once, in place (same process id, arguments, environment, working directory and standard streams), with a larger `--max-old-space-size`, and prints nothing about it. Before the restart it reads its arguments, `gateway.json`, the history's size, and small system records: on Linux, the options Node was started with (`/proc/self/environ`), and the control-group layout and memory-limit records (`/proc/self/cgroup`, the cgroup layout probes, and ancestor `memory.max` or `memory.limit_in_bytes` files). The restart comes before the first whole-history open, lock, write, pipe or device read, prompt or network request. It does so only when the write fits in three quarters of the machine's memory, or of the memory limit of its container or control group. It does not restart when you set the heap yourself (`--max-old-space-size`, `--max-old-space-size-percentage`, `--max-heap-size`, or an option that changes the young generation, such as `--max-semi-space-size`), when Node was started with a preload, a loader or a startup configuration file, or outside Linux (on macOS it cannot read the options Node was started with, so it cannot rule out a preload that removed itself; Windows cannot restart a process in place). It then refuses before it takes the host lease and before anything is written: `{"status":"REFUSED","reason":"OWNER_WRITE_HEAP_TOO_SMALL","detail":"…"}` on standard error, exit 2. The detail is the whole message: the heap the write needs and the measured points it comes from, why the command did not raise the limit, and the `NODE_OPTIONS` setting to run again with. Known issue 111 gives the figures.

The gateway server (`irontrellis-mcp-gateway --config`) never restarts itself and is never refused for its heap. At start, before it opens the history, it writes one warning line to standard error when its heap looks too small for the history, then starts as usual; nothing else changes (standard output carries the protocol). The warning names the history's size, the heap the start needs and the points it comes from, the heap the process allows, what a kill for lack of memory leaves, and the setting for a service. A program that embeds the gateway through its library gets no warning.

If the system ends the server for lack of memory after it took its host lease, `storage/gateway-host.lock.json` stays, and the next start takes it over once it can prove that process has ended ([One host per case](#one-host-per-case)). If the start cannot prove it (for example on macOS when the process id is in use again), it refuses with `HOST_ALREADY_OWNED` and names the next step for that case ([One host per case](#one-host-per-case)). Neither a takeover nor that step changes the history or any authority. The state snapshot needs no repair: a stale or torn one is ignored and the history is replayed in full at the next start. A kill while a command appends to the history leaves it as any crash does: every complete record stays valid, and an incomplete last record makes every reader refuse the history until it is repaired by hand ([the operator guide](../../../docs/OPERATOR.md#torn-lines-and-proof-size-answers)).

**Sizing a service.** The server's start needed 608 MiB of heap at 100 MiB of history and 2,368 MiB at 557 MiB (Linux, Node 24.19.0); beyond 557 MiB, count about 3.9 MiB for each further MiB of history, plus 15%. Set the limit in the service's environment, for example in a systemd unit: `Environment=NODE_OPTIONS=--max-old-space-size=3072` for 557 MiB (the need times 1.25, rounded up to a multiple of 256). Expect a peak of about 1.07 times the heap limit, which is the setting plus 192 MiB.

## Memory figures across runs and versions

`snapshot`, `verify` and `inspect` report their memory use under the key `memory`, in the format `irontrellis-memory/1`. For a format-2 history the report has `"mode": "BOUNDED"` and its full set of fields. Most of these fields are the same every time you run the same command on the same case. Two are not, and some change from one version of IronTrellis to the next. This section says which, and why, so that you compare only what should match.

**From one run to the next.** Run the same command twice on the same case, with the same version, and only one field can differ:

| Field | Between identical runs | Why |
| --- | --- | --- |
| `maxRss` | Differs in every run | It is the process's peak memory, as the operating system measures it. |
| `tables` | Identical | One of the command's in-memory indexes orders its rows by a random value, a salt, drawn for each run. The index reserves room for the most pages any order can need, so the memory it holds depends on the number of rows, not on their order. |
| Every other field, `indexEntries` and `deterministicBound` included | Identical | Measured identical in every run. |

The salt stays inside the process: no result, report, file or error carries it. Because the index holds room for the most pages its rows could need, it can hold up to one 64 KiB chunk more than they use, so on a small history `tables` is a little larger than its rows need: 1,000 rows, for example, hold 86,016 bytes. The snapshot does not vary either: the same case gives byte-identical snapshot files on every run.

The rule is measured. In two series of five identical runs of each command on a 100 MiB history, with this release, every field other than `maxRss` was identical in every run, `tables` included. So, when you compare two runs of the same version:

- do not expect `maxRss` to match;
- compare every other field exactly. A difference there has some other cause: keep both results and report it.

**From one version to the next.** The report keeps the same fields, but for the same history these values change between versions. Compare them only between runs of the same version:

| Field | What changed |
| --- | --- |
| `tables` | It includes the pages in which the command keeps index rows in memory, about 32 MiB at most, and two caches of record data read back from disk: up to 2 MiB of record keys and 1 MiB of record contents, all made in 256 KiB blocks when the first record is stored, plus 32 KiB for every 4,096 records. |
| `workFileLiveBytes`, `workFileAppendedBytes`, `workFileLength` | They count only what is on disk: the command's private work files, including a spill file for index pages that did not fit in memory. Rows kept in memory are not in them; they are counted under `tables`. |
| `indexEntries` | Each stored record needs fewer index entries. On a 100 MiB test history this lowered the count by about 16%, from 523,165 to 441,420. |
| `deterministicBound` | It falls with `indexEntries`, which it counts at 32 bytes each. |

The command also makes fewer short-lived copies while it reads: a row kept in memory is read where it is, and a record found in a cache is not read from disk again. None of this changes the snapshot files.

## Capacity

A format-2 history has no event limit unless its genesis carries `capacity.maxEvents` (`irontrellis init --max-events`, or `maxEvents` in `createLocalAttemptOwner`); otherwise only the format's absolute ceilings apply, 1,048,576 state records and a 1 GiB file, which `RESERVED` and `FULL` report. Each declared job reserves one slot per lifecycle record type (12 with the declaration), so `canDeclareJob` turns false before the file is physically full.

In `CONTROL_ONLY` mode, new jobs and recorded per-call operations are refused with `CAPACITY_CONTROL_ONLY`. These continue:

- reconciliation of admitted jobs, `irontrellis_status` and `irontrellis_why`;
- per-call forwards without `recordCalls`;
- every control write (revocation, termination, unappointment, epoch advance).

Legacy and format-1 histories are read only in this release; the gateway serves one only when `gateway.json` opts in by hand (`enforceFromReadOnlyHistory`). There is no pruning or automatic migration; `irontrellis migrate` creates a format-2 successor.

## Revoke

```sh
irontrellis-mcp-ops revoke --config /private/case/gateway.json --authority write
```

Writes one `AUTHORITY_REVOKED` control event signed with the owner key next to the history (`<history>.owner-key.json`; without it the revocation fails with `KEY_UNAVAILABLE`, never silently). Repeating it answers `ALREADY_REVOKED` and writes nothing; an unknown id answers `UNKNOWN_AUTHORITY`. If the owner key is held by an asynchronous signer (ssh-agent, a command or a KMS) that signs the revocation but then fails to attest the new head (a declined touch, a timeout), the revocation is recorded and the answer is `WRITTEN_UNATTESTED` with exit code 4, as with the `irontrellis` command. Run `irontrellis repin` once the signer works: until the head is attested, a copy cut back to the last attested head still verifies (Security §3).

A running gateway sees the revocation on its next call in both modes: a job (or per-call tool) that has not run yet answers `DENIED`. An exactly-once job that already ran is not re-authorized: repeating it answers `RECONCILIATION_ONLY` with the reply retained from the original run, because reconciliation reports what already happened and sends nothing. Revocation cannot recall a request already sent to an upstream; see [RECOVERY.md](RECOVERY.md).

**What the owner key covers.** `revoke` is an owner write: the owner key signs the event and attests the new head, and when witnesses are bound, the command tries to submit that head to them before it exits (an unreachable witness is not an error; evidence of a rollback or a split view is). Under a `requireOnOpen` policy it first confirms the history with the witnesses, and refuses (`WITNESS_UNAVAILABLE`) when too few of them answer. What the gateway itself records (job declarations and admissions, outcomes, refusals, effects and receipts) is signed with runtime session keys instead. Those records stay unattested and unwitnessed until the next owner write; between owner writes, `irontrellis repin` attests the current head and `irontrellis witness sync` brings the witnesses up to it.

To stop and fence an agent or a gateway that misbehaves, follow [the operator guide's steps](../../../docs/OPERATOR.md#when-an-admitted-session-or-agent-misbehaves).

## Recover a stopped host

Normal shutdown (stdin end, SIGTERM) releases the lease. A hard crash leaves it in place, and the next start takes it over when it can prove that process has ended ([One host per case](#one-host-per-case)). When a start still refuses with `HOST_ALREADY_OWNED`, confirm the former process has stopped, then:

```sh
irontrellis-mcp-ops recover-dead-host --config /private/case/gateway.json
```

```mermaid
flowchart TD
    A["recover-dead-host reads the lease"] --> H{"Written by a process<br/>on this machine?"}
    H -->|No| N1["HOST_RECOVERY_UNVERIFIED"]
    H -->|Yes| P{"Does that process id<br/>still exist?"}
    P -->|Yes| N2["HOST_STILL_RUNNING"]
    P -->|Cannot tell| N1
    P -->|No| F{"Still the same lease file?"}
    F -->|No| N1
    F -->|Yes| OK["Lease removed: DEAD_HOST_LEASE_REMOVED"]
    OK --> R["Restart the gateway with the same configuration"]
```

Only a lease from this machine whose recorded process id provably no longer exists is removed, and only when it was written in this place (machine, boot and namespaces, as a start checks). A live process, a different hostname, another place or an older lease format (`HOST_RECOVERY_UNVERIFIED` with `PLACE_UNPROVEN`, whose next step says how to clear it), a replaced file or a symbolic link is refused. It never kills a process or changes the history. Restart the gateway with the same configuration: admitted jobs resume as reconciliation, and uncertain outcomes are not sent again.

### An empty lease file

A gateway killed while it starts can leave `gateway-host.lock.json` empty. A start that finds it empty refuses (`HOST_ALREADY_OWNED`), because a gateway that is starting leaves the file empty for a moment and a start cannot tell whether one is. Removing the file is safe only when nothing else uses the storage directory, and only you can confirm that:

1. Wait a few seconds and start the gateway again. If it starts, you are done.
2. Stop every gateway, every `irontrellis-mcp-ops` command and every maintenance tool (a backup, sync or virus scanner) that uses this storage directory. Make sure none starts until step 4 ends.
3. Check that `gateway-host.lock.json` is still empty (0 bytes). If it is not, do not go on: follow the refusal a start gives now.
4. Run:

   ```sh
   irontrellis-mcp-ops recover-dead-host --config /private/case/gateway.json --confirm-all-stopped
   ```

   When it removes the empty file it prints `{"status":"UNFINISHED_LEASE_REMOVED","historyChanged":false,"authorityChanged":false}`.
5. Start the gateway again.

Without `--confirm-all-stopped`, `recover-dead-host` never removes an empty lease file: it refuses with `HOST_RECOVERY_UNVERIFIED`, reason `LEASE_UNFINISHED`. The flag permits only this removal. A lease file that holds a record is judged as above, with or without it. Before it removes the file, the command checks, on the file it opened, that the file is still empty, private and the one at the name, and on Linux and macOS that it belongs to this account. After removing it, it checks that the name is gone. It never changes the history.

On Windows it removes the file only on a local drive (a drive letter) that is a fixed NTFS drive, in a folder on that drive's own volume, and only when it can open the file for its own exclusive use. Windows refuses that open while any other program has the file open.

What `recover-dead-host` can answer for a lease file it cannot read, and what to do. Every refusal here removed nothing, except `HOST_RECOVERY_INCOMPLETE`:

| Answer | What it means | What to do |
| --- | --- | --- |
| `UNFINISHED_LEASE_REMOVED` | The empty lease file was removed | Start the gateway |
| `HOST_RECOVERY_UNVERIFIED`, `LEASE_UNFINISHED` | The file is empty and `--confirm-all-stopped` was not given | Follow the steps above |
| `HOST_RECOVERY_UNVERIFIED`, `LEASE_CHANGED` | The file changed, or another file took its name, while it was checked; it was put back | Something still uses this storage directory: wait for it to finish or stop it, then try again |
| `HOST_RECOVERY_UNVERIFIED`, `LEASE_NOT_EXAMINED` | The file could not be examined | Check that this account can read the storage directory and that no other program holds the file, then try again |
| `HOST_RECOVERY_UNVERIFIED`, `LEASE_RECORD_INVALID` | JSON that is not a lease record | If a newer gateway uses this storage directory, use that version. Otherwise stop every gateway and operator command for it, keep a copy of the file, delete it, then start again |
| `HOST_RECOVERY_UNVERIFIED`, `LEASE_UNREADABLE` | Not empty, and not readable as a lease | Stop every gateway and operator command for this storage directory, keep a copy of the file, delete it, then start again |
| `HOST_RECOVERY_UNVERIFIED`, `EXCLUSIVE_ACCESS_NOT_ESTABLISHED` (Windows) | Another program may have the file open, or access was refused | Close any program that may use this storage directory (a gateway, an operator command, a backup or virus scanner), then run the command again |
| `HOST_RECOVERY_UNVERIFIED`, `EXCLUSION_UNPROVEN` (Windows) | Not a local fixed NTFS drive, or this computer did not show that exclusive access to a file works there | Stop every gateway and operator command for this storage directory, then have the owner of the storage directory check `gateway-host.lock.json` before anything else is done with it |
| `STORAGE_UNAVAILABLE`, or the system's error for a link | Not a private regular file, as before | Have the owner of the storage directory check the file; delete or repair it, then start again |
| `HOST_RECOVERY_INCOMPLETE` | The empty file was removed, but the removal could not be confirmed on disk | Run the command again: if `gateway-host.lock.json` is no longer there, start the gateway |
| `HOST_ROLLBACK_INCOMPLETE` | A file set aside was put back, but its name could not be verified | Stop every gateway and operator command for this storage directory, and have the owner of the storage directory check `gateway-host.lock.json` and `gateway-host.lock.json.guard` before starting again |

[The refusal reference](../../../docs/reference/REFUSALS.md) lists every code and reason with its next step.

## Offline snapshot

Stop the gateway and every history writer, then:

```sh
irontrellis-mcp-ops snapshot --config /private/case/gateway.json --directory /private/snapshot-01
irontrellis-mcp-ops verify --directory /private/snapshot-01
```

`snapshot` takes the host lease while it copies, so it refuses while a gateway holds it (`HOST_ALREADY_OWNED`). The snapshot directory must be new and outside the case's storage directory (`SNAPSHOT_TARGET_INVALID`). Its parent must be owner-only (0700); otherwise the refusal says so (`STORAGE_UNAVAILABLE`, with the directory and its mode in `detail`). The snapshot holds exactly:

| file | copied from |
|---|---|
| `history.jsonl` | the history file |
| `history.jsonl.head` | `<history>.head`, the pinned head, when it exists |
| `history.jsonl.anchors` | `<history>.anchors`, the local anchor log, when it exists |
| `history.jsonl.witness.json` | `<history>.witness.json`, the remote witness side file (policy, remembered checkpoints, queue), when it exists, **with every registration `token` removed from its policy**: secrets never go into a snapshot. A case restored from it registers with a witness again only once the operator gives the token again (`irontrellis witness add … --token`) |
| `gateway.json` | the configuration file, when the snapshot was taken with `--config` |
| `records/…` | the whole `storage` directory tree (not the host lease): each call's files, its `barriers/` folder, `packed/` (segments, final indexes, receipts, the retention marker and the high-water record), and up to 4,096 other entries that belong to no admitted call, kept as they are |
| `snapshot.jsonl` | the manifest, format `irontrellis-private-snapshot/2`: a header (head, admissions, the packed allowance, the file bound, the storage slot), one line per directory and file (size and SHA-256), and a trailer with the count and a digest over every line |

After the history and its companions (and `gateway.json` when supplied), the writer lists the live record directories, then the live record files. Within each group it compares the UTF-8 bytes of the relative paths. The separate `packed/` group follows in packed-name order. The same input bytes and paths produce the same manifest and trailer across filesystems. Earlier /2 writers used the source directory's enumeration order for live records. `verify` accepts both orders and checks the trailer against the lines as written.

**Key files and witness tokens are never copied**: not the owner key (`<history>.owner-key.json`), not the retired owner key files, not the session key named by `keyFile` or the gateway's own key named by `connector.keyFile`, and not the registration tokens in the witness side file. Back them up separately, to a place at least as private (see the repository's [`docs/OPERATOR.md` §2](../../../docs/OPERATOR.md#2-backups)); without the owner key a restored case cannot revoke. The copied `gateway.json` still names the original absolute paths. The gateway refuses to start when `keyFile`, `connector.keyFile` or `historyFile` lies inside `storage`, so a snapshot never holds a key.

A history, pin, anchor log or witness side file that changes during the copy is refused (`HISTORY_CHANGED_DURING_SNAPSHOT`). So is a history whose copied bytes do not have the length and SHA-256 of the history the snapshot replayed, even when they would replay to the same head. That check comes after the snapshot directory is created and before the history is listed in its manifest: the directory is left without a trailer, and `verify` refuses it. Delete it and take the snapshot again.

Every refusal comes before the snapshot directory is created:
- **A case with packed records needs `--config`.** Its storage binding names the slot that verify checks the segments against (`SNAPSHOT_UNSUPPORTED` reason `CONFIGURATION_REQUIRED`).
- **An interrupted pack** refuses (`PACK_RECOVERY_NEEDED`): a pending index, a temporary file, or a segment without its index. Run `irontrellis-mcp-ops pack --config <gateway.json>`, then take the snapshot again.
- **Too many orphan entries** refuses (`RECORD_CAPACITY` reason `LIVE_ORPHANS`): more than 4,096 entries that belong to no admitted call. The message names the first ones to review.
- **An unsafe entry** refuses (`PRIVATE_FILE_INVALID`): a symbolic link, a file or directory that is not owner-only, or a file with more than one hard link.

**How files are opened (the `walk` field of the output):**
- **On Linux (`linux-proc-fd`)**, every file is opened relative to its parent directory, which is held open by the snapshot, so a directory swapped meanwhile is never followed.
- **On macOS (`macos-private-ancestry`)**, every directory from `/` down to the case, to the history, to `gateway.json` and to the snapshot's parent must be owned by you or by root, writable by no one else, not sticky, and not a link. Otherwise `snapshot` refuses and names the directory.
  - Each file is checked against its name after it is opened and again after it is copied.
  - One residual remains: a process running as the same user could swap a directory and put it back between two checks. Stop such processes while the snapshot runs.

`verify` reads the manifest line by line and requires each line to be in its exact canonical form. It checks every directory and checksum, refuses unlisted files and directories (an empty one included), links and hard-linked files, and replays the history against its copied pin (`pinnedHeadStatus`) and reports whether the anchor log, the witness side file and the configuration are present. It checks packed records against the snapshot's own history and the slot its `gateway.json` binds: each segment against its index, each receipt against its pair, and each packed call against the history. A snapshot written by an earlier release (`snapshot.json`, format /1) is still verified. It does not establish that the snapshot is current (`currentnessEstablished: false`, see [Remote witnesses](#remote-witnesses) above). There is deliberately no restore command: replacing a live case with an older copy loses revocations and consumed admissions, and the live pinned head then reports `ROLLBACK_DETECTED` on open.

## Limits and logs

| What | Limit |
| --- | --- |
| Exactly-once jobs | One active call per gateway, at most 8 upstreams and 32 jobs |
| Per-call tools | At most 64 tools and 8 upstreams; concurrent calls allowed unless `recordCalls` |
| Records | Each record file at most 128 KiB; a recorded call (`recordCalls`) adds two, and nothing prunes them. A snapshot holds at most 8 + 18(A + 1) + 2 + 1,031·H + 4,096 entries, where H is the history's admissions and A the packed allowance (`SNAPSHOT_TOO_LARGE` above it, before anything is written); `snapshot` and `pack` refuse more than 4,096 orphan entries (`RECORD_CAPACITY` reason `LIVE_ORPHANS`); `inspect` sets no limit on the number of files (`limits.recordEntries` is `null`), and refuses a call's folder under `barriers/` that holds more than 1,024 entries (`RECORD_CAPACITY`) |
| Upstream replies | Retained up to 16 KiB |
| Upstream output | stdout bounded to 64 KiB per frame, 128 KiB buffered, and two rate bounds per upstream server, counted across restarts of its process; stderr is discarded. The send-admission quota: each request takes the slot for its reply before it is sent (1,024 slots in any 60 seconds, unsolicited frames included), so a call over it is refused before anything is recorded or sent (`UPSTREAM_RATE_LIMIT`, with `retryAfterSeconds`). The raw arrival cap: at most 1,024 frames received from the server in any 60 seconds, each counted when it arrives (a delayed reply counts when it comes); past it the connection closes, and a call in flight is `OUTCOME_UNKNOWN` with reason `UPSTREAM_RATE_LIMIT`. A connection that closes or fails is dropped, and the next call to that server starts it again and checks the approved tool definition first |
| Client input on stdio | 16 KiB per frame and at most 1,024 messages in any 60 seconds; an oversized or invalid frame, a message past that rate, or an unfinished frame older than five seconds ends the process (`INPUT_REFUSED` or `FRAME_TIMEOUT`) |
| Histories read by `inspect` and `snapshot` | Up to the core store's own limit (1 GiB for formats 2 and 1, 64 MiB legacy), the size the gateway can write; a larger file is refused with `PRIVATE_FILE_TOO_LARGE` and a `detail` naming its size and the limit |

Apart from one warning line at each start when `gateway.json` opts in to an older history (`enforceFromReadOnlyHistory`; the line names the history file), the gateway prints only bounded codes to its own stderr (`GATEWAY_CONFIGURATION_UNAVAILABLE`, `GATEWAY_TRANSPORT_ERROR`, `INPUT_REFUSED`, `FRAME_TIMEOUT`). A startup refusal is one JSON line, `{"status":"REFUSED","reason":"GATEWAY_CONFIGURATION_UNAVAILABLE","code":…,"detail":…}`, whose `detail` names what is wrong (the file or setting, invalid JSON, a file mode, a relative upstream command, an unknown flag) without echoing configuration values or keys; `irontrellis-mcp-ops` refusals carry the same `detail`.

## Trust boundary

The host, its clock, its filesystem and the configured executables are trusted; file modes are not a sandbox. Deploying around hostile agents needs separate OS identities and no direct route from the agent to the keys, the history or the upstream services.

*Last reviewed: 24 October 2026. This page is revisited at each release.*

### Recover attempt storage

**Upgrade a working format-2 case.** Stop the gateway and other writers. Preserve the
history, its owner material, the gateway configuration and the original attempt directory.
Upgrade all readers to a release that understands version set 2.4 before signing the
upgrade. On the owner host, use the history named in the gateway configuration.
For a history below 2.4, preview the change, review the plan, then apply it.

```sh
irontrellis upgrade --history <history> --to 2.4 --dry-run
irontrellis upgrade --history <history> --to 2.4 --yes
```

With the original attempt directory in place, run
`irontrellis-mcp-ops recover-storage --config <gateway.json>` before restarting
exactly-once jobs or recorded calls. With no generation recorded, this signs the first
generation and publishes it to the directory (`STORAGE_RECOVERED`). Repeating the
command against the same binding returns `STORAGE_CURRENT` and leaves history unchanged.

**Set up a new case.** The default exactly-once demo created by
`irontrellis-mcp-gateway setup /absolute/new-directory` starts at 2.4 and publishes its
first storage generation during setup. For a manually provisioned 2.4 case with attempt
storage, run the same no-flag recovery command before serving calls.

**Recover after an interruption or storage loss.** Stop the gateway. If the generation
was signed but publication was interrupted (`GENERATION_UNPUBLISHED`), rerun the
no-flag command to publish the recorded generation. If the previously published
directory was lost, replaced or restored from an older snapshot, confirm the intended
owner-only directory and run `irontrellis-mcp-ops recover-storage --config <gateway.json> --new`
to record a new generation. Recreate the directory with owner-only access if it is missing.

For earlier admissions whose outcomes are unknown, reconcile against the external service
before taking further action. Missing attempt records do not justify another dispatch or
a no-dispatch closure through `reconcile-fenced`. Operations not yet admitted can proceed
as new after recovery.
The storage binding is local and does not prove a remote service's outcome.
