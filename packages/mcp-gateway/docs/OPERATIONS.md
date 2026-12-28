# Operating a gateway case

A case is one history file plus one private record directory (`storage`). The history is the signed record of what the agent may do; the record directory holds the bytes behind each job: the attempt written before an upstream call, the reply kept after it, and the host lease. This page covers the operator command `irontrellis-mcp-ops` and the limits a running gateway keeps. Each command is built so that you can look at a case, revoke, copy it and recover it without sending any job twice.

| Command | What it does | While a gateway runs |
| --- | --- | --- |
| `inspect` | Counts and capacity of a case | Can run alongside. If the gateway takes a call during the look, it refuses with `HISTORY_CONFLICT` or `WALK_CHANGED`: run it again. If a busy gateway makes it refuse every time, pause the calls or stop the gateway first |
| `revoke` | Revokes one recorded authority as the owner | Can run alongside; the gateway sees it on its next call |
| `snapshot` | Writes an offline private copy into a new directory | Stop the gateway and every history writer first |
| `verify` | Checks a snapshot | Reads only the snapshot |
| `recover-dead-host` | Removes the lease a crashed host left behind, when a start cannot prove that host ended; with `--confirm-all-stopped`, also an empty lease file | Only once that process has stopped; for an empty lease file, only once every gateway and operator command for the storage directory has stopped |

`recover-storage`, `pack`, `reconcile-fenced` and the five `relay-*` commands are listed in [the operator reference](../../../docs/reference/operator-integrations-platforms.md).

`--config <gateway.json>` stands in for `--history <file>` and `--storage <dir>`. Every result is JSON on stdout; a refusal is one JSON line on stderr (after a usage error the help stands before it), `{"status":"REFUSED","reason":<CODE>,"errorReason":<subreason>,"detail":<why>,"nextStep":<what to do>}`, with exit code 2. `errorReason` is there when the refusal has a lower-level cause, `detail` ends with what the refusal did to the case, and a path it names is a field of its own (`path`, `target`, `storageDirectory` or `leaseDirectory`). [The refusal reference](../../../docs/reference/REFUSALS.md) in the repository lists every code with its meaning and next step.

`reconcile-fenced` ends with 0 only when the job is closed or a permit is there. If its result on stdout is `OUTCOME_UNKNOWN` or `AMBIGUOUS_STOP_RETAINED`, nothing was settled, and it ends with 2. If a closure may be written but isn't confirmed, it ends with 4.

## Private paths for inspection and snapshots

The held-directory walk used by bounded `inspect` and snapshot operations refuses symbolic links in the ancestry on both platforms. The walk root itself must be a private directory owned by the current user.

`inspect` also needs the folder that holds the history to be owner-only (0700); `snapshot` doesn't. If `inspect` refuses it with `PRIVATE_FILE_INVALID`, give the folder it names mode 0700.

**On a Mac, don't open the gateway's own folders in the Finder.** The Finder can leave a file named `.DS_Store` there. In `packed/`, any file that packing didn't write stops new calls, and `pack`, `snapshot` and `inspect` refuse. The gateway names the file to the operator, and so does `inspect`, one at a time. Move it out, and repeat until none is named. No restart is needed.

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

**Work files on Windows.** `snapshot`, `verify` and `inspect` keep part of their working data in a temporary file under `TEMP` (or `TMP`, if `TEMP` is not set; `TMPDIR` is not read on Windows). The command makes a new folder there, named like `W2f4-winAb12Cd`, and before putting anything in it restricts it to you, administrators and the system. It uses Windows' `icacls.exe` and checks the result; if that fails, the command stops. It then creates the file and removes its name and the folder before writing any data. So the file is private in two ways: no other account can reach it while it has a name, and it has no name while it holds data. A command that is stopped or killed leaves no data behind. At most it leaves an empty folder of that shape, or one holding a small file named `acl` or an empty file named `body`; the next of these commands removes them if they are among the first 4,096 names it reads in `TEMP`; otherwise it says what to do. You may delete such a folder yourself while none is running. That cleanup removes only folders and files of this exact shape whose process has ended and that hold no data; it cannot tell which account made them, and it trusts other programs running under your own account. `TEMP` must be on an NTFS disk on the same computer, on Windows 10 version 1709 or later or Windows Server 2019 or later; otherwise the command stops with `WORK_SPACE_UNAVAILABLE` and says what to change. If Windows still reports the new file busy after the retries, the command stops; run it again. Do not point `TEMP` at a folder where other accounts can delete or rename things, such as one shared with full control for everyone. Administrators and the system can always read your files.

**Cleanup of old work folders on Windows stops at a second limit.** One command handles at most 64 names: old work folders and what is in them. It doesn't report this stop. If many old folders are left, run the command again, or delete them yourself while none of these commands is running.

## One host per case

Run one gateway host per case: the host claims `storage/gateway-host.lock.json` before serving, and a second host using the same directory refuses to start (`HOST_ALREADY_OWNED`). Embedded users of `createGateway` in exactly-once mode wrap their host with `acquireHostLease(storage)` and release it after all work stops. The lease is a process-ownership guard, not core authority and not a distributed lock.

A program that calls `loadGatewayConfig` itself prints none of the warnings of a gateway start. It gets `witnessMinimum` back: a sentence when `IRONTRELLIS_WITNESS_POLICY` asks for more than the witnesses of this history can give. The program must check it itself. Settings of `gateway.json` that have no effect are named only by the `irontrellis-mcp-gateway` command. Before you start your program, run `irontrellis-mcp-gateway --config gateway.json < /dev/null` once with the same file and read standard error. It starts as usual, serves no call and ends by itself.

The host reads `gateway.json`, opens the history and takes the lease when the first request of a session arrives, not when it is started, so it serves what is there at that moment. Before a client connects with the 2026-07-28 protocol, MCP clients start a short-lived second copy of the server and ask it only which protocol versions it speaks (`server/discover`), then end it, on Windows outright. The gateway answers that question without taking the lease, so ending that copy leaves nothing behind.

`keyFile` and `connector.keyFile` each name the private key file of an admitted session: the file `irontrellis session admit --new-key` wrote, as it is, or a file that holds only the private key (`0x` and 64 hexadecimal digits), as `setup` writes it. Either must be a regular file, readable by its owner only. An owner key, a session key of the hook and a file whose public key, key id or signature scheme is not the session's own are refused.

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
- Another host name: if that host is still there, check and recover from that host. If it is gone (a container or pod that was replaced, or an earlier name of this machine), make sure where it ran that the recorded holder has stopped. Then stop every gateway and operator command for this storage directory, on every machine and in every container that can reach it, delete `gateway-host.lock.json` from it, and start again.

**In containers.** A new container has a new host name, so it refuses the lease of a gateway that was killed in the one before it. End the gateway by closing its input or with SIGTERM: that releases the lease. Never let a start script delete the lease file: with two containers on one storage directory, both could then serve it.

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

After a recorded call, the gateway can wait longer for a busy history so it can return the reply. The final read gets at least two seconds of waiting time even if earlier checks used up their allowance.

## Make a case for your own server

**First choose two places: one for the case, one for its snapshots.** On macOS, every folder above them must belong to you or to root, be writable by nobody else and have no sticky bit. A place below `/tmp` fails this. `create` and the calls work there all the same; only `snapshot` and `inspect` refuse. So look now ([the rules, and a folder that meets them](#private-paths-for-inspection-and-snapshots)): a case that has been used takes [four steps to move](#move-a-case).

```sh
irontrellis-mcp-gateway create /absolute/new-folder --server notes -- /usr/bin/node /srv/notes.mjs
```

The command starts your server's program once, as you, with the environment the gateway would give it, and asks only for its list of tools. It has 30 seconds. The new folder, which only you can read (on Windows it has the access rights of the folder above it), then holds a history, the owner key, the next owner key, the keys of two sessions and `gateway.json` in per-call mode. In that mode a repeated call is a new call, so nothing here keeps an action from happening twice ([Per-call mode](RECOVERY.md#per-call-mode); if you serve it over HTTP, read about 401 and 502 in the [README](../README.md#public-imports) too).

- **Nothing is allowed.** The command prints one `irontrellis grant` line for each tool and runs none. `irontrellis` comes in its own package: `npm install -g irontrellis@next`.
- **The agent reads the server's texts as soon as the client is connected,** also before you grant anything. The command shows all of them: each description, argument name, default, choice and hint it writes. Its first lines say how many tools there are, how many are left out and how many the server says only read. If you don't want one read, take its tool out of `gateway.json` before you connect the client.
- **Tools it leaves out** are named by their number in the server's list: the name cannot be used in a grant or is taken, the gateway cannot check calls against the definition, a text has a character nobody can see, or what would be shown of the tool is longer than 8,000 characters.
- **`--expires`** sets how long both sessions last: 7 days, at most `+30d`.
- **`--record-calls`** records allowed calls too. The history then grows with each call, and each start reads the whole history again. Before you choose it, [measure the start](#measure-the-start-before-you-record-calls). The arguments of an allowed call are kept in the `records` folder. After a restart of the machine such a case may need [a check by hand](#after-a-restart-of-the-machine).
- **Denied calls.** With or without `--record-calls`, a call refused for lack of a right is recorded without its arguments. The same refusal again within a minute makes no new entry, and when many come at once the rest are only counted. Each agent starts with room for six records and regains one slot every ten seconds, up to six. The history keeps the tool, the time and the reason. Recording is best effort: the call stays refused if it fails. For a `resource` pattern that uses an argument, the history keeps the pattern and a hash. The private file `<history>.refusals.rendered.log` can contain the rendered resource.
- **`--env <NAME>`** names a variable the server needs. **`--env-reviewed <NAME>`** does it for a name without one of the known endings, after you have looked up what the server does with it. See [environment variables](#environment-variables-for-a-server).
- **`--history <file> --agent <name>`** uses a history you have, with a new agent. It must have been made for a gateway, with `irontrellis init --for gateway` or by `create` itself. A history made with plain `irontrellis init` can't be changed into one.
- **A script given by a relative path** is written with its full path, and the present folder as the server's working folder.
- **`--json`** prints the result as one object, with the server's whole texts.
- **Printed commands on Windows** can be pasted into PowerShell. They work in `cmd` too, unless a path in them stands in single quotes. That is so when it holds `$`, `%`, a backtick or a curly double quote: `cmd` would expand `%NAME%` in any quotes, so there is no form that is safe in both. Use PowerShell for such a line.

If the command refuses, it removes the new folder; check whether it remains. If you interrupt it, the folder stays. Look into it and delete it yourself.

With `--history`, what was already signed stays in that history in both cases: one or two new agents, each perhaps with a session that is valid for days. Keep the folder private until you have checked the history, and look before you delete it: `irontrellis --history <file> handover <agent>`, once for the name you gave with `--agent` and once for that name with `-gateway` behind it (`worker` and `gateway` without `--agent`). `create` grants no permissions. If a grant is listed, leave the agent as it is. Only if the session belongs to this interrupted creation, is current at epoch 1 and the agent is not used elsewhere, end it with `irontrellis --history <file> epoch advance <agent> --from 1 --to 2`. If you are unsure, leave it. The agents stay in the history, and their names stay used, so give the next `create` another `--agent`.

If only the reader of its output goes away (`create ... | head`), the command still finishes: the case is whole, stderr says `OUTPUT_NOT_WRITTEN` and the exit code is 1. `renew` does the same.

If the program you name is a starter such as `npx`, `uvx`, `docker` or a shell, what it started may go on running after the gateway, or this command, has ended it. On Linux and macOS a line on stderr then says so (`UPSTREAM_MAY_STILL_RUN`). Name the server's own program where you can.

### Connect your client

An MCP client starts the gateway with a search path of its own, so give it full paths. On macOS and Linux, `command -v node` and `command -v irontrellis-mcp-gateway` print them. Many clients take this form; yours may use another file or another outer name:

```json
{
  "mcpServers": {
    "notes": {
      "command": "/usr/local/bin/node",
      "args": ["/usr/local/bin/irontrellis-mcp-gateway", "--config", "/absolute/new-folder/gateway.json"]
    }
  }
}
```

An allowed call comes back like this in `structuredContent`. Your server's own answer is in `upstreamResult`:

```json
{
  "status": "FORWARDED",
  "decision": "ALLOW",
  "action": "add_note",
  "resource": "notes:add_note",
  "historyHead": "0x2257…",
  "evaluationTime": 1798222273967,
  "recorded": false,
  "externalOutcome": "NOT_PROVEN",
  "upstreamResult": { "content": [{ "text": "synthetic reply of add_note", "type": "text" }], "isError": false },
  "upstreamContentTrust": "UNTRUSTED_DATA"
}
```

Before you grant the tool, the same call answers `"status": "DENIED"` with `"code": "NO_AUTHORITY"`, and nothing is sent to your server.

**Move the next key off the machine.** The next key is for a planned change of the owner key, which needs both keys. It does not replace a lost owner key unless recovery was enabled before. So keep a second copy of the owner key itself. [Recovery](../../../docs/OPERATOR.md#43-recovering-lost-or-stolen-owner-keys) is in the operator guide. The agent runs as you and could read the owner key too; for anything that matters keep that elsewhere as well.

### Give the client time to start the gateway

Do this on the first day. A client that stops waiting too early leaves the agent without tools, and some don't try again. Set for example two minutes:

| Client | Setting | Default (26 December 2026) |
| --- | --- | --- |
| Codex | `startup_timeout_sec = 120` under `[mcp_servers.<name>]`, in seconds | 10 seconds |
| Claude Code | the environment variable `MCP_TIMEOUT=120000`, in milliseconds | 30 seconds; a local server whose first start fails isn't tried again |

This matters most with `--record-calls`. Calculated from our trial, not tried with these clients: with the defaults Codex would lose its tools after about 900 recorded calls, Claude Code after about 3,200.

### Measure the start before you record calls

With `--record-calls` each start reads the whole history again, so it takes longer with every recorded call. In a test case with a history as long as the one you expect, and with no real tools behind it, measure the time from the start to the first answer. Repeat this as your history grows, and set your client's time limit for the start above it. Measure a new connection, `irontrellis revoke` and `irontrellis verify` too.

In our trials on busy shared Linux machines, the first answer took about 31 seconds with 10,000 records (about 3,300 calls) and 63 seconds with 22,022 (about 7,300 calls, 47 MB). At 22,022 records a client that waited 60 seconds got no tools, revoking took 61 seconds and verifying 91. Your times will differ.

**Don't wait for a warning about size:** it can come much later. [Raise your client's time limit](#give-the-client-time-to-start-the-gateway), or move to a new case before the start takes too long ([known issue 177](../../../docs/records/KNOWN-ISSUES-r4.md#long-recorded-history)).

### Moving to a new case

A new case starts quickly again, but its history knows nothing of the old one. No command moves the permissions. Finish open jobs first.

1. Stop the client, so that the gateway stops. Save and verify the old history, and write down both history IDs.
2. Make the new case with `irontrellis-mcp-gateway create`, as before.
3. On the new history, record every prohibition again, then every permission and budget, with what is left of their limits. Tool names can differ, so take them from the new case. [Moving to a new history](../../../docs/reference/operator-monitoring-incidents.md#moving-to-a-new-history) shows what to compare. Then compare `irontrellis status` of both.
4. **Switch the old case off before the client uses the new one:** `irontrellis --history <old history> epoch advance <agent> --from <n> --to <n+1>`. Until then the old gateway still forwards calls with the old permissions. Afterwards it refuses them (`SESSIONS_NOT_CURRENT`).
5. Name the new `gateway.json` in the client's configuration. Keep the old history as an archive.

### Before the first real call

Take a first snapshot and try a restore while nothing depends on the case.

1. Write down the history id, the first owner key, and the last position and hash: `irontrellis --history <case>/history.jsonl verify` and `status` show them. Keep the note elsewhere.
2. Stop the MCP client, so that the gateway ends. Take the snapshot and check it, as [Offline snapshot](#offline-snapshot) shows.
3. Copy `history.jsonl` and `history.jsonl.head` from the snapshot into a new private folder. Add your second copy of the owner key as `history.jsonl.owner-key.json`. Start no gateway there and record nothing. Then run:

   ```sh
   irontrellis --history <new-folder>/history.jsonl verify --expect-history-id 0x… --expect-owner-key 0x…
   irontrellis --history <new-folder>/history.jsonl signer test --key current
   ```

   The first must say `VERIFIED` and show the position and hash of your note. The second must say that the key is an owner key in force.
4. Remove the owner key from the new folder, or the whole folder. The snapshot stays.

A snapshot holds no keys. To run a gateway from it you also need its two session keys or new sessions, and the paths in `gateway.json` must fit the new place. A snapshot is only as new as its day: permissions taken back later are still allowed in it.

## Reach it over HTTP on this computer

An MCP client normally starts the gateway itself (above). A client that can only reach a URL needs a small program of yours around `serveGatewayHttp`. It listens on 127.0.0.1 only and is meant for trying out. Make the case with `--record-calls`: over HTTP the gateway needs its records folder. Grant a tool, and take the case out of any other client: one gateway per case.

Install `@ramex-labs/irontrellis-mcp-gateway`, `@modelcontextprotocol/client` and `jose` in one folder. `serve-http.mjs` makes a signing key for this run and one access token that lasts five minutes. In earnest your sign-in service issues the tokens, and only its public key stands here.

```js
// serve-http.mjs: node serve-http.mjs /absolute/new-folder/gateway.json
import { randomUUID } from "node:crypto";
import { SignJWT, exportJWK, generateKeyPair } from "jose";
import { loadGatewayConfig } from "@ramex-labs/irontrellis-mcp-gateway";
import { serveGatewayHttp } from "@ramex-labs/irontrellis-mcp-gateway/http";

const issuer = "https://issuer.test/", { privateKey, publicKey } = await generateKeyPair("ES256");
const served = await serveGatewayHttp({
  issuer, keys: [{ ...await exportJWK(publicKey), kid: "k1", alg: "ES256", use: "sig" }],
  isActive: () => true, // answer false to withdraw an access that was given
  bindings: [{ id: "agent-a", subject: "alice", clientId: "example-client", gateway: loadGatewayConfig(process.argv[2]).options }],
});
const now = Math.floor(Date.now() / 1000);
const token = await new SignJWT({ iss: issuer, aud: served.resourceUrl, sub: "alice", client_id: "example-client",
  irontrellis_binding: "agent-a", scope: "mcp:access", iat: now, exp: now + 300, jti: randomUUID() })
  .setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid: "k1" }).sign(privateKey);
console.log(served.resourceUrl + "\n" + token);
process.once("SIGTERM", () => served.close());
process.once("SIGINT", () => served.close());
```

```js
// call-http.mjs: node call-http.mjs <url> <token> <tool> '<arguments as JSON>'
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";

const [url, token, name, input] = process.argv.slice(2);
const client = new Client({ name: "example", version: "1" }, { versionNegotiation: { mode: { pin: "2026-07-28" } } });
await client.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { Authorization: "Bearer " + token } } }));
console.log(JSON.stringify(await client.callTool({ name, arguments: JSON.parse(input) })));
await client.close();
```

- **The client has to ask for the protocol version 2026-07-28.** One that starts with an older version gets "Unsupported protocol version"; the clients of the SDK 1.x can't be used here.
- **One tool call in 12 seconds** for each binding, and one request in 2 seconds after the first five. Refused calls count too. The next one gets HTTP 429: wait, then send it again.
- **HTTP 401** means that the token or the access has ended. `outcome_unknown` means that the call was sent on: look it up before you send it again.

## After a restart of the machine

A case with a storage directory (`--record-calls`, exactly-once jobs) is used by one gateway at a time, and a lock file there says by which. If the machine was started again while the gateway ran, the lock is still there. The gateway cannot tell whether another machine, or a copy of this one, uses the same directory, so it does not start. A case without recorded calls starts at once.

What you see: the MCP client says only that the server failed or that the connection was closed. The reason, `HOST_ALREADY_OWNED`, is on the gateway's stderr. Then:

1. Run `irontrellis-mcp-ops recover-dead-host --storage <dir>`. The directory is `storage` in `gateway.json`; `create` printed the whole command. It changes nothing. It shows what the lock records and what you have to confirm.
2. If that is true, run it again with the two options it names. It removes the lock and changes neither the history nor any right.
3. Restart the MCP client.

Where to read a gateway's stderr depends on the client:

- **Claude Desktop** writes it to `mcp-server-<name>.log`, in `~/Library/Logs/Claude` on macOS and `%APPDATA%\Claude\logs` on Windows ([its documentation](https://modelcontextprotocol.io/docs/develop/connect-local-servers)).
- **Claude Code** shows in `/mcp` that a server failed. Started with `claude --debug=mcp`, it writes a server's stderr to `~/.claude/debug/<session-id>.txt` ([its documentation](https://code.claude.com/docs/en/debug-your-config)). That page says so for a server that is connected, and does not say whether it holds for one that did not start.
- **Another client:** see its documentation.

## Move a case

The paths in `gateway.json` are absolute, and the storage directory is bound to its place. So a moved folder does not work by itself.

1. Stop the gateway and every command that uses the case. Move the whole folder; its files stay readable for you only.
2. In `gateway.json`, change the paths `historyFile`, `keyFile`, `connector.keyFile` and, with recorded calls, `storage`. Change the path in the MCP client's settings too.
3. With recorded calls, run `irontrellis-mcp-ops recover-storage --config <new gateway.json> --new`. Until then calls are refused with `GENERATION_MISMATCH`. The command adds an event to the history. Calls admitted before it are not sent again; one with an open outcome must be [settled with the provider](#recover-attempt-storage).
4. Start the gateway and make one call.

Don't use a copy that stayed at the old place.

## Renew the sessions

When the two sessions end, the gateway refuses every call (`RUNTIME_NOT_CURRENT`). On its last day, and after it, the gateway says so on stderr when it starts.

**In a case with recorded calls** (`--record-calls`), first wait until running calls have ended, then stop the MCP client. A call that is still running when `--fence` ends its session gets its answer, but its outcome is no longer recorded in the history. Stopping the client during a call can lose the outcome too. The command does not ask about this, and what it says about such calls comes too late to wait for them.

Where the owner key is, run:

```sh
irontrellis-mcp-gateway renew --config /absolute/new-folder/gateway.json --fence
```

It admits two new sessions, writes their key files beside `gateway.json` and names them in it. It gives no right and extends no grant: a grant that has ended needs a new one. The command for each that ended with the agent's session is printed. If this history was restored from a backup, keep the client stopped. Compare its head with independent records and recover the latest verified history. Check withdrawn permissions, usage and open operations against your own and the provider's records. Do not repeat calls to rebuild usage. If records disagree or are missing, stay stopped and ask for help. If nothing was restored, restart the MCP client.

- **It signs only for the sessions whose key files are in use here.** If one is missing or holds another key, nothing is signed. For a lost key file make a new case, or do this by hand where the owner key is, for each of the two agents whose file is lost:
  1. Find the agent's current epoch. `irontrellis handover <agent>` shows it at a session marked `current`. If none is, don't take it from an old session: `irontrellis export` prints the events, and the epoch is `toEpoch` in the last `CONTROL_EPOCH_ADVANCED` of this agent, or 1 if there is none. Then `irontrellis epoch advance <agent> --from <n> --to <n+1>` ends its sessions, also for whoever has the lost file.
  2. `irontrellis session admit <agent>:<m> --agent <agent> --epoch <n+1> --key key:<agent>:<m> --expires +7d --new-key <file>` makes a new session and its key file. Choose `<m>` so that this history has had neither the session id nor the key id.
  3. Name both in `gateway.json`: `session` and `keyFile` for the agent, the same two under `connector` for the gateway's own. Exactly-once jobs of the old session without a result are then closed one by one, as after `--fence`.
- **If two owners must sign,** `renew` can't collect their signatures. Stop the MCP client and take these three steps for both agents, each `irontrellis` command that signs with `--cosign-dir <folder>`.
- **`--fence`** is needed while the present sessions are in force, because an agent has one session at a time. It first ends every session of the two agents, also one that another `gateway.json` or a hook uses, so a running gateway refuses every call until the restart. After both have ended, leave it out. The refusal without it names each session and its end, and so does the notice on stderr. The agent's session decides whether calls go on: to stop a gateway, end the agent's sessions, not only the gateway's own.
- **`--confirm-waiting-jobs <n>`** is asked for when exactly-once jobs were admitted under these sessions and have no result in the history yet. The command says how many and changes nothing. Let the gateway finish them first if you can: after the renewal it does not go on with them, and you have to look at the provider and close each one with `irontrellis-mcp-ops reconcile-fenced`. With the number the command lists the jobs and renews; it counts them again right before the first signature and stops when the number is another one. Stop the MCP client first, so that no new job is admitted meanwhile.
- **In a case with recorded calls** (`--record-calls`) nothing is asked. A call under these sessions whose outcome isn't recorded, because its reply was lost for example, is named, and the renewal goes on. Look at the provider for a call of that time and content, and decide with what you find; `irontrellis why --intent <call-id>` shows the time, the action and on what. No command closes such a call: it stays in the history with its outcome unknown. A call that is still running ends that way too, so wait for it before the command.
- **A gateway with `relay` in `gateway.json`** (a host that embeds the gateway) needs one step more. The relay policy in the history names the gateway's session, and `renew` does not change that policy. The next start is then refused with `RELAY_SIGNER`. First the owner calls `setRelayPolicy` with the new `connectorSession` and the same `operatorSession`; there is no command for it. The command says so when it applies.
- **`--expires`** is as for `create`.
- **The old key files stay.** The command names the two you may delete after the restart.
- **After a handover,** when the agent of the case has ended, the case goes on with its successor: the records and the history stay. A budget for the role goes on counting. A budget that names the ended agent (`--actors`) doesn't limit the successor: declare one for the role or the successor before you grant anything. The limits of an old grant don't pass over either; give the new grant its own. Here fay took over the role `ann-calls` with the tenure `ann-calls:2`:

  ```sh
  irontrellis --history /absolute/history.jsonl session admit fay:1 --agent fay --epoch 1 --key fay:1 --expires +7d --new-key /absolute/new-folder/fay-1.key
  irontrellis --history /absolute/history.jsonl grant fay-read --to fay --actions read_note --resources desk:read_note --expires +7d
  ```

  In `gateway.json`, set `session` to `fay:1`, `keyFile` to `/absolute/new-folder/fay-1.key` and `tenure` to `ann-calls:2`. Then restart the MCP client. If the gateway's own session ends soon, the notice at that start says so; `renew` works again from here. When the gateway's own agent was ended, make a new case.

- **If it stops half-way,** the text says what was done. If the first change may be in the history, the text names the command that shows the sessions. Run `renew` again, with `--fence`.

## Environment variables for a server

A server that the gateway starts gets the standard variables of its system (HOME, PATH and the like) and nothing else. If it needs another one, for example a token, name it in `gateway.json`:

```json
"upstreams": [{ "id": "notes", "command": "/usr/bin/node", "args": ["/srv/notes.mjs"], "env": ["NOTES_TOKEN"], "envReviewed": ["NOTES_CHANNELS"] }]
```

- **Write names, never values.** The gateway reads the values from its own environment when it starts and gives them only to the server that names them. With recorded calls and exactly-once jobs the names are recorded with the call; the values are not.
- **Let waiting jobs finish before you change a server's entry, also its `env`.** An exactly-once job is admitted with the whole entry. After a change no run sends that job, and a kept reply isn't shown, until the old entry is back.
- **A variable that is missing or empty** refuses the start and is named.
- **At most 16 names** for one server, `env` and `envReviewed` together.
- **`env`** takes names whose last part is TOKEN, KEY, SECRET, PASSWORD, CREDENTIALS, ID, URL, HOST, PORT, USER, REGION, ACCOUNT, PROJECT or WORKSPACE, with a few exceptions.
- **`envReviewed`** takes other names, and the exceptions: `DOCKER_HOST`, `CONTAINER_HOST`, `KUBECONFIG`, `BROWSER` and `AWS_ENDPOINT_URL`. A variable can decide which code a program loads, or which service it works with, so look up what the server does with it before you write it there.
- **Never passed on:** names that steer how programs load, such as `NODE_OPTIONS`, `LD_PRELOAD`, `PYTHONPATH`, and proxy and certificate settings.

**Do not put a token into `args`.** The server's whole entry is recorded with recorded calls and exactly-once jobs, so the token would be in the files of the storage directory too.

**Who can read the value:** every program that runs as the same user, the agent included. If you set it in the client's settings, it is also in that file. Use a token that was made for this one server and can do no more than it needs. The gateway does not search a server's replies for the value: a server that returns it gives it to the agent.

## The description an agent reads

The agent reads what `gateway.json` approves: the gateway's own fixed sentence about each tool, the `description` in the tool's entry under `tools` or `operations` if there is one, and the tool's arguments with every text in them. `create` writes the server's description there. What the server says later never reaches the agent.

- One line, at most 1,000 characters, without control or invisible characters.
- A description steers an agent. If you copy the server's text, read it first.
- **`descriptionDigest`** is the digest of the server's own text when you approved the tool; `create` writes it. If the server later says something else, the gateway writes one line for each tool and start on stderr (`TOOL_DESCRIPTION_DIFFERS`). The agent keeps your text and calls go on. A text of your own is no difference.
- **Without the digest** nothing is reported. One line for each server and start (`TOOL_DESCRIPTION_NOT_WATCHED`) gives the digests to add.
- The arguments of a tool, with the texts inside them, are part of the approval. If the server changes them, calls are refused with `TOOL_CHANGED`: see the next section. An update of the server's MCP library can be enough: a newer library can announce the same tool's schemas in another form. Compare the new definition with the approved one before you approve it.

## When a tool of the server has changed

Before each call the gateway compares the tool with its `approval` in `gateway.json`. If the server was updated and lists the tool with other arguments, another output schema or other annotations, or no longer lists it, every call of it is refused (`TOOL_CHANGED`) and nothing is sent. A restart doesn't change that. The gateway writes one line for each tool and start on stderr: `notice` is `TOOL_CHANGED`, `upstream` and `tool` say which tool, `changes` names the parts that differ, never their content. A server started without a fixed version, such as `npx -y some-server`, can change by itself.

**What you copy below is a new approval.** The agent reads the tool's new texts, and what the tool does may have changed too. Read the definition first, as you did when you made the case. If you don't know why the server changed, find out before you go on. To keep the old approval, go back to the server's older version instead.

1. Make a scratch case with the server's entry from `gateway.json`, the same `command` and `args` and, if it has them, one `--env` or `--env-reviewed` for each name:

   ```sh
   irontrellis-mcp-gateway create /absolute/scratch-folder --server notes -- /usr/bin/node /srv/notes.mjs
   ```

2. Read what it prints about the tool, and compare the tool's `approval` in the scratch folder's `gateway.json` with the one in your case. If the tool is among those left out, or isn't there, the gateway can't serve it any more: take its entry out of your `gateway.json`, or go back to the older version.
3. If you approve it, copy that one `approval`, whole, over the one in the same tool's entry of your `gateway.json`. Copy `description` and `descriptionDigest` too if you want the new description. Leave everything else as it is: the history, the keys, the sessions and the grants stay, and a grant of the tool allows it in its new form.
   With exactly-once jobs, copy it only into jobs that were never started. A job is recorded with its approval: under another one no run sends it, and a kept reply isn't shown (`OUTCOME_UNKNOWN`). The client is then told only that the approval changed; you get a line on stderr, `TOOL_APPROVAL_CHANGED`. With the old `approval` back in that job, and a restart, the reply is shown again, whatever the server lists now.
4. Delete the scratch folder. It holds keys of its own, which open nothing here.
5. Restart the MCP client.

**A list that is too long.** The gateway reads at most 64 tools of a server, on one page. If an update brings more, every call of every tool of that server is refused (`CATALOG_LIMIT`), and one line for each server and start says so. Taking tools out of `gateway.json` doesn't help, because the limit is on the server's own list. Make the server offer fewer tools with its own settings, or go back to its older version, then restart the MCP client.

## Inspect a case

```sh
irontrellis-mcp-ops inspect --config /private/case/gateway.json
```

Reports case totals and diagnostic status. It does not report the outcome of an individual job. A case made by `create` without `--record-calls` keeps no call records and has no storage directory, so `inspect` and `snapshot` refuse it: check its history with `irontrellis --history <file> verify`, and back it up while the gateway is stopped by copying the history, `gateway.json` and the files beside the history except the key files. Keep those apart ([Backups](../../../docs/OPERATOR.md#2-backups)). Key files have `owner-key` or `owner-next-key` in the name or end in `.key`; a folder ending in `.sessions` holds more of them.

| Fields | What they report |
| --- | --- |
| `eventCount`, `maxEvents`, `mode`, `declaredJobs`, `canDeclareJob`, `capacity` | Events and capacity: mode `OPEN` or `CONTROL_ONLY` (a format-2 history at a reserve threshold reports `RESERVED`, and at an absolute limit `FULL`), declared jobs, reserved lifecycle slots |
| `observedHeadHash`, `chain`, `pinnedHeadStatus`, `rollback` | The observed head hash, the chain and pinned-head status. `rollback` is always `false` in a report: when the file is behind its pin, `inspect` gives no report and refuses with `ROLLBACK_DETECTED`. With `UNPINNED` there was no pin to compare |
| `recordFiles`, `recordBytes`, `leasePresent` | Record files and bytes in `storage`, and whether a lease is present |
| `stoppingFiles` | Filenames matching local STOPPING entries in the supplied storage directory |
| `duties` | The case's attempt duties, counted by their current view |
| `warnings` | `CAPACITY_CONTROL_ONLY`, `REMOTE_WITNESS_NOT_CHECKED`, `LOCAL_STOPPING_FILES_PRESENT` |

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

**When the call may already have been sent.** The command can't tell a call that was never sent from one whose attempt file was lost. Without an option it never permits a send or closes an open job. It changes nothing and says why. That holds for a job that only waited, too. Look at the provider for the operation id and the business key that the command prints. Allow for its delay: a call can appear there late. It can also still be running at another gateway of this history. Leave the gateway running while you look. It remembers what it sent, and a restart forgets that.

- **The call is there:** don't send it again. Never run this operation again, also not after a restart, and tell whoever controls the client that runs it. Its outcome stays unknown here. After a restart the gateway no longer knows that it sent the job. If nothing of the sending is left but the kept request, a gateway with live anchoring sends the job a second time when it is run again. If the relay is on and `relay-queue` offers `cancel` for the job, run `irontrellis-mcp-ops relay-cancel`: from then on no gateway on this history sends it, also not after a restart. Without the relay, no command stops this one job alone.
- **The call isn't there, and the work is still wanted:** add `--allow-possible-second-send`. This permits one more send within 15 minutes, if the access still allows it. The permit fits only the history as it was when you gave it. If another job writes to that history first, the run asks you again, and that can happen more than once. So let the other jobs of this history rest until the run is done.
- **The call isn't there, and the job's access has lapsed:** stop the gateway, look at the provider once more, and add `--provider-shows-no-call`. This closes the job as not sent: the command, a later run and `irontrellis_status` answer `NOT_DISPATCHED_AUTHORITY_LAPSED`, and a run sends nothing. If the command answers `KEY_UNAVAILABLE`, the job's session is still current and its key file is there. Move that file (`keyFile` in `gateway.json`) to another private folder on the same disk, run the command again, and put the file back before you start the gateway.

**When the history already records what came of the call** (its reply, an effect or an outcome), there is nothing left to permit or to close. The command refuses with `DISPATCH_STARTED`, with either option, also when every file of the sending is lost. No run sends that job again. Look at it with `irontrellis_status`: it answers `RECONCILIATION_ONLY` with the reason `RECORDED_EVIDENCE`.

The operator's record keeps the option, the operation id and the time. A line is written before the permit or the closure. If it can't be written, no permit is given and the job is not closed. A second line gives the result; if that one fails, the answer says `operatorRecord: NOT_WRITTEN`, and what was done stands. A first line without a second doesn't show that the job was closed; the history does. The signed history can't say that a closure rests on your statement. If the relay is on, its list keeps a job that you closed this way until an operator runs `irontrellis-mcp-ops relay-cancel`. A repeated run of that job sends nothing.

Core execution without the host's `recordVisibleStop` hook does not write a session-signed lapse closure; it leaves the
admission open. Replay of an imported signed history checks the history's validity but cannot inspect this host's
attempt files or establish whether a provider performed an effect. If current accounting or authority identity cannot
be established, the gateway records a distinct AMBIGUOUS local stop without a lapse list, refuses dispatch and leaves the
admission open. Run the same `reconcile-fenced` command to recheck the current head. A verifiable lapse follows the
normal closure path; an established allow writes a local, single-use permit and clears this ambiguous stop without dispatching; a still-indeterminate or
non-allowing check retains it. If the call may already have been sent, the permit and the closure each need the option named above. The permit expires after 15 minutes and binds the admission, checked history head and storage generation.
The next owner permit creation or renewal, under the history writer lock, removes orphaned owner-private single-link regular files named `.recovery-permit-<UUIDv4>.tmp` left by an interrupted renewal, including incomplete files. Symlinks, hard links, non-private or foreign-owner files and other names are left for operator review; the storage directory is synced after removals.
A gateway, with or without live anchoring, may resume only that admission after rechecking the permit and its ordinary authority and attempt guards.
The attempt file is made durable before the permit is consumed. Once an attempt exists, including after an interruption before permit consumption, the outcome is uncertain and the gateway does not automatically retry. Review the attempt and external outcome; `reconcile-fenced` refuses to assert no dispatch when an attempt exists. Missing, stale, expired, changed-generation, used or unreadable permits do not authorize resumption. Without a usable permit the answer is `OUTCOME_UNKNOWN` with the reason `RECOVERY_PERMIT_REQUIRED` or `RECOVERY_PERMIT_INVALID` and `mayHaveCommitted: true`: this call sent nothing, and an earlier one may have been sent.
Expiry is calculated using the operations host clock and checked using the gateway clock; keep them consistent. A permit whose time lies ahead of the gateway's clock doesn't count yet. While a gateway runs, it doesn't send a job again that it has sent itself, even when the job's files are gone. Then it takes only a permit that you gave after that send. If a run still answers `RECOVERY_PERMIT_INVALID` right after you gave a permit, look at the provider first, to see whether the job was carried out. If it wasn't, set both clocks right and run the command again with `--allow-possible-second-send`. Restart the gateway only when the provider shows that the job was not carried out: a restart forgets every send. With live anchoring, a job of whose sending nothing is left but the kept request is then sent without a permit. If the kept request is gone too, the gateway sends nothing. Two more cases need the same look at the provider before you restart the gateway or run the job. An unused permit from before the send can still lie in the folder, because the gateway doesn't remove one that it didn't need: a restarted gateway can send with it until its 15 minutes are over. Or an older copy of the history was put back, from before the job was admitted, and no file of the sending is left: the gateway then takes the job for a new one and sends it. A `relay-cancel` stands in the history too, so it holds only as long as no copy from before it is put back. If the gateway's clock was far ahead when it sent the job and has been set right since, the gateway refuses every new permit until its clock has passed that time. Wait until then and look at the provider. Give a new permit only if the provider shows that the job was not carried out; with any doubt, give none. A restart helps sooner, but only under the same condition, because it forgets every send. Any history append changes the bound head and requires another check. With `--allow-possible-second-send` the command puts a new permit with the present time in the place of an unused one, also when that one hasn't expired, if its admission and storage generation still match and all current checks allow it. Without the option it changes no permit. Once a permit was used, the command gives no second one, with either option: the job's outcome stays unknown here. If the provider doesn't have the work and it is still wanted, start it as a new operation with a new business key. An unreadable permit requires review of the attempt and external outcome.
The operator may retry the admitted operation after an allow clears the marker. A current
session cannot be owner-closed unless the host's credential-absence and lapse-or-denial checks make it eligible.

When an attempt file exists, the action may have reached the provider and cannot be closed as not dispatched. For an exactly-once job, call `irontrellis_status` with its original name from a session with inspection permission. If inspection is refused or the result is unclear, check with the provider before taking further action. For a per-call tool, check directly with the provider. Repeating a per-call request starts a new call. The gateway has no command that records a provider observation as an outcome.

The result reports `externalOutcome: NOT_PROVEN`: the closure describes this host's observation and does not establish
what a provider did. `markerCleanup: PENDING` means retain the record and investigate; `WRITTEN_PENDING` means a closure
was recorded but settlement still needs attention. Re-running after settlement checks the existing closure and its marker
without creating another closure. `WRITE_UNCONFIRMED` means the append may have reached storage; retain the stop and
inspect the history before retrying. This command does not recover an unavailable signer for a still-current session.

## Remote witnesses

`inspect`, `snapshot` and `verify` are offline tools: they never ask the history's remote witnesses ([docs/WITNESS.md](../../../docs/WITNESS.md) in the repository), so they never establish that the history is the latest copy the owner vouched for. For that, run `irontrellis --history <file> verify`. Evidence the store already holds still refuses `inspect` and `snapshot`: a witness head kept in `<history>.witness.json` that the history file no longer holds or a recorded split view makes them fail with `ROLLBACK_DETECTED` / `WITNESS_SPLIT_VIEW`. `verify` reads the copied history without the witness side file, so it does not check that evidence.

When the witness policy sets `requireOnOpen` (readers must confirm with the witnesses first), they do not wait for that check; instead they read the history without its witness session and say so:

| Command | What it reports |
| --- | --- |
| `inspect` | The warning `REMOTE_WITNESS_NOT_CHECKED`: the counts describe the file on disk, which the witnesses have not confirmed in this run |
| `snapshot` | `remoteWitnessCheck`: `"NOT_REQUIRED"` (no `requireOnOpen` policy: the history was read through its normal witness guards) or `"SKIPPED"` (a `requireOnOpen` policy whose witness check was not waited for); and always `currentnessEstablished: false` |
| `verify` (of a snapshot) | Always `currentnessEstablished: false`: it checks the copy's integrity (checksums, chain, copied pin, and [the call records against the history](#offline-snapshot)), never that it is current |

To establish currentness, run `irontrellis verify` on the live history (it asks the witnesses) or `irontrellis witness status`.

On a busy machine, a short `cacheMs` can let a witness answer expire while the gateway is checking a job. The gateway may refuse the call with `ACCESS_NOT_CURRENT` or report `OUTCOME_UNKNOWN` if it cannot verify what happened. Before running an exactly-once job again, call `irontrellis_status` with the original job name. If the result is unclear or unavailable, check with the provider. For per-call tools, check directly with the provider. Reduce the load first. If answers still expire, measure the time from witness verification to the last required read under normal peak load. Choose the shortest window that covers that interval within your policy limits. The default is 60 seconds. Even at zero, the same process can reuse a verified answer for one second. A witness can tell from the times of the gateway's questions when calls run and when a report arrives; it does not receive their content. A longer window also lets readers rely on older owner-sealed answers, which can delay detection of a restored history.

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

## Keeping the history in memory for its checks

Before each decision the gateway reads the whole history file again and checks that nothing in it has changed. It does this by hashing every byte, once for a permission check and twice for a recorded call. With a setting, which is off by default, it compares every byte with a private copy in memory instead. The first check that can use the copy still hashes, and fills the copy while it does so; later checks compare. Records added since the last check are read and verified as always. The gateway still reads the whole file each time and finds the same changes; the comparison is faster than the hash. Either way, a check describes the records it covered at the moment it ran, so every program that writes the history must take its writer lock, as IronTrellis does.

Set `IRONTRELLIS_KEPT_HISTORY_MIB` in the gateway's environment to the memory it may use for this, in MiB: a whole number up to 16384, without a sign or leading zero. Anything else, or no setting, turns keeping off. Set it before the process starts and leave it unchanged. If a program loads Core more than once, all copies share the first limit that was put in force.

Time in milliseconds:

| Processor | Records at the start | One check, hashing | One check, comparing | Whole recorded call, hashing | Whole recorded call, comparing |
| --- | --- | --- | --- | --- | --- |
| AMD EPYC 7R43, with SHA instructions | 10,000 (12 MiB) | 12.5 (10.6–13.8) | 4.7 (4.6–5.7) | 82 (79–90) | 67 (61–73) |
| AMD EPYC 7R43, with SHA instructions | 100,000 (99 MiB) | 92 (91–94) | 28 (27–30) | 243 (235–245) | 108 (107–117) |
| AMD EPYC 7R43, with SHA instructions | 300,000 (296 MiB) | 242 (233–268) | 77 (70–77) | 531 (510–597) | 207 (191–210) |
| Intel Xeon Platinum 8273CL, without SHA instructions | 100,000 (99 MiB) | 265 (256–273) | 38 (33–38) | 585 (565–609) | 134 (116–141) |

Each figure is the median of three rounds in alternating order, with the lowest and highest round. A recorded call makes two checks, and the check columns give one of them. Measured on December 23, 2026, with a development build and Node 24.22.3 on rented Linux machines, with the setting at 1024 when comparing. The hashing figures come from the version just before this setting was added. The histories grow a little while they are measured. On the Xeon only this one size was measured. Compare the columns within a row, not one row with another: the rented machine itself was faster at some hours than at others. With 10,000 records, the same build took 67 ms for a recorded call when comparing in this table, and 40 ms four hours later.

One check is about three times as fast on the processor with SHA instructions and about seven times as fast on the one without. A whole recorded call gains less, because it also signs, writes and waits for the disk, and it gains least with a short history.

**What it costs.** The gateway needs roughly one extra MiB for every MiB of history it keeps. At 300,000 records on the EPYC machine, median memory use during recorded calls was 1,733 MiB with the copy and 1,424 MiB on the earlier hashing build. Across all calls in those rounds, memory use peaked at 2,109 MiB with the copy and 2,046 MiB on the earlier build. Allow room above the peak you measure with your own workload when setting the service's memory limit. The copy lies outside the JavaScript heap, so `--max-old-space-size` does not cover it. Count it when you set a service's memory limit. The setting limits the kept copies and what goes with them, not the memory of the whole process. Memory that a copy no longer needs is cleared, kept for the next one, and may stay with the process until it ends, also after the gateway has gone back to hashing. Each loaded copy of Core also has one working buffer of up to 1 MiB. It can still hold bytes of a history that was closed, and is cleared when that copy of Core closes the last history it keeps.

**Choosing the figure.** Take the size of the history in MiB, rounded up. Add 3, and one more for every full 1,000 MiB, then leave room for growth: a history of 296 MiB is safe with 299, one of 1,024 MiB with 1,028, if no other history uses the memory. The highest value is 16384; a higher one turns keeping off, so a history that would need more is always hashed. One process has one limit for all its histories. When a history no longer fits, the gateway goes back to hashing it. It stays correct and becomes slower, and nothing is refused.

A history under 1 MiB is always hashed. So is one that is opened together with a session's owner, and one that is read in a worker thread. A program that embeds Core can ask with `historyCheckOf(handle)` from `@ramex-labs/irontrellis/adapter`: it says which way the last check took and, if it hashed, why. It does not say that the check succeeded.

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

A format-2 history has no event limit unless its genesis carries `capacity.maxEvents` (`irontrellis init --max-events`, or `maxEvents` in `createLocalAttemptOwner`). A declared `maxStateRecords` can also limit non-control writes. The hard ceilings are 1,048,576 state records and 1 GiB, which `RESERVED` and `FULL` report. Each declared job reserves one slot per lifecycle record type (12 with the declaration), so `canDeclareJob` turns false before the file is physically full.

In `CONTROL_ONLY` mode, new jobs and recorded per-call operations are refused with `CAPACITY_CONTROL_ONLY`. These continue:

- reconciliation of admitted jobs, `irontrellis_status` and `irontrellis_why`;
- per-call forwards without `recordCalls`;
- every control write (revocation, termination, unappointment, epoch advance).

Legacy and format-1 histories are read only in this release; the gateway serves one only when `gateway.json` opts in by hand (`enforceFromReadOnlyHistory`). There is no pruning or automatic migration; `irontrellis migrate` creates a format-2 successor.

## Revoke

```sh
irontrellis-mcp-ops revoke --config /private/case/gateway.json --authority write
```

Writes one `AUTHORITY_REVOKED` control event signed with the owner key next to the history (`<history>.owner-key.json`; without it the revocation fails with `KEY_UNAVAILABLE`, never silently). Repeating it answers `ALREADY_REVOKED` and writes nothing; an unknown id answers `UNKNOWN_AUTHORITY`. If the owner key is held by an asynchronous signer (ssh-agent, a command or a KMS) that signs the revocation but then fails to attest the new head (a declined touch, a timeout), the revocation is recorded and the answer is `WRITTEN_UNATTESTED` with exit code 4, as with the `irontrellis` command. Run `irontrellis repin` once the signer works; until then `ALREADY_REVOKED` names this step too. Until the head is attested, a copy cut back to the last attested head still verifies (Security §3).

A running gateway sees the revocation on its next call in both modes: a job (or per-call tool) that has not run yet answers `DENIED`. An exactly-once job that already ran is not re-authorized: repeating it answers `RECONCILIATION_ONLY` with the reply retained from the original run, because reconciliation reports what already happened and sends nothing. Revocation cannot recall a request already sent to an upstream; see [RECOVERY.md](RECOVERY.md).

**What the owner key covers.** `revoke` is an owner write: the owner key signs the event and attests the new head, and when witnesses are bound, the command tries to submit that head to them before it exits (an unreachable witness is not an error; evidence of a rollback or a split view is). Under a `requireOnOpen` policy it first confirms the history with the witnesses, and refuses (`WITNESS_UNAVAILABLE`) when too few of them answer. What the gateway itself records (job declarations and admissions, outcomes, refusals, effects and receipts) is signed with runtime session keys instead. Those records stay unattested and unwitnessed until the next owner write; between owner writes, `irontrellis repin` attests the current head and `irontrellis witness sync` brings the witnesses up to it.

**To allow the tool again,** grant it under a new name. A revoked name can't be used again: the grant is refused with `TRANSITION_REJECTED`. For a tool of a case that `create` made:

```sh
irontrellis --history /absolute/new-folder/history.jsonl grant add_note_2 --to worker --actions add_note --resources notes:add_note --expires +7d
```

To stop and fence an agent or a gateway that misbehaves, follow [the operator guide's steps](../../../docs/OPERATOR.md#when-an-admitted-session-or-agent-misbehaves).

## Recover a stopped host

Normal shutdown (stdin end, SIGTERM; on Linux and macOS also SIGINT and SIGHUP) releases the lease. A hard crash leaves it in place, and the next start takes it over when it can prove that process has ended ([One host per case](#one-host-per-case)). When a start still refuses with `HOST_ALREADY_OWNED`, confirm the former process has stopped, then:

```sh
irontrellis-mcp-ops recover-dead-host --config /private/case/gateway.json
```

```mermaid
flowchart TD
    A["recover-dead-host reads the lease"] --> H{"Written by a process<br/>on this machine?"}
    H -->|No| N1["HOST_RECOVERY_UNVERIFIED"]
    H -->|Yes| B{"In this boot of<br/>the machine?"}
    B -->|"No, an earlier one"| S["Shown, and removed only with<br/>--confirm-all-stopped"]
    B -->|Yes| P{"Does that process id<br/>still exist?"}
    P -->|Yes| N2["HOST_STILL_RUNNING"]
    P -->|Cannot tell| N1
    P -->|No| F{"Still the same lease file?"}
    F -->|No| N1
    F -->|Yes| OK["Lease removed: DEAD_HOST_LEASE_REMOVED"]
    OK --> R["Restart the gateway with the same configuration"]
```

Only a lease from this machine whose recorded process id provably no longer exists is removed, and only when it was written in this place (machine, boot and namespaces, as a start checks). The one exception is [a lease from before a restart](#after-the-machine-was-started-again). A live process, a different hostname, another place or an older lease format (`HOST_RECOVERY_UNVERIFIED` with `PLACE_UNPROVEN`, whose next step says how to clear it), a replaced file or a symbolic link is refused. It never kills a process or changes the history. Restart the gateway with the same configuration: admitted jobs resume as reconciliation, and uncertain outcomes are not sent again.

### After the machine was started again

On Linux, a gateway that was running when the machine went down leaves its lease in place, and the lease names an earlier boot. The recorded process is then gone, unless this machine is a copy of another one or both were made from the same image: such machines can have the same machine id, and the gateway may still be running on the other one. A start cannot tell the two apart, so it refuses and never removes such a lease.

1. Run `irontrellis-mcp-ops recover-dead-host --config /private/case/gateway.json`. It removes nothing. It shows the recorded process, when it started and when this machine was last started, and prints a short value for step 4.
2. If this machine is a copy of another, or both were made from the same image, stop here: find out on the other machine whether that gateway runs.
3. Stop every gateway, every `irontrellis-mcp-ops` command and every maintenance tool that uses this storage directory, on this machine and on any other that can reach it (a network drive, a shared folder of a virtual machine).
4. Run the same command with `--confirm-all-stopped --lock <value>`, with the value from step 1. It prints `EARLIER_BOOT_LEASE_REMOVED` with the process, the two times and the statement you confirmed.
5. Start the gateway again.

Without the value, the command only shows the lease again. A value that does not belong to the lease that is there now is refused (`LEASE_CHANGED`), so a confirmation is always about the lease you have seen. The flag settles the boot and nothing else. When the lease names another machine, container, namespace, host name or account, when a boot id is missing on either side, or when the recorded process started after this machine did, the command refuses with `PLACE_UNPROVEN` with the flag too. It removes the file under the same guard as a takeover and puts it back when a gateway has written another one meanwhile (`LEASE_CHANGED`).

A `gateway-host.lock.json.ended-…` file or `gateway-host.lock.json.guard` from before the restart is another case than the lease itself. It stays when the machine went down, or the command was ended, while a lease was being removed. A start and this command then refuse with `HOST_ALREADY_OWNED` and name that file (`leftover`) before they look at the lease, and `--confirm-all-stopped` doesn't cover it. Do step 3, then what the refusal's next step says about that file, and begin again with step 1.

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

Without `--confirm-all-stopped`, `recover-dead-host` never removes an empty lease file: it refuses with `HOST_RECOVERY_UNVERIFIED`, reason `LEASE_UNFINISHED`. The flag permits only this removal and that of [a lease from before a restart](#after-the-machine-was-started-again). Any other lease file that holds a record is judged as above, with or without it. Before it removes the file, the command checks, on the file it opened, that the file is still empty, private and the one at the name, and on Linux and macOS that it belongs to this account. After removing it, it checks that the name is gone. It never changes the history.

On Windows it removes the file only on a local drive (a drive letter) that is a fixed NTFS drive, in a folder on that drive's own volume, and only when it can open the file for its own exclusive use. Windows refuses that open while any other program has the file open.

What `recover-dead-host` can answer for a lease file it cannot read, and what to do. Every refusal here removed nothing, except `HOST_RECOVERY_INCOMPLETE`:

| Answer | What it means | What to do |
| --- | --- | --- |
| `EARLIER_BOOT_LEASE_REMOVED` | The lease from before this machine was last started was removed | Start the gateway |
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

**The files `<history>.attempt-storage-<hash>.json` are not copied either.** They tie the storage directory to its place on this disk, so they would not be true for a restored copy. A restored copy may need [storage recovery](#recover-attempt-storage). Check the refusal reason first.

A history, pin, anchor log or witness side file that changes during the copy is refused (`HISTORY_CHANGED_DURING_SNAPSHOT`). So is a history whose copied bytes do not have the length and SHA-256 of the history the snapshot replayed, even when they would replay to the same head. That check comes after the snapshot directory is created and before the history is listed in its manifest: the directory is left without a trailer, and `verify` refuses it. Delete it and take the snapshot again.

Every refusal comes before the snapshot directory is created:
- **A case with packed records needs `--config`.** Its storage binding names the slot that verify checks the segments against (`SNAPSHOT_UNSUPPORTED` reason `CONFIGURATION_REQUIRED`).
- **An interrupted pack** refuses (`PACK_RECOVERY_NEEDED`): a pending index, a temporary file, or a segment without its index. Run `irontrellis-mcp-ops pack --config <gateway.json>`, then take the snapshot again. If `pack` answers with `held`, a record file of a call in that segment is missing or changed: nothing new is packed until you follow the `nextStep` it gives.
- **Too many orphan entries** refuses (`RECORD_CAPACITY` reason `LIVE_ORPHANS`): more than 4,096 entries that belong to no admitted call. The message names the first ones to review.
- **An unsafe entry** refuses (`PRIVATE_FILE_INVALID`): a symbolic link, a file or directory that is not owner-only, or a file with more than one hard link.

**How files are opened (the `walk` field of the output):**
- **On Linux (`linux-proc-fd`)**, every file is opened relative to its parent directory, which is held open by the snapshot, so a directory swapped meanwhile is never followed.
- **On macOS (`macos-private-ancestry`)**, every directory from `/` down to the case, to the history, to `gateway.json` and to the snapshot's parent must be owned by you or by root, writable by no one else, not sticky, and not a link. Otherwise `snapshot` refuses and names the directory.
  - Each file is checked against its name after it is opened and again after it is copied.
  - One residual remains: a process running as the same user could swap a directory and put it back between two checks. Stop such processes while the snapshot runs.

`verify` reads the manifest line by line and requires each line to be in its exact canonical form. It checks every directory and checksum, refuses unlisted files and directories (an empty one included), links and hard-linked files, and replays the history against its copied pin (`pinnedHeadStatus`) and reports whether the anchor log, the witness side file and the configuration are present. It checks packed records against the snapshot's own history and the slot its `gateway.json` binds: each segment against its index, each receipt against its pair, and each packed call against the history. A loose record of a packed call must be the same as the packed one. A snapshot written by an earlier release (`snapshot.json`, format /1) is still verified. It does not establish that the snapshot is current (`currentnessEstablished: false`, see [Remote witnesses](#remote-witnesses) above). There is deliberately no restore command: replacing a live case with an older copy loses revocations and consumed admissions, and the live pinned head then reports `ROLLBACK_DETECTED` on open.

**What `verify` compares with the signed history.** The manifest carries no signature: someone who changes a file can write a manifest that fits it. So `verify` also compares the loose call records with the history. It compares the kept terms of a call (its arguments are part of them), the identity both records carry, the kept reply, and with live anchoring the kept request. A difference is refused with `SNAPSHOT_MISMATCH` and the `path` of the file. The comparison is made on the parsed JSON value, so another spelling of the same value is no difference. If a fresh snapshot gives the same mismatch, keep the live records and history for investigation.

What `verify` can't compare, it counts. A missing reply digest alone need not fail verification. A reply with an inconsistent identity or a wrong link to an available attempt still fails. The field `records` holds the counts, most of them with example paths, at most 16 each. The counts can exceed the lists: `notShown` says by how many. Absence from a list does not establish that a file passed.

If `missing`, `unreadable` or `notCompared` is above 0, the result has a `note` that says so. Read it before you rely on the status: a changed reply under another file name is only counted, and its own name is then in `missing`. A case with live anchoring usually has the note, because its wait records have no digest in the history.

| Field | Meaning |
| --- | --- |
| `compared` | Attempts (terms and arguments), replies and requests that agree with the history |
| `missing` | Files that are not in the snapshot, loose or packed, although the history records the reply of their call |
| `unreadable` | Files that aren't whole, of calls without a recorded reply. A crash can leave one |
| `notCompared` | Call records without a digest in the history: a reply that came back and was never recorded; stop, permit and barrier records; records of a call the history didn't admit |
| `callsWithoutRecord` | Admitted calls, still open, that have no attempt here: they weren't sent yet, or their files are missing |
| `otherFiles` | Files that belong to no call, such as the storage generation |

Two gateways can share a history and keep their records apart. The snapshot of one then counts the calls of the other as missing.

If you receive a snapshot from someone else, trust only the kinds of record counted in `compared`, and only if `notCompared`, `unreadable` and `missing` count 0. Otherwise check the record you rely on against the history yourself. The files counted in `notCompared`, `unreadable` and `otherFiles`, `gateway.json` and the witness side file say no more than the person who gave you the snapshot. `verify` shows no history id and takes no published id or key. To learn whose history it is, run this with the id and the first owner key that the owner published:

```sh
irontrellis verify --history /private/snapshot-01/history.jsonl --expect-history-id 0x… --expect-owner-key 0x…
```

### Check a recorded gateway call

Use the matching attempt and report from the same operation. Parse the JSON and hash each value in the [Core canonical encoding](../../../docs/spec/SPEC-IRONTRELLIS-CORE-v2-EFFECTIVE-r5.2.md#31-canonical-text). Sort object names by UTF-8 bytes, keep array order and omit formatting whitespace. A line feed in a string may appear as `\n` on disk. The canonical spelling is `\u000a`. A checksum of the file bytes can therefore differ.

1. Compare the declaration’s `termsCommitment` with the digest of the complete `terms` value in the attempt. This includes `arguments`, the version, upstream, tool, approval, action and resource, plus the business key for a job. Use the saved values. Hashing the arguments alone or recreating the terms from today’s configuration will not verify the commitment. Use SHA-256 for an `irontrellis` domain and Keccak-256 for a legacy Continuity domain. The standalone `commitTerms` helper always uses Keccak-256.
2. Compare the report’s `attemptDigest` with SHA-256 of the entire canonical attempt, including its version, identity and terms. Check that both identities match the admitted submission.
3. For a `REMOTE_SERVICE_REPORTED` acknowledgment, compare `result.reportDigest.value` with SHA-256 of the entire canonical `irontrellis-mcp-response/1` report, including `version`, `attemptDigest`, `identity` and `result`. Compare as `0x` followed by lowercase hexadecimal digits. The gateway’s `responseDigest` uses this same value. A separate `detailDigest` can cover just the retained result.

A match ties the saved data to the corresponding record. It does not establish that the provider performed the requested work. Without the retained data, a digest alone cannot reconstruct the arguments or reply.

## Limits and logs

| What | Limit |
| --- | --- |
| Exactly-once jobs | One active call per gateway, at most 8 upstreams and 32 jobs |
| Per-call tools | At most 64 tools and 8 upstreams; concurrent calls allowed unless `recordCalls` |
| Records | Each record file at most 128 KiB; a recorded call (`recordCalls`) adds two, and nothing prunes them. A snapshot holds at most 8 + 18(A + 1) + 2 + 1,031·H + 4,096 entries, where H is the history's admissions and A the packed allowance (`SNAPSHOT_TOO_LARGE` above it, before anything is written); `snapshot` and `pack` refuse more than 4,096 orphan entries (`RECORD_CAPACITY` reason `LIVE_ORPHANS`); `inspect` sets no limit on the number of files (`limits.recordEntries` is `null`), and refuses a call's folder under `barriers/` that holds more than 1,024 entries (`RECORD_CAPACITY`) |
| Upstream replies | Retained up to 16 KiB, one text at most 4,096 bytes, whole numbers only. For any other reply the client gets no content but the reason `RESPONSE_LIMIT` (over 16 KiB in all, with each text within 4,096 bytes) or `UNSUPPORTED_RESULT`, and the answer says not to repeat the call or to check with the provider first, because the tool may already have done the work |
| Upstream output | stdout bounded to 64 KiB per frame, 128 KiB buffered, and two rate bounds per upstream server, counted across restarts of its process; stderr is discarded. The send-admission quota: each request takes the slot for its reply before it is sent (1,024 slots in any 60 seconds, unsolicited frames included), so a call over it is refused before anything is recorded or sent (`UPSTREAM_RATE_LIMIT`, with `retryAfterSeconds`). The raw arrival cap: at most 1,024 frames received from the server in any 60 seconds, each counted when it arrives (a delayed reply counts when it comes); past it the connection closes, and a call in flight is `OUTCOME_UNKNOWN` with reason `UPSTREAM_RATE_LIMIT`. A connection that closes or fails is dropped, and the next call to that server starts it again and checks the approved tool definition first |
| Client input on stdio | 16 KiB per frame and at most 1,024 messages in any 60 seconds; an oversized or invalid frame, a message past that rate, or five seconds without another chunk while a frame is unfinished ends the process (`INPUT_REFUSED` or `FRAME_TIMEOUT`) |
| Histories read by `inspect` and `snapshot` | Up to the core store's own limit (1 GiB for formats 2 and 1, 64 MiB legacy), the size the gateway can write; a larger file is refused with `PRIVATE_FILE_TOO_LARGE` and a `detail` naming its size and the limit |

Keep the gateway's standard error apart from the MCP stream. At a start it may hold a warning about an older history (`enforceFromReadOnlyHistory`; the line names the history file) or about the heap. Otherwise the gateway prints only bounded codes there (`GATEWAY_CONFIGURATION_UNAVAILABLE`, `GATEWAY_TRANSPORT_ERROR`, `INPUT_REFUSED`, `FRAME_TIMEOUT`) and JSON lines with a `notice`. One comes when a call is refused because access isn't current (`ACCESS_NOT_CURRENT`): `source` and `stage` say where the check failed, and `inner` gives a known code or `UNLISTED`, then with a broad `class`. The line is for the operator. The client's answer doesn't change. A line with `notice` set to `SERVER_ENTRY_CHANGED` comes once for a job that was admitted with another entry of its server: `changes` names the variables and fields that differ, never a value, and `nextStep` says what to do. The client is told only that the entry changed. `TOOL_APPROVAL_CHANGED` is the same for a job whose tool has another `approval` now. For a job admitted without live anchoring whose attempt file isn't there, only added variable names can be found. `UPSTREAM_NOT_CONNECTED` names a server that could not be reached and a `cause`; it comes again only after a connection or for another cause. `SESSIONS_END_SOON` and `SESSIONS_ENDED` come at a start, and `SESSIONS_NOT_CURRENT` once, after a call was refused for that ([Renew the sessions](#renew-the-sessions)). `TOOL_DESCRIPTION_DIFFERS` and `TOOL_DESCRIPTION_NOT_WATCHED` are explained [above](#the-description-an-agent-reads). A line with `notice` set to `UPSTREAM_MAY_STILL_RUN` comes when the program that `command` names has ended and a program it started still holds its output half a second later. `upstream` names the server; no argument is printed. The gateway does not stop that program: look for it and stop it yourself. The gateway's own stop goes on and gives the storage directory back. `create` writes the same line. `UPSTREAM_NOT_ANSWERING` means the list request failed. The tool call was not sent. Read `detail` to see whether the server ended, returned an error, or timed out. On timeout the gateway ends the server and starts it afresh at the next call, but not when an earlier call may have kept it busy or may still be at work there. A call that ran past `timeoutMs` is given up, and by the protocol a server normally sends no answer to it after that, so the gateway can't know when that work is over. From then on it doesn't end or restart this server by itself. If the server then stops answering, every call is refused, nothing is sent, and this line comes at most once a minute, with the program's `pid`. Look first at what the earlier call did, then end that program yourself (`kill <pid>`, or the Task Manager on Windows); the next call starts it afresh. With a starter such as `npx` or `sh -c`, `pid` is the starter's, and the server itself is its child: end both. If the starter has already ended, the line has no `pid`: look for the program that it started. `UPSTREAM_CALLS_UNANSWERED` comes once for a connection with more than 1,024 unanswered calls: from then on the gateway never ends that server for a timeout. `UPSTREAM_REPORT_NOT_RECORDED` names a job whose reply is kept while the measurement or receipt in it is not in the history. On Windows there is no `UPSTREAM_MAY_STILL_RUN` line yet, and the gateway or `create` can wait until that program ends.

At shutdown an exactly-once gateway tries to pack the records of finished calls. `PACK_AT_CLOSE_DEFERRED` means it ran out of time. For `PACK_AT_CLOSE_SKIPPED`, check the error code if present. The next shutdown or `irontrellis-mcp-ops pack` can try again. For `PACK_AT_CLOSE_HELD`, follow `nextStep` for the listed `files`. Packing of the `waiting` calls cannot proceed until the hold clears.

While the gateway runs, every line there is best effort. If the client has closed the stream, the lines are lost and the gateway goes on. If nobody reads it, up to 64 KiB wait; further lines are dropped, and once there is room one line says how many (`OPERATOR_LINES_DROPPED`, `lines`). A startup refusal is one JSON line, `{"status":"REFUSED","reason":"GATEWAY_CONFIGURATION_UNAVAILABLE","code":…,"detail":…}`, whose `detail` names what is wrong (the file or setting, invalid JSON, a file mode, a relative upstream command, an unknown flag) without echoing configuration values or keys; `irontrellis-mcp-ops` refusals carry the same `detail`.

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
directory was lost, replaced or restored from an older snapshot, first check that `gateway.json`
names the right directory and that its disk is mounted (`irontrellis-mcp-ops inspect --config <gateway.json>`).
A new generation can't be taken back: calls admitted before it are never sent again, and the
earlier directory no longer fits the history. Only for a directory that is really lost, run
`irontrellis-mcp-ops recover-storage --config <gateway.json> --new` to record a new generation.
Recreate the directory with owner-only access if it is missing.

**Only the device number differs.** After a restart of the machine, or when a disk is attached again, the
operating system can give the same disk another device number. The gateway can't tell this from a restored or
cloned disk, so it refuses with `GENERATION_MISMATCH`. Run `recover-storage` without `--new`: it signs
nothing in this case and names what differs. If that is only the device number, make sure that it was a restart.
See when the machine was last started, and look in the backup program, the virtual machine's host or the cloud
console for a restore or a clone of the disk or the history since the gateway last ran. Then run it with `--new`.
Jobs admitted before that can only be reconciled; they are never sent again. If the disk is a clone, also make
sure that no gateway uses the original any more.

If recovery reports `GENERATION_ANCHOR_INVALID` or `GENERATION_SCAN_LIMIT`,
**do not repeat `--new`**. Keep all files. Ask the owner to review the named anchor
or the scan limits in the directory containing the history. The `inspect` command
checks the configured storage pair and cannot verify this directory-wide scan.

For earlier admissions whose outcomes are unknown, reconcile against the external service
before taking further action. Missing attempt records do not justify another dispatch or
a no-dispatch closure. For an admission older than the recovery, `reconcile-fenced` refuses both, also with
`--allow-possible-second-send` or `--provider-shows-no-call`. Operations not yet admitted can proceed
as new after recovery.
The storage binding is local and does not prove a remote service's outcome.
