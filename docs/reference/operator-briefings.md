# Sign-in briefings and the operator-record store

When people take turns operating a history, the signed record of what their agents may do (a day shift and a night shift, an owner and a colleague who covers), the person who comes back needs to know what happened while they were away: which decisions were recorded, which keys rotated, which calls were refused, which alarms went off, and what was left half done. A history holds most of that, but nobody reads a whole history at the start of a shift.

Run `irontrellis brief` when you take over a history. You can ask for the full briefing even if a short one never appeared. You can mark a briefing as seen, and the next briefing starts from there. This page explains what a briefing holds, where its records live, who can read them, and what they can and cannot show.

## Who the operator is

In this release the operator is the account the operating system signed in. IronTrellis authenticates nobody and asks for nothing: no password, no key and no prompt, on any platform. The account's name and id come from the operating system and nowhere else, never from an environment variable such as `USER`, `LOGNAME`, `USERNAME`, `SUDO_USER` or `HOSTNAME`. When the system gives no name, the records leave the name out and every text says "an account this computer did not name (uid 1001)", or "an account this computer did not identify" when there is no id either. A name is always "the account this computer reports", never a verified person.

The records also say how the account signed in, where the operating system says so: at the console, over Remote Desktop, over ssh, as a service, or "not known". They never hold a password, a PIN, a token, a key or the kind of credential typed.

## When a briefing appears

| Moment | What you get |
|---|---|
| The first eligible `irontrellis` command on a history in a logon session, at a terminal | If there are items to show, a short briefing follows the command's output on standard error. In at most 12 lines it lists what needs attention, how much is open and new, and how to read or mark the briefing |
| The same, without a terminal (a script, a scheduled job, a service, CI) | No short briefing. A report with items to show can be written as JSON to `~/.irontrellis/briefings/<history id>.json`, at most once every 8 hours for each account and history (with the account's cache intact), and only when it changed |
| `irontrellis brief` | The full briefing, at any time |
| A coding agent's session start under `irontrellis-hook` | A short paragraph for the agent, after its opening context |

The short briefing follows the command's own output on standard error. The command keeps its exit code. Without a terminal it prints nothing extra. No automatic briefing follows `brief`, `init`, `doctor`, `demo`, `operator-store init`, `operator-store status`, `help` or `version`. It also skips commands that opened no history and commands run under `sudo` (see "Under sudo" below). Only the `irontrellis` command gives the short briefing. The other commands record their refusals for it.

A session becomes eligible again after more than 8 hours. The automatic step suppresses an identical short briefing for 10 minutes.

**When a briefing asks a witness:** `irontrellis brief` and `irontrellis status` ask the remote witnesses if the history requires checks before reads (`requireOnOpen`, the default after `init --witness`) and the last verified answer is older than `cacheMs`, one minute by default. If too few answer, the briefing lists that under “Needs attention” and `--exit-status` gives 20; `status` is refused with exit 1. Otherwise neither asks a witness.

**At a shift change, run `irontrellis brief --history <file>`.** Replace `<file>` with the history path. A new person attaching to tmux or screen can inherit a session that already had its briefing. On macOS and Windows, a shell that reuses a process ID can also inherit cached session information for up to 15 minutes. See [how each platform recognizes a session](../PLATFORMS.md#logon-sessions-and-sign-in-briefings).

Reading the briefing leaves the account's last-seen position unchanged. If someone else used this account and marked a briefing as seen, use `--from <position>` to review earlier history events. This leaves the cutoff for local operator records unchanged. Use `--ack` separately only when you want to mark the current briefing as seen for the account.

Run `irontrellis doctor <history> --offline` to check local operator records. Replace `<history>` with the path to the history you used. With no history selected, the doctor checks local Hooks and skips operator records.

If a command wrote a report without a terminal, the doctor shows the newest report for the selected history, its time and its location. Your next `irontrellis brief` at a terminal tells you once where the report was written.

## Reading a briefing

| Section | What it lists |
|---|---|
| Needs attention | Alarms: the history no longer contains what you last marked as seen; a witness reported a split view, refused a registration or refused a head; a rotation left the history quarantined; another operator accepted a rollback; the coding-agent hook let calls through after a failure; the record file of an account was cut back |
| Open now | What waits for someone, each marked new or still open: a prepared key rotation waiting for its witnesses, a read-only history, overrides in the log that are not yet in the history, refusals waiting in the spool, a succession in progress or a checkpoint due, and on Windows a publication helper that is not approved |
| Decisions | Grants and revocations, agents, roles and appointments, sessions admitted and fenced, duty dispositions, relay decisions, overrides used, witnesses bound and unbound, budgets, counterparties and version-set upgrades |
| Key rotations | Owner keys rotated, next keys committed, recoveries |
| Refusals | Refused requests from the history and refusals recorded locally. The briefing skips a local refusal when its ID matches a refused request in the history events reviewed. |
| Known issues | Your first briefing shows only the command that lists them. Later ones count the open issues and the new or changed ones. After acknowledgment, `irontrellis brief --json` lists changes by number and status in `knownIssues.new`. Wording changes alone don’t count. |
| Footer | Who else marked a briefing of this history as seen, and when |

Every item in "Needs attention" and "Open now" ends with a command you can run. For refused requests in the history, the item names the agent and up to three actions. In `--json` these are `signer` and `actions`; `signer` is absent if the record names no agent. For a local refusal, the text shows the code and any subreason. Look up the code in [Refusals](REFUSALS.md) for the meaning, next step and effect. Times are this computer's local time, with the offset and the zone; times of history events are as their writers recorded them. A witness is named by its configured name or its verifier key's id, never by its URL. An override's comment is shown, quoted, in the full text briefing only; the JSON forms and the report say only that there is one, and how long it is.

When nothing has happened and nothing is open, the briefing says "Nothing has happened in this history since you last signed in (`<time>`), and nothing is open." Your first briefing for a history on a computer covers what is open now and the last 14 days.

## The command

`irontrellis brief [--history <file>] [--ack] [--json] [--no-names] [--from <position>] [--known-issues] [--exit-status]`

| Option | What it does |
|---|---|
| `--ack` | Prints the full briefing and marks it as seen (below) |
| `--json` | Prints one object and never waits for input. A full briefing uses `irontrellis-briefing/1`. |
| `--no-names` | Replaces every account name and id with "an operator", and shows each path as its file name only, for a briefing that will leave the computer (a ticket, a log collector, a chat) |
| `--from <position>` | Shows history events **after** that position. For example, `--from 7` starts at position 8. Incompatible with `--ack`. |
| `--known-issues` | Lists open and partly resolved issues. With `--json`, read `release` and `open`. Incompatible with `--ack`. |
| `--exit-status` | Exits 20 for “Needs attention” (also when the history cannot be opened), otherwise 10 for “Open now”, otherwise 0. A past refusal alone leaves the status at 0. If the command itself is refused, it keeps its own exit code. |

A full briefing opens the history read-only with the usual checks. At a terminal it counts as a sign-in. Running it without a terminal does not count as a terminal sign-in. If `brief` cannot open the history, you still see the refusal, recorded refusals for that path and known issues.

## Marking a briefing as seen

`irontrellis brief --ack` prints the full briefing, then records that this account saw it, through the head it printed:

```text
Seen by alice at 2026-11-29 18:50:11 -08:00 (Pacific Standard Time), through position 10,655. Recorded on this computer; not signed.
```

The next briefing starts after that position. Repeating `--ack` with nothing new prints "Already marked as seen" and adds no new acknowledgment. The command can still record that it showed the briefing. If the command reports `BRIEFING_NOT_ACKNOWLEDGED`, your last mark stays in place. Check the reason and run `irontrellis doctor <history> --offline` to inspect the local records. An account can mark at most 100 changed briefings of one history as seen in a UTC day (`DAILY_LIMIT`).

Nothing waits for this mark: no command is refused, delayed or changed because a briefing was not marked as seen. An alarm that is still true (a quarantined history, for example) stays in "Needs attention" after you mark the briefing; only the alarm about what you last saw ends when you mark it.

A mark records that this account ran `irontrellis brief --ack`. A script can mark a briefing as seen without a terminal. In that case, the next full briefing based on the mark says so, and its JSON shows `since.terminal` as `false`. The mark cannot tell you whether a person read the briefing. The coding-agent hook refuses it to an agent, but the hook is a tripwire, not a barrier: an agent that runs as your account can still write a mark.

## When what you last saw has changed

With `--from`, the JSON shows `cursorCheck.status` as `NOT_CHECKED`. To check the last mark, run `irontrellis brief` without `--from`. It checks that the history still contains the head you last marked as seen, at the same position. If it does not, the briefing's first item says so, names what was found, and repeats on subsequent checks until you mark one as seen. [Monitoring](operator-monitoring-incidents.md#briefing-alarms) lists these alarms and what to do about each. Where several accounts share a store, the others' briefings say that your last-seen position no longer matches.

## Where the records are kept

| What | Linux and macOS | Windows |
|---|---|---|
| Your records: refusals, briefings shown, acknowledgements | `<home>/operator-records/uid-<n>.jsonl` (0600, in a 0700 folder) | `%ProgramData%\IronTrellis\operator-records\<SID>.jsonl`, the store the publication helper's approvals use ([PLATFORMS §3](../PLATFORMS.md#3-windows-acls-instead-of-modes-and-full-paths)) |
| A shared store, when an administrator made one | `/var/lib/irontrellis/operator-records/` (Linux) or `/Library/Application Support/IronTrellis/operator-records/` (macOS) | The same folder as above |
| A small cache (which sessions were briefed, counts). It also holds the count of refusals and briefings that could not be recorded; if you delete it, that count is lost | `<home>/operator-state.json` | The same, under your profile |
| The reports written without a terminal: one for each history, replaced by the next one, and only the 32 newest. Copy a report elsewhere if you need it for an audit | `<home>/briefings/` | The same, under your profile |

**These record files are never pruned.** Refusals that repeat all day can add about 2.3 MiB a day for each account and history; otherwise it is less than 250 KiB. `irontrellis doctor` warns above 64 MiB ([known issue 125](../records/KNOWN-ISSUES-r4.md)).

On Windows, IronTrellis uses the file ID saved during setup to find your `<SID>.jsonl` file. It writes your records only to that file. Setup runs in `irontrellis brief` or once after the first short briefing at a terminal. It takes a second or two.

If the operator-records folder is missing, the sign-in briefing can explain why it was not recorded. The message tells an administrator how to create the folder with `irontrellis windows approve-helper --history <path>`. A refusal during Windows rotation can also name the missing folder and give that command.

**Check what the command approves.** Creating the folder this way also approves the [Windows publication helper](operator-integrations-platforms.md#windows-specific-contracts) for that history and the account running the command, unless the administrator adds `--account <name>` or `--any-account`. The command in the message allows later rotations too. To approve only the next rotation, an administrator can run `irontrellis windows approve-helper --history <path> --once` in an elevated terminal. That approval expires after seven days if unused.

If setup fails for another reason, run `irontrellis brief` to set up the record.

If an interactive `irontrellis` command cannot save a refusal for the next briefing, it can add a note in text mode. JSON output omits that note. If a hook refuses a call and cannot record the refusal, the call stays blocked. The hook does not add a warning about the missing record.

To check this account, run `irontrellis doctor <history> --offline`. When the local cache shows one or more refusals or briefing lines that could not be recorded, the `REFUSALS_NOT_RECORDED` warning gives the count, the time of the first missed entry and the reported cause.

`<home>` is `IRONTRELLIS_HOME`, or `~/.irontrellis` when it is not set. IronTrellis never writes into a folder another account owns: if one of these folders belongs to another account (for example after a command was run with `sudo`), nothing is written there, and `irontrellis doctor <history> --offline` names the folder, its owner and the command that gives it back to you. They are not side files of a history: backups leave them out, and deleting them loses nothing in a history. [What stays after a call](what-stays-after-a-call.md) lists every place that can hold personal data.

## A shared store for several accounts (Linux and macOS)

Each account's records are private to it, so on a computer where two accounts work on one history, or where the hook or the gateway runs as a service account, neither one's briefing shows the other's refusals and acknowledgements. An administrator can make a shared store once, for a group of accounts.

Before you do, know what the group's members will see of each other: their account names, which histories they worked on (by path), how they signed in, and which codes they were refused with. Nobody outside the group can read the shared store.

```sh
sudo irontrellis operator-store init --shared --group <group>
```

The command must run as root, and IronTrellis never starts `sudo` or asks for a password itself: run as another account, it is refused and prints the command to run. `--group` is required, and there is no form that every account can write.

It creates:

- each missing folder of the path, owned by root and not writable by others;
- `operator-records`, owned by root and the group, with mode 3770 (members create and read files; the sticky bit stops one member from removing another's);
- `administrators.jsonl`, with one line.

It creates and never adopts. It refuses, changing nothing, when:

- the group does not exist;
- a folder on the path is a symbolic link, or writable by an account other than root;
- the store already exists.

It prints what it made. The folder holds every member's records: before removing it to undo the setup, look with `irontrellis operator-store status` and keep a copy. `irontrellis operator-store status` shows the stores and whether each passes its checks. The shared store was tested on Linux; on macOS it is untested in this release. Windows has no such command: its store is shared already, and every account can read every file there.

Every line is shown as written by the owner of the file it is in. A line that names another account than its file's owner is shown as "written by bob, claiming alice": an account can write such a line in its own file, but it cannot make it read as someone else's.

## Under sudo

When IronTrellis detects that a command is running as a different account from the one that signed in (`sudo` or `su`), it skips the automatic briefing. The signed-in account can still get its briefing on its next eligible command. A full briefing can show “alice, running as root” in its heading when both names are available. This describes the current session.

On Linux, IronTrellis checks the system login record, then `/proc/self/loginuid` if needed. If neither identifies the signed-in account, it cannot detect the switch. When it detects a switch, a refusal record identifies both accounts.

On macOS, a refusal record identifies only the account running the command. The refusal writer treats root as using sudo if another account owns the home folder or if it cannot check who owns it.

When the refusal writer detects sudo, the choice of `<home>` above changes. It ignores `IRONTRELLIS_HOME` and uses `.irontrellis` under the home folder listed for the account running the command. If the system account database gives no home folder, the writer uses the one Node.js reports. It uses the shared store when the account and store meet the requirements above. Otherwise it tries the account’s own store.

## How IronTrellis tries to record refusals

For a refusal, `irontrellis`, `irontrellis-hook`, the MCP gateway and its operator command, the witness command and the evidence server try to record the code, subreason, effect, command and history in the operator-record store. Usage errors, unknown commands, `--help` and a confirmation you declined yourself are not recorded. Recording a refusal leaves the reply unchanged. A line never holds the refusal's sentence, anything you typed, or a path that does not exist, so a token pasted by mistake after `--history` is not written down. Refusals a stranger can cause (the witness service's and the HTTP gateway's refusals before a caller is authenticated) are only counted, once an hour. The Python verifier only reads, and records nothing.

For hook calls, look under “Refusals” for a recorded denial. If the hook lets a call through under `failOpen`, look for the local record under “Needs attention”. In the full JSON briefing, look in `attention` for items with `kind` set to `fail-open`.

If IronTrellis cannot save a refusal, the refusal still stands. At a terminal, an `irontrellis` command without `--json` can add a note explaining why the record is missing. Other callers, including the coding-agent hook, give no such notice.

IronTrellis tries to count missed refusal and briefing records. Run `irontrellis doctor <history> --offline` to see the saved count and when it started. If IronTrellis cannot load an existing `operator-state.json`, a missing refusal record can also go uncounted. If it cannot save an updated count, the new count may be lost. A short briefing at a terminal can also report that it could not save its own entry.

**Missing refusal records on Linux.** We checked what happens when the coding-agent hook denies access to a protected path and when `irontrellis status` reports a missing history. Both refusals still stand if `operator-state.json` contains invalid JSON, uses an unsupported format version, is a symbolic link or is readable by other accounts. In all four cases IronTrellis neither records nor counts the refusal. The hook gives no warning about the missing record.

When IronTrellis cannot load the file, doctor and the terminal briefing name `operator-state.json`. The full briefing includes `operatorStateWarning` in JSON while the problem persists. The reported count can therefore understate how many records are missing. Move the unusable cache aside or delete it. For a symbolic link, move only the link and leave its target alone. With the cache absent, IronTrellis can record the next refusal. This does not recover missing records.

With the account's cache intact, the CLI saves up to three “briefing shown” records in eight hours for each account and history. You can still read a full briefing after that. A briefing says how many refusals were counted and omitted. [Known issue 125](../records/KNOWN-ISSUES-r4.md) gives the caps and the bound on growth; `irontrellis doctor <history> --offline` warns when the store passes 64 MiB.

## What a briefing cannot show

A briefing is advisory and not signed. Read it as a reminder of where to look, and check the history itself for anything that matters.

- The operator-record store is not signed and not chained in this release. An account can change the records it wrote: it can change, remove or invent the lines in its own file, which in a per-account store is every line. Root or an administrator can change any line.
- Marking a briefing as seen shows that the command was run under an account. It does not show that a person read anything.
- The place a briefing starts from (the last head you marked as seen) can be moved, in either direction, by the account it belongs to. So a failed check means either the history changed, or the record of what you saw did: run `irontrellis verify` to tell which. A passed check is not proof either: someone who can write both the history's folder and your records can make them agree.
- Deleting the cache or the operator records leaves every signed history intact. Neither action by itself blocks a command. Deleting the cache clears its counts. If the operator records still show where you last marked a briefing as seen, a full briefing can still start from that point.
- The way a logon session is told apart decides only when a short briefing appears.
- Everything a briefing reads from the history is checked by the reader that opened it, as for every command. What comes from side files and the operator-record store is shown as recorded.
- On a shared store, file ownership (and the sticky bit) stops one account from changing another's lines, and every line is shown as its file owner's. That is file permission, not a signature.
- On Windows, an approval shown by `irontrellis brief` comes from `HKLM`, which a standard account cannot write. An approval in a short briefing or a report comes from a line an account can write, and is marked "as recorded on this computer".

## Cost

An ordinary command that is not a sign-in reads one small cache file and works out its logon session: on Linux a few small reads of `/proc` and `/run`; on macOS and Windows it reuses a shell's cached result for up to 15 minutes, and without one it can run one short system program with a 2-second limit (`/bin/ps`, `whoami.exe`). The cache keeps the results of 16 shells. It never starts Windows PowerShell. A sign-in builds the briefing from the history the command already opened, without reading the history again, plus at most 4 MiB of each record file; every limit it reaches is said in the briefing.

*Last reviewed: 22 December 2026. This page is revisited at each release.*
