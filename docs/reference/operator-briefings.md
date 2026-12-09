# Sign-in briefings and the operator-record store

When people take turns operating a history, the signed record of what their agents may do (a day shift and a night shift, an owner and a colleague who covers), the person who comes back needs to know what happened while they were away: which decisions were recorded, which keys rotated, which calls were refused, which alarms went off, and what was left half done. A history holds most of that, but nobody reads a whole history at the start of a shift.

So `irontrellis` briefs you. The first `irontrellis` command you run on a history in a new logon session ends with a short briefing, and `irontrellis brief` gives the full one whenever you ask. You can mark a briefing as seen, and the next briefing starts from there. This page explains what a briefing holds, where its records live, who can read them, and what they can and cannot show.

## Who the operator is

In this release the operator is the account the operating system signed in. IronTrellis authenticates nobody and asks for nothing: no password, no key and no prompt, on any platform. The account's name and id come from the operating system and nowhere else, never from an environment variable such as `USER`, `LOGNAME`, `USERNAME`, `SUDO_USER` or `HOSTNAME`. When the system gives no name, the records leave the name out and every text says "an account this computer did not name (uid 1001)", or "an account this computer did not identify" when there is no id either. A name is always "the account this computer reports", never a verified person.

The records also say how the account signed in, where the operating system says so: at the console, over Remote Desktop, over ssh, as a service, or "not known". They never hold a password, a PIN, a token, a key or the kind of credential typed.

## When a briefing appears

| Moment | What you get |
|---|---|
| The first `irontrellis` command on a history in a logon session, at a terminal | After the command's own output, a short briefing on standard error (at most 12 lines): what needs attention, how much is open and new, and the two commands to read and to mark it |
| The same, without a terminal (a script, a scheduled job, a service, CI) | Nothing printed. The briefing is written as JSON to `~/.irontrellis/briefings/<history id>.json`, at most once every 8 hours for each account and history, and only when it changed |
| `irontrellis brief` | The full briefing, at any time |
| A coding agent's session start under `irontrellis-hook` | A short paragraph for the agent, after its opening context |

A command's own output, standard error and exit code are the same as without briefings: the short briefing only follows them, and a command run without a terminal prints nothing extra at all. No briefing follows `brief`, `init`, `doctor`, `help` or `version`, a command that opened no history, or a command run under `sudo` (see "Under sudo" below). Only the `irontrellis` command gives the short briefing; the other commands record their refusals for it.

A logon session that was briefed more than 8 hours ago is briefed again, because one terminal session can outlast a shift. The same briefing is not printed twice within 10 minutes. How a logon session is told apart on each platform is in [PLATFORMS](../PLATFORMS.md#logon-sessions-and-sign-in-briefings).

The report written without a terminal is shown to people too: `irontrellis doctor` lists the newest report for each history with its time, and your next `irontrellis brief` at a terminal says once that a report was written and where.

## Reading a briefing

| Section | What it lists |
|---|---|
| Needs attention | Alarms: the history no longer contains what you last marked as seen; a witness reported a split view, refused a registration or refused a head; a rotation left the history quarantined; another operator accepted a rollback; the coding-agent hook let calls through after a failure; the record file of an account was cut back |
| Open now | What waits for someone, each marked new or still open: a prepared key rotation waiting for its witnesses, a read-only history, overrides in the log that are not yet in the history, refusals waiting in the spool, a succession in progress or a checkpoint due, and on Windows a publication helper that is not approved |
| Decisions | Grants and revocations, agents, roles and appointments, sessions admitted and fenced, duty dispositions, relay decisions, overrides used, witnesses bound and unbound, budgets, counterparties and version-set upgrades |
| Key rotations | Owner keys rotated, next keys committed, recoveries |
| Refusals | Requests the grants refused (from the history), and every other refusal of every command (from the operator-record store) |
| Known issues | How many known issues of this release are open, and which are new or changed since you last marked a briefing as seen; `irontrellis brief --known-issues` lists them |
| Footer | Who else marked a briefing of this history as seen, and when |

Every item in "Needs attention" and "Open now" ends with a command you can run. A refusal is shown by its code and subreason with the meaning, next step and effect of [its row](REFUSALS.md). Times are this computer's local time, with the offset and the zone; times of history events are as their writers recorded them. A witness is named by its configured name or its verifier key's id, never by its URL. An override's comment is shown, quoted, in the full text briefing only; the JSON forms and the report say only that there is one, and how long it is.

When nothing has happened and nothing is open, the briefing says "Nothing has happened in this history since you last signed in (<time>), and nothing is open." Your first briefing for a history on a computer covers what is open now and the last 14 days.

## The command

`irontrellis brief [--history <file>] [--ack] [--json] [--no-names] [--from <position>] [--known-issues] [--exit-status]`

| Option | What it does |
|---|---|
| `--ack` | Prints the full briefing and marks it as seen (below) |
| `--json` | One JSON object (`irontrellis-briefing/1`), for scripts; it never waits for input |
| `--no-names` | Replaces every account name and id with "an operator", and shows each path as its file name only, for a briefing that will leave the computer (a ticket, a log collector, a chat) |
| `--from <position>` | Briefs from that position instead of from where you last marked a briefing as seen; it cannot be combined with `--ack` |
| `--known-issues` | Lists every open known issue of the installed release |
| `--exit-status` | Exits 0 when nothing needs anyone, 10 when there are open items and nothing needs attention, and 20 when something needs attention; a refusal keeps its own exit code |

`brief` opens the history read-only, with the same checks as every command. It counts as a sign-in, so no short briefing follows it in the same session. When the history cannot be opened, `brief` still prints what does not need it: the refusal it got, the recorded refusals for that path and the known issues.

## Marking a briefing as seen

`irontrellis brief --ack` prints the full briefing, then records that this account saw it, through the head it printed:

```text
Seen by alice at 2026-11-29 18:50:11 -08:00 (Pacific Standard Time), through position 10,655. Recorded on this computer; not signed.
```

The next briefing starts after that position. Running it again with nothing new prints "Already marked as seen" and records nothing. When the record cannot be written, the command is refused with `BRIEFING_NOT_ACKNOWLEDGED` and the place you last marked stays where it was; `irontrellis doctor` says why. An account can mark at most 100 changed briefings of one history as seen in a UTC day (`DAILY_LIMIT`).

Nothing waits for this mark: no command is refused, delayed or changed because a briefing was not marked as seen. An alarm that is still true (a quarantined history, for example) stays in "Needs attention" after you mark the briefing; only the alarm about what you last saw ends when you mark it.

A mark records that this account ran `irontrellis brief --ack` at a terminal, not that a person read the briefing. The coding-agent hook refuses it to an agent, but the hook is a tripwire, not a barrier: an agent that runs as your account can still write a mark.

## When what you last saw has changed

Each briefing checks that the history still contains the head you last marked as seen, at the same position. If it does not, the briefing's first item says so, names what was found, and repeats in every briefing until you mark one as seen. [Monitoring](operator-monitoring-incidents.md#briefing-alarms) lists these alarms and what to do about each. Where several accounts share a store, the others' briefings say that your last-seen position no longer matches.

## Where the records are kept

| What | Linux and macOS | Windows |
|---|---|---|
| Your records: refusals, briefings shown, acknowledgements | `<home>/operator-records/uid-<n>.jsonl` (0600, in a 0700 folder) | `%ProgramData%\IronTrellis\operator-records\<SID>.jsonl`, the store the publication helper's approvals use ([PLATFORMS §3](../PLATFORMS.md#3-windows-acls-instead-of-modes-and-full-paths)) |
| A shared store, when an administrator made one | `/var/lib/irontrellis/operator-records/` (Linux) or `/Library/Application Support/IronTrellis/operator-records/` (macOS) | The same folder as above |
| A small cache (which sessions were briefed, counts); safe to delete | `<home>/operator-state.json` | The same, under your profile |
| The reports written without a terminal (the 32 newest) | `<home>/briefings/` | The same, under your profile |

On Windows, IronTrellis finds your `<SID>.jsonl` by the file id it noted the first time it set the file up, and it never writes your records anywhere else. That set-up runs in `irontrellis brief`, or once after the first short briefing at a terminal; it then prints "Setting up this account's briefing record (first time only)…" and takes a second or two. If the folder does not exist yet (no administrator's approval step has made it), the briefing ends with "This briefing was not recorded: the operator-records folder does not exist yet; an administrator creates it with: irontrellis windows approve-helper --history <path>.", and a refusal that could not be recorded for the same reason says "This refusal was not recorded: the operator-records folder does not exist yet" (naming the same command, unless its next step already does). If the set-up cannot finish for another reason, the briefing ends with "This briefing was not recorded: <reason>. Run irontrellis brief to set up the record." `irontrellis doctor` counts each of them with the refusals that could not be recorded.

`<home>` is `IRONTRELLIS_HOME`, or `~/.irontrellis` when it is not set. IronTrellis never writes into a folder another account owns: if one of these folders belongs to another account (for example after a command was run with `sudo`), nothing is written there, and `irontrellis doctor` names the folder, its owner and the command that gives it back to you. They are not side files of a history: backups leave them out, and deleting them loses nothing in a history.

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

It prints what it made; to undo it, remove the folder. `irontrellis operator-store status` shows the stores and whether each passes its checks. The shared store was tested on Linux; on macOS it is untested in this release. Windows has no such command: its store is shared already, and every account can read every file there.

Every line is shown as written by the owner of the file it is in. A line that names another account than its file's owner is shown as "written by bob, claiming alice": an account can write such a line in its own file, but it cannot make it read as someone else's.

## Under sudo

When a command runs as another account than the one that signed in (`sudo`, `su`), no short briefing follows it, and nothing is written into the signed-in account's folders. A refusal is recorded in the store of the account the command ran as, naming both, and a briefing shows it as "run as root by alice". The signed-in account's next command of its own gives its briefing. On Linux the account that signed in is read from the system's record of the logon session, or else from `/proc/self/loginuid`; where neither can be read (a service, many containers), nothing is treated as sudo.

## Refusals are recorded too

Every refusal of `irontrellis`, `irontrellis-hook`, the MCP gateway and its operator command, the witness command and the evidence server leaves one line in the operator-record store, with its code, subreason, effect, command and history. Usage errors, unknown commands, `--help` and a confirmation you declined yourself are not recorded. The line is written after the refusal was printed or sent, and changes nothing in it. A line never holds the refusal's sentence, anything you typed, or a path that does not exist, so a token pasted by mistake after `--history` is not written down. Refusals a stranger can cause (the witness service's and the HTTP gateway's refusals before a caller is authenticated) are only counted, once an hour. The Python verifier only reads, and records nothing.

When a line cannot be written (a full disk, a folder another account owns), the refusal is unchanged. An `irontrellis` command at a terminal adds one line after it: "note: this refusal could not be recorded for the next operator's briefing (<cause>)." Everywhere else nothing is printed; the failure is counted, and `irontrellis doctor` says how many refusals or briefing lines could not be recorded since when. A briefing line that could not be written is counted the same way, and a short briefing at a terminal says so on its last line.

Nothing prunes the store in this release, so each kind of line has a daily cap, and a briefing says how many refusals were counted and not listed. [Known issue 125](../records/KNOWN-ISSUES-r3.md) gives the caps and the bound on growth; `irontrellis doctor` warns when the store passes 64 MiB.

## What a briefing cannot show

A briefing is advisory and not signed. Read it as a reminder of where to look, and check the history itself for anything that matters.

- The operator-record store is not signed and not chained in this release. An account can change the records it wrote: it can change, remove or invent the lines in its own file, which in a per-account store is every line. Root or an administrator can change any line.
- Marking a briefing as seen shows that the command was run under an account. It does not show that a person read anything.
- The place a briefing starts from (the last head you marked as seen) can be moved, in either direction, by the account it belongs to. So a failed check means either the history changed, or the record of what you saw did: run `irontrellis verify` to tell which. A passed check is not proof either: someone who can write both the history's folder and your records can make them agree.
- Deleting the cache or the records loses nothing in any history and refuses no command. The next briefing is then a first briefing.
- The way a logon session is told apart decides only when a short briefing appears.
- Everything a briefing reads from the history is checked by the reader that opened it, as for every command. What comes from side files and the operator-record store is shown as recorded.
- On a shared store, file ownership (and the sticky bit) stops one account from changing another's lines, and every line is shown as its file owner's. That is file permission, not a signature.
- On Windows, an approval shown by `irontrellis brief` comes from `HKLM`, which a standard account cannot write. An approval in a short briefing or a report comes from a line an account can write, and is marked "as recorded on this computer".

## Cost

An ordinary command that is not a sign-in reads one small cache file and works out its logon session: on Linux a few small reads of `/proc` and `/run`; on macOS and Windows nothing, or at most once every 15 minutes for each shell one short system program with a 2-second limit (`/bin/ps`, `whoami.exe`). It never starts Windows PowerShell. A sign-in builds the briefing from the history the command already opened, without reading the history again, plus at most 4 MiB of each record file; every limit it reaches is said in the briefing.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
