# Platforms

IronTrellis (formerly Continuity) keeps its history in ordinary files, so its promises lean on the machine underneath. The filesystem has to rename files atomically, create them exclusively, flush them to disk and make hard links. This page says where IronTrellis runs, how far each platform has been tested, and what behaves differently on Windows.

The short version: Linux and macOS are the documented development and CI targets. Windows has a CI job and its own tests, but no production experience. Wherever it runs, keep the history on a local filesystem.

## 1. Where it runs

| Platform | Status | CI jobs, defined in `.github/workflows/ci.yml` (macOS: `ci-macos-*.yml`) |
|---|---|---|
| Linux | A documented development and CI target | `ubuntu-latest` with Node 24 and 22; the install check also on Node 22.18.0 |
| macOS | A documented development and CI target | `macos-latest` with Node 24 and 22; the install check also on Node 22.18.0 |
| Windows | A CI job and platform-specific tests exist. Count it as CI-tested only after that job's first green run. Supported on 64-bit x64 Windows only; arm64 and 32-bit Windows are untested and not supported in this release, with any Node version. `snapshot`, `verify` and `inspect` need Windows 10 version 1709 or later, or Windows Server 2019 or later, and `TEMP` on an NTFS disk. Keep histories, keys and the gateway's storage on an NTFS volume. ReFS and Dev Drive are not supported: IronTrellis does not read a volume's file system, so an operation there may still run, including with most ReFS and Dev Drive file ids on a volume it has learned nothing about ([KNOWN-ISSUES 128](records/KNOWN-ISSUES-r4.md)). | `windows-latest` with Node 24 and 22 |

The last column lists jobs, not passes: check a release's CI results before calling a platform qualified for it.

| You need | For |
|---|---|
| Node.js 22.18 or later | Every package (the `engines` field) |
| Python 3.11 or later | Only the frozen Python verifier |

Each package's own manifest and installed-platform checks are authoritative.

On an older Node.js these commands say “IronTrellis requires Node 22.18.0 or later.” and stop. `irontrellis` exits with 1. `irontrellis-mcp-gateway`, `irontrellis-mcp-ops` and `irontrellis-evidence` exit with 2.

**A stock Ubuntu 24.04 image needs one extra package for the install check.** The install check (`pnpm verify:install`) builds the Python package in fresh virtual environments, and a stock Ubuntu 24.04 image lacks the module that creates them. Without it, the Python step fails ("ensurepip is not available") and the steps after it are skipped. Install the package first, as root or with `sudo`:

```sh
apt install python3.12-venv
```

## 2. The filesystem

Keep histories, key files and a witness's data directory on a local filesystem. IronTrellis relies on four behaviors there:

| Behavior | What relies on it |
|---|---|
| Atomic rename | A rewritten file, such as the pinned head `<history>.head`, is written beside the old one, flushed, and renamed over it. A reader sees the old file or the new one, never a mix. |
| Exclusive creation | Lock files, key files and temporary files are created only when no file of that name exists. |
| fsync | An append is flushed to disk before it counts (the store's default; its `fsync: false` option turns this off). |
| Hard links | A key file is linked into place from a finished temporary file. A stale writer lock is renamed aside, and linked back if it turns out to be another writer's. FAT32 and exFAT have none: making a history, writing its key files or locking its disposition log there is refused with reason `NO_HARD_LINKS`, which names the next step (use NTFS, APFS, ext4 or another file system with hard links); a history copied there can be read and verified, but its key rotation is refused before anything changes ([KNOWN-ISSUES 131](records/KNOWN-ISSUES-r4.md)). |

Network shares and cloud-synchronized folders don't provide the locking and rollback guarantees the history assumes. Keep the files an agent can write separate from authority and recovery state.

## 3. Windows: ACLs instead of modes, and full paths

On Linux and macOS, IronTrellis refuses owner keys, gateway keys, a `--session-key` file and a Vault token file that other users can read. It still uses the hook's session and connector keys and a witness token kept beside the history; `irontrellis doctor` warns about those (`SECRET_FILE_MODE`). On Windows, it neither checks for this exposure nor refuses the file. You must protect owner keys and other secrets with access control lists (ACLs).

| | Linux and macOS | Windows |
|---|---|---|
| A secret file other users can read | Refused, or a warning by `doctor` (above) | Not detected; the directory's ACL must prevent it |
| A command's work file (`snapshot`, `verify`, `inspect`) | Mode 0600 in a 0700 folder of this user; no name while it holds data | In a folder IronTrellis restricts to you, administrators and the system with `icacls.exe`, and checks; no name while it holds data |
| Flushing a snapshot's folders to disk | Done | Not done; NTFS journals folder changes |
| The account `snapshot`, `verify` and `inspect` run as | Any | A user account, a virtual service account (`NT SERVICE\<name>`), an application pool identity, LOCAL SERVICE or NETWORK SERVICE; any other (SYSTEM, for example) is refused with `EACCOUNT` |
| Publishing a witnessed key rotation with dispositions | A rename by IronTrellis | A rename by Windows PowerShell from `System32`, approved by an administrator: `irontrellis windows approve-helper --history <file>` in a terminal opened as administrator; on a local NTFS disk only |

- **Set folder ACLs before creating secrets** so files inherit them. [Check access](reference/operator-integrations-platforms.md#windows-specific-contracts) as the service account.
- **Deny the agent's account access to owner credentials.**
- **Use full paths.** Windows paths must be unambiguous: `IRONTRELLIS_WITNESS_POLICY` and a gateway upstream's `command` and `cwd` must be drive-qualified (`C:\…`) or UNC (`\\server\share\…`).
- **Name programs, not wrappers.** A gateway upstream and a command signer's `argv[0]` name an executable such as `node.exe`, never a `.cmd`, `.bat` or `#!` script.

The approval is a record that an administrator knew about and allowed the helper, not a security control: the helper runs with the user's own rights and does only what that user could do. ([Details](reference/operator-integrations-platforms.md#windows-specific-contracts).)

**What to protect on Windows.** IronTrellis doesn't check who can read or change its files there. Give each folder only to the accounts that need it: [the list](reference/operator-integrations-platforms.md#what-to-protect-on-windows).

**Other Windows differences**

- **Restart in place.** On Linux, some commands that write restart once with a larger heap limit ([which ones](OPERATOR.md#54-heap-for-large-histories)). macOS and Windows commands do not. A large history can cause an owner write to fail with `OWNER_WRITE_HEAP_TOO_SMALL`. The message gives the required `NODE_OPTIONS`.
- **Cgroup limits**, read on Linux only; **FIFOs** and **`/dev/fd`** do not exist.
- **Symbolic links.** Creating a link requires write access to the folder and either administrator rights or developer mode. On Windows, IronTrellis can read several files through symbolic links that it refuses on Linux and macOS. It can also write through a link to the log of rendered refusals.

### Windows package limits

| Package | Windows behavior |
| --- | --- |
| Anchor Outbox | The outbox cannot open. It rejects the paths it builds for its own subfolders. |
| Remote Tools | The protected-evidence profile cannot be set up. Setup requires a user ID check unavailable on Windows. |
| Managed Agents | The journal's POSIX ownership and permission check is skipped. Check who can read and change the journal and its folder. Reading the journal can follow a symbolic link at the file, an exception to the package README. In the Windows test, updating the journal replaced the link with a regular file and left the target unchanged. Managed Agents refused both a symbolic link and a junction in place of the journal folder. |

## 4. Processes, signals and locks

For the witness server (`irontrellis-witness serve`):

| | Linux and macOS | Windows |
|---|---|---|
| Graceful stop | SIGTERM or SIGINT | Ctrl+C, Ctrl+Break, or closing the console |
| Reload the admin token hashes | SIGHUP, or polling with `--reload-interval <seconds>` | Polling with `--reload-interval`, every 5 seconds by default |

On Windows, a service stop or `taskkill /F` ends the server outright, because Windows delivers no SIGTERM to a Node process. Such hard stops rely on the witness's recovery protocol.

**Locks.** A history's writer lock records its holder, and a lock held from another host is never reclaimed automatically. So:

- don't delete a lock merely because a process appears slow;
- don't assume that a reused process id identifies the original holder.

On macOS the gateway's host lease knows a machine only by its host name, so two Macs with the same host name sharing a storage directory aren't told apart: don't share one between Macs.

### Logon sessions and sign-in briefings

The first eligible terminal command can show a briefing without prompting. If IronTrellis cannot distinguish sessions, it checks whether more than eight hours have passed since the last briefing for the account and history.

A shared tmux or screen session can retain the original login. Run [`irontrellis brief`](OPERATOR.md#12-briefings-at-sign-in) at handoff.

| | How a logon session is told apart | How the sign-in method is read | Under `sudo` |
|---|---|---|---|
| Linux | IronTrellis uses `/proc/self/sessionid` when it finds the corresponding systemd-logind record (`/run/systemd/sessions/<id>`). Otherwise it uses the eight-hour rule. | The logind record's type, remoteness and service | The logind record identifies the original account, with `/proc/self/loginuid` as fallback. No automatic briefing. |
| macOS | One `/bin/ps` call walks up from the command to the login shell that leads a terminal; each Terminal window or tab and each ssh login is its own session. With no terminal (a GUI app, launchd), the eight-hour rule. A shell's session is reused for up to 15 minutes without asking again, so a new session whose shell reuses a process id within them can miss one short briefing ([known issue 124](records/KNOWN-ISSUES-r4.md)) | ssh when the session leader is the ssh server's; a session with no terminal is a service; otherwise not known | The session leader's owner; no automatic briefing |
| Windows | The logon session's id from `whoami.exe /logonid` (from `System32`, 2-second limit), reused for up to 15 minutes as on macOS | Read only by the full `irontrellis brief` (through the same Windows PowerShell check as `irontrellis windows helper-status`); a short briefing records it as not known | The logon session's account; no automatic briefing when the command runs as another |


## 5. Files: line endings and byte order marks

Keep canonical history and witness files out of editors, and away from automatic line-ending conversion. If a conversion happens anyway:

| What happened to the file | Result |
|---|---|
| A history converted to CRLF line endings (by an editor, or by git's `core.autocrlf`) | It still replays to the same state, format 2 included: each record's hash covers its canonical encoding, not the line ending. |
| A legacy or format-1 history with mixed line endings (some lines CRLF, some LF) | Refused at the first line whose ending differs from line 0's ("record N: line ending differs from record 0"). Convert the whole file back to one line ending. |
| A legacy or format-1 history edited by hand (spaces added, a value respelled, members reordered) | Refused ("record N: not in canonical form"), even if the record hash still matches. Restore it from a backup. |
| A UTF-8 byte order mark added at the start of a history | Refused, with a message that names it. |

This covers history files, not every transport. The repository's `.gitattributes` checks every text file out with LF line endings on every platform.

## 6. Unix socket paths

A Unix socket's path must fit in `sun_path`, which holds 104 bytes on macOS and 108 on Linux, including the terminating NUL. Two sockets therefore need a short directory:

- an ssh-agent socket (`SSH_AUTH_SOCK`);
- a protected-evidence `socketPath`, which is refused above 100 bytes.

The test helpers and `scripts/verify-install.mjs` create their sockets under `TMPDIR`, and fall back to `/tmp` when `TMPDIR` is too deep for 103 bytes. A sandbox that refuses `bind` on Unix sockets fails those tests whatever the path (`listen EPERM`, or "ssh-agent exited at start"); run them on a host that allows it.

## 7. What this page establishes, and what it doesn't

**Established:** the documented implementation paths, and finite platform tests.

**Not established:** containment on a hostile operating system, durability on every filesystem, every Windows deployment profile, or a live production qualification.

For the procedures of the profile you choose, use [OPERATOR](OPERATOR.md), [CUSTODY](CUSTODY.md), [WITNESS](WITNESS.md) and [SECURITY](SECURITY.md). To see how your own machine fares, run `pnpm -r test` and `pnpm verify:install` (Linux and macOS only) on it.

*Last reviewed: 22 December 2026. This page is revisited at each release.*