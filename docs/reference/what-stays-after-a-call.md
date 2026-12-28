# What stays after a call

IronTrellis keeps a lasting record of who allowed an AI agent to do what. This page says where personal data can end up, who can read it and what you can delete.

## What can never be removed one by one

- **An entry in the history,** such as a name, a refusal or a comment on an override.
- **An entry in a witness.** A witness is a server that keeps a line for every state of your history it was shown.
- **An entry in a public log or on a public chain,** if you publish there.

You can only delete the whole history. Its proof is then lost; copies elsewhere remain.

**Do not write personal data there.** Use names such as `agent-1` and `customer-104`. Keep the real names elsewhere, where you can delete them.

## All places in one table

"You" means the computer account that runs IronTrellis. Administrators can always read everything. So can an AI agent that runs under your account. "Only you" holds on Linux and macOS for files as IronTrellis creates them. Files you copied, restored or opened to others keep the rights you gave them. On Windows, the folder's settings decide. IronTrellis does not check them: set them before you start.

| Place | What it can hold | Who can read it | Can I delete it? | How long it stays |
|---|---|---|---|---|
| The history, `history.jsonl` | Names you choose, computer name, project path, session numbers, refusals, comments | Only you | Only the whole file | Until you delete it |
| `<history>.state`, `<history>.state.journal` | Names from the history | Only you | Yes; they are made again | Until deleted |
| `<history>.dispositions.jsonl` | Your comment on an override, the history path | Only you | Not without losing evidence | Until you delete it |
| `<history>.refusals.rendered.log` | The full text of a refused command, file path or web address | Only you | Yes; the history then keeps only a hash of the request | Until you delete it |
| `<history>.sessions/`, `<history>.handovers/` | Session numbers, permissions, project path; a key while the session is open | Only you | After the session has ended; IronTrellis then no longer knows that it ended | Until you delete them |
| `irontrellis-hook.json` in your project | The path of the history, often with your user name | Usually every account on the computer | Not while you use the hook | Until you delete it |
| `~/.irontrellis/operator-records/` | Account and computer name, times, history paths, refusal codes | Only you. A shared store: its group. Windows: every account on the computer | Yes; the notes on briefings and refusals are then gone | Until you delete it |
| `~/.irontrellis/briefings/` | Reports about the history | Only you | Yes | The newest 32 stay |
| Gateway: `*.attempt.json`, `*.report.json` | All arguments of a tool call, the tool server's start command, the reply up to 16 KiB | Only you | Not one by one | Until you delete the whole case |
| Gateway with live anchoring: `*.request-*.json`. Over HTTP with tasks: `irontrellis-task*.json` | The arguments, also of a call never sent; for tasks, also the result | Only you | Not one by one | Until you delete the whole case |
| Gateway over HTTP: the access policy folder | The address of the identity provider, each caller's subject and client name; the identity of a revoked token | Only you | Not while you use the gateway | Until you delete the folder; IronTrellis never removes a revoked token's identity |
| Witness: `log.jsonl` | The first entry of your history in full, with names you gave the deployment or owner keys; key changes and their reasons; a line with the time for every state it was shown | Everyone who can reach the witness | No | As long as the witness exists |
| Witness: request log | Time, network address, the web path asked for, the history number | Whoever can read that server's logs | Yes | Your server's settings decide |
| Managed agents: `<journal>.sources/` | Your provider's events, in full | Only you | Not while you use the journal | Until you delete it |
| Remote tools: `snapshot.bin` | Arguments, business keys, typed reasons | Only you | Not one by one | Until you delete the whole store |
| Evidence server: packets | Full copies of the files you selected | Only you | Yes; then nobody can check the packet | Until you delete them |
| Public log | A hash, a public key, a signature, and when you published | Everyone | No | For ever |

## The history

The history is plain text, not encrypted. `irontrellis-hook init` writes the computer's name into it. With `--allow`, it also writes the project path. Both often contain a person's name. `--connector-name` sets another computer name for a new history.

If you override a warning, your comment, account name and computer name are signed into the history.

## The hook

The hook checks the calls of a coding tool. With the standard rules, it does not store commands or file contents. If your own rule uses a command, path or web address, a refused request is kept in clear text in `<history>.refusals.rendered.log`, with any password in it. Delete that file regularly.

The coding tool sees the refused request and may send it to its AI provider.

## The gateway

The gateway passes calls to your tool servers. For recorded calls, and jobs that must run exactly once, it keeps all arguments and the reply, and never deletes them. Packing makes a second copy.

Without recording, it keeps neither arguments nor reply of an allowed call. A refused call can be recorded in any case: its tool and resource name then stay in the history for good. The tool server can keep its own files.

Over HTTP, the gateway stores no network addresses or headers of callers. Its access policy folder holds the address of the identity provider and each caller's subject and client name; a revoked token's identity stays for good. Use subjects without personal data. Also check the logs of your web server or proxy.

Put passwords into variables, never into the start command, which is stored.

If a resource name contains an argument, such as a customer's address, a recorded call writes it into the history for good, and a refused call can leave it in `<history>.refusals.rendered.log`.

## The witness

The witness receives the first entry of your history, and the reason you type when you change an owner key. Everyone who can reach the witness can read this without a password. It cannot be removed. Write "yearly change", never a name.

It does not receive tool arguments, replies or your list of permissions. It does show when and how often your history grew, and which owner keys it used.

## Managed agents, remote tools and evidence

Programmers build these packages into their own service. The packages keep events and arguments and delete nothing. Ask where the folders are.

## Copies

- backups, exports (other accounts may be able to read them) and gateway snapshots, which hold the history and all call records;
- the folder `irontrellis demo` leaves in the temporary folder;
- the temporary history copy of `irontrellis checkpoint cosign`, if it is stopped by force;
- the logs of your AI tool, and of the system that runs the gateway or the witness.

## Before you start

Choose names, project paths and a computer name without personal data. Decide who may read each place and how long you keep it. Ask who runs the witness and how long its request log is kept.

This page is not legal advice. Ask your lawyer whether, and how, you may keep personal data in a record that cannot be erased.

See also: [files beside the history](history-storage.md#13-side-files-and-limits), [operator records](operator-briefings.md#where-the-records-are-kept), [public logs](anchoring-rekor.md), [privacy](../COMMISSIONING-DISCLOSURE.md#13-privacy-and-the-lack-of-erasure).
