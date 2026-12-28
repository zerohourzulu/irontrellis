# Gateway, hook, witness and Windows command contracts

This page is the exact reference for four parts of operating a history: the gateway's operator command (`irontrellis-mcp-ops`), the coding-agent hook's files and session commands, the witness commands and their outcomes, and the rules that differ on Windows. It is for an operator who knows the procedure from the [operator guide](../OPERATOR.md), which also explains the trust boundaries, and needs a flag, a file name or a code. Values in angle brackets are placeholders for your own deployment. The commands and services were not run again for this page.

**Formats.** This release writes control events only to format-2 histories. It reads legacy and format-1 histories but refuses to write to them (`FORMAT_READ_ONLY`). Where a page shows how histories were once created or migrated from legacy to format 1, that is the earlier way, not how to set up a history today: use `irontrellis init` and `irontrellis migrate` ([MIGRATION](../MIGRATION.md)).

## Gateway operations

| `irontrellis-mcp-ops` subcommand | Contract |
|---|---|
| `inspect --config <gateway.json>` | Counts, capacity, head, pin status, lease and warnings; no identities or arguments |
| `revoke --config <gateway.json> --authority <id>` | Idempotent signed `AUTHORITY_REVOKED`; pending work returns `DENIED` on the next call, already-run work returns `RECONCILIATION_ONLY` with its retained reply |
| `snapshot --config <gateway.json> --directory <dir>` | Writers must be stopped; new directory under a 0700 parent; history, `.head`, available `.anchors`/`.witness.json`, records and `gateway.json`; excludes owner/session key files |
| `verify --directory <dir>` | Checks snapshot checksums and replays history against its copied pin |
| `recover-dead-host --config <gateway.json>` | Removes the host lease of a provably dead local process; with `--confirm-all-stopped`, also an empty lease file, once everything that uses the storage directory has stopped |
| `recover-storage --config <gateway.json> [--new [--rebind]]` | Owner-confirms the record directory after setup or a restore; earlier admissions stay unknown |
| `pack --config <gateway.json>` | Packs the records of finished operations into segments; deletes nothing |
| `reconcile-fenced --operation <id> --config <gateway.json>` | Owner-closes a lapsed admission that was not sent, or permits one more send ([Reconcile a lapsed admission](../../packages/mcp-gateway/docs/OPERATIONS.md#reconcile-a-lapsed-admission)) |
| `relay-queue`, `relay-cancel`, `relay-reschedule`, `relay-hold`, `relay-release` | List, stop or change waits of the relay; `irontrellis-mcp-ops --help` gives the options |

A snapshot's copy of `<history>.witness.json` has every registration `token` removed; `gateway.json` is copied as it is, and key files are never copied. Retained job results after crashes are `RECONCILIATION_ONLY` or `OUTCOME_UNKNOWN`; they do not authorize resending work under a new business key. The gateway package's own [OPERATIONS](../../packages/mcp-gateway/docs/OPERATIONS.md) and [RECOVERY](../../packages/mcp-gateway/docs/RECOVERY.md) pages give its full operations and recovery contracts.

## Hook files and session commands

`irontrellis-hook init` creates `~/.irontrellis/projects/<first 16 hex of sha256(project path)>/` with mode 0700 and prints that path. `IRONTRELLIS_HOME` changes the home root. Use `--history <path>` to select a history explicitly. A relative path starts at the project directory.

Create the project directory before running `init`. The working directory or the path selected by `--dir` must already be a directory, even when `--history` points inside it. If an earlier attempt left a history without a configuration, review its existing grants before reusing it. Omit `--allow` to avoid issuing another grant.

To move a project to a successor history, keep its agents and writers stopped until you have compared the successor's permissions, prohibitions and remaining budgets with the old history. Run `irontrellis-hook init --dir <path> --history <new file> --force`, then review and approve the installation again. `--force` replaces the project's policy with the defaults. The command names your own rules that it replaced and keeps your old file at the path it prints. Copy back only your rules, not the whole file, because it names the old history. The new history has no permissions of the old one: grant them again. For an MCP server, make the history with `irontrellis init --for gateway`, run `irontrellis-mcp-gateway create <new-folder> --history <new file> --agent <new name> --server <name> -- <program>` and point the MCP client at the new `gateway.json`.

If an earlier version of the Hooks library's `init` failed because the expiry was outside the supported date range, check the history and use `irontrellis --history <file> revoke <grant-id>` to revoke any grant that call recorded.

### Read-only histories on Windows

When the hook reports `FORMAT_READ_ONLY`, it refuses the tool call even if the project sets `failOpen` to true. This rule applies to the Claude Code, Codex and Cursor adapters. Cursor behavior has not been observed on Windows.

For a migrated history, check the target field and point the hook at the successor history. For a legacy or format-1 file, [migrate the history](../MIGRATION.md) to format 2 and select that file. Start a new session. Enabling read-only enforcement does not admit a session that can write.

### Hook refusal records and timing

A verified account hook attempts one unsigned diagnostic per recorded refusal or actual `failOpen` answer. This leaves the decision and signed history unchanged. `irontrellis brief` skips diagnostics whose refusal IDs appear in the selected history range.

The hook signs CONNECTOR refusals with its own **connector session** (agent `hooks:<host>`). This session signs only connector refusals. The agent does not sign them. Neither session key is the owner key, so a recorded refusal has no owner attestation or witness statement until the next owner write.

With a configured domain, the hook can reuse the format it verified at decision time. Without a signer, it can skip recording without detecting later history damage. Every write still requires opening the history.

Recording and spool draining share about `recordBudgetMs` (250 ms by default). Slower session writes can be spooled and reconsidered on a later refusal. The decision still stands, but recording can require extra history opens outside that budget. On [listed installations](../../CHANGELOG.md#when-a-tool-check-takes-too-long), the hook aims to refuse an undecided tool call at four fifths of the installed timeout (`HOOK_TIME_LIMIT`).

Each hook call starts a process. On 12 December 2026 we measured allowed Claude Code adapter calls with 1.0.0-rc.3 outside the host, on one Linux VM (Intel Xeon Platinum 8272CL, Node 24.22.3, about 1 KB per record), excluding first calls. The median allowed call took 1.4 seconds with 10,000 records at session start and 6.1 seconds with 10,000 added during the session. At 100,000 records, the medians were 9.0 and 54 seconds. Refusals can take longer. Keep histories small. See [timeout guidance](../OPERATOR.md#8-the-hooks-state-and-handover-files).

### Agent and role names

When you reuse a history, `--agent-id` defaults to the host selected by `--agent`, such as `codex`, and `--role` defaults to `role:coding-agent`. To keep an existing assignment, use the agent and role IDs from the original configuration. Sessions for that agent run one at a time across projects.

For a different agent in the same history, choose a separate role. Roles created by `init` are exclusive. For example, add `--agent-id team-codex --role role:team-codex` when preparing a Codex project. If the new agent needs a custom controller, specify it with `--controller`.

If the agent ID starts with two hyphens, join it to the option with `=`. For example, use `--agent-id=--team` with `irontrellis-hook init` and `--to=--team` with `irontrellis grant`.

Keep the exact spelling of each agent and role. If a generated grant or tenure ID would exceed 128 Unicode code points or 256 UTF-8 bytes, Hooks uses the full SHA-256 digest of the agent or role name. The suffix is the setup time chosen by Hooks or the tenure number. The grant's event can be recorded later. The configuration and history retain the original names.

Core reserves `grant-sha256:` and `tenure-sha256:` for IDs it generates for Hooks. Core still reads those names in existing records. To revoke a grant, use its recorded ID. Hooks refuses either prefix in a configuration's owner, controller, agent, role or connector agent, even if the configuration worked before the upgrade. Run `irontrellis doctor <history> --hook-config <file>` and check those five fields. The warnings report counts without listing the names. Choose names without these prefixes for Hooks and review the grants and appointments for those identities. If setup reports that a generated ID is already in use, check the existing grant or appointment first. Do not edit the history.

### What to protect on Windows

IronTrellis does not check who can read or change the files below, and `irontrellis doctor` does not list loose rights on them. Give each folder only to the accounts that need it, before the files are created:

- [ ] The owner key, the next key, retired owner keys and key references
- [ ] Session and connector keys, also those outside a gateway case
- [ ] The history's side files: `.witness.json` can hold registration tokens, and `.reader-pins` matters for checks
- [ ] The witness's data folder and its signing key
- [ ] The co-signing folder: whoever can write there can leave a request in another owner's name
- [ ] The whole gateway case, with leases and permits
- [ ] Folders imported from Continuity

Key references, the Vault token and CA files they name, and a `--session-key` file must lie inside the account's own profile folder (`OUTSIDE_PROFILE`). Keep a history whose `.witness.json` holds a token there too: elsewhere a first read can pass and the registration with the witness be refused.

### Budgets don't count hook calls

The hook checks a call and records nothing when it is allowed. So a budget and a grant's `--max-transactions` count no call that goes through the hook: a count cap of 1 doesn't stop the second call. Calls through the gateway are counted when they are exactly-once jobs or when `recordCalls` is on. For a tool that costs money, use the gateway with a count cap, and set a spending limit at the provider.

Tool calls carry no amount either, so a grant with `--max-amount` never allows one. A count used up by other calls still refuses. A grant that ends soon also limits the number of calls. `irontrellis doctor` and the session start warn the operator (`HOOKS_LIMIT_NOT_COUNTED`).

### Grant resource limits

**Before granting shell access to Codex.** IronTrellis can check a command when Codex asks to start it. On Linux, Codex 0.179.0 sent no hook event for input it sent to the running command later. If every input needs a check, leave `run-shell` out of the grant and review any existing grants. With a custom policy, check which actions permit shell commands. The warning looks for the literal action `run-shell`.

For the initial grant, pass up to 32 distinct action names to `init --allow` as a comma-separated list. Omit `--allow` to prepare the project without a grant.

Use the history path printed by `init`. The `--resources` option takes a comma-separated list and trims each item. Shell quotes preserve internal spaces but cannot make a comma part of one resource or preserve trailing whitespace. The entire identifier, including `repo:`, must fit within 128 Unicode code points and 256 UTF-8 bytes. Control characters are excluded.

If the path cannot be represented exactly, skip the example grant. Choose a distinct resource in the policy and review the rule before granting access. Keep separate resources for directories that need separate permissions. Review and reinstall any affected entries after a policy change.

### Check a grant at a particular time

For `--expires` and `--not-before`, write dates as `YYYY-MM-DD` and specify the time zone when the hour matters. Use two digits each for the month and day. For example, `2028-02-29T17:00:00Z` is 17:00 UTC on 29 February 2028. A date and time without `Z` or an offset is read as local time on the computer that runs the command. A date without a time means midnight UTC at the start of that day. Use `+7d` for seven days from now.

The grant window includes the start time and excludes the expiration time. To check a request at a particular instant, use `why` with `--at`. Substitute your history path, agent, action and resource.

```sh
irontrellis --history ./history.jsonl --json --at 2032-02-29T00:00:00Z why --actor developer --action read-file --resource repo:/work/app
```

Read `answer.authorization.decision` when present. A completed `why` query can exit 0 with a `DENY` decision.

By default, the query uses the latest history, including any revocation. To see what the history showed at an earlier position, append `--position` and its number. For example, if the grant was recorded at position 8 and revoked at position 9, append `--position 8` to check the same instant before the revocation was recorded. If you omit `--at` and keep `--position 8`, the query uses the time recorded at position 8, which may be before the grant starts.


**Lost connector key.** Keep hosts closed. The hook can still refuse calls without signing connector refusals. Check that the installed Hooks help lists `--renew-connector`. Confirm the history ID and latest head against independent records. Check the connector agent in the reviewed policy and its session in that history. Only the owner should run the following command, with the connector agent ID (the one beginning with `hooks:`), the absolute physical history path and the verified history ID.

```sh
irontrellis-hook init --renew-connector "$connector_agent" --history "$history" --history-id "$history_id"
```

**After an interruption.** Look beside the history for its filename followed by `.connector.json.pending-` and a random suffix. Treat each such file as a private key. It may be incomplete or share its contents with the active key through a hard link. Leave it private and untouched for the owner to review. Never print, edit or promote it to the active name. A successful retry can leave earlier pending files in place.

A missing key with a current session causes an announcement and an epoch advance that invalidates the old connector session. The owner then admits a new session. An already advanced epoch with no current session needs only admission. A usable current key stays in place. The command leaves your project files, approvals and grants alone. If interrupted, verify the current epoch, sessions and key before repeating. Preserve an existing unreadable key for review. Verify the new head and confirm connector signing before reopening.

### Hook connector near or past its end

The connector session ends 365 x 24 hours after setup or renewal, and nothing announces it. From then on calls are still checked, and refused calls stay refused. But two kinds of refusals are no longer recorded in the history: calls of an agent without an admitted session, and refusals under a rule whose resource comes from the tool's input, such as `ReadMcpResourceTool` in the default policy. Put the date in your calendar and renew before it. The same way works afterward.

Close the hosts first. The values for `$history`, `$history_id` and `$connector_agent` are `history`, `historyId` and `connector.agentId` in the project's `irontrellis-hook.json`. Only the owner should run these commands, one at a time. Go on only if the one before succeeded:

```sh
irontrellis --history "$history" handover "$connector_agent"
mv "$history.connector.json" "$history.connector.json.old"
irontrellis-hook init --renew-connector "$connector_agent" --history "$history" --history-id "$history_id"
irontrellis --history "$history" verify
```

The first command shows when the session ends. Your policies and grants stay as they are. Don't use `init --force` for this: it replaces your policy with the defaults.

Keep the `.old` file until `verify` succeeds. It holds the private key of a session that has ended, so delete it then. If the renewal fails, leave both files in place and see "After an interruption" above.

### Project policies for more than one host

On macOS and Linux this release can read version 1 and version 2 account records. Its installer cannot create or edit version 2. For two hosts today, use a user installation for each with separate policies and no project policy files. Each covers every project for that host. Before starting setup in an existing checkout, check for all four reserved names below. If any are present, stop and review the existing setup with `irontrellis doctor`. Do not create a second policy by hand.

The original `irontrellis-hook.json` marks the project boundary. A second host needs its own recorded project policy alongside the original. Only `irontrellis-hook.claude-code.json`, `irontrellis-hook.codex.json` and `irontrellis-hook.cursor.json` are reserved for additional hosts. A file arriving in a checkout has no approval on this account merely because it is present. An unapproved sibling stops calls in that project. Run doctor from the project and review the named file before using the host. Keep the original file in place.

An agent with shell access may start another host. That host can have wider permissions. Each host uses its own history. Neither history establishes which session started the other. Review both hosts' permissions before granting shell access.

Reading an account leaves its version unchanged. An older reader may refuse calls across the account after an upgrade.

On macOS and Linux, `init --force` can rewrite the original project file even without a preparation receipt. If the new contents differ from the policy approved for a project installation, that installation refuses calls until you review and approve it again. A reserved sibling stops setup even with `--force`. It also stops a project installation at preview or before writing. You can still remove an existing installation. Review any existing grants before repeating setup.

### Project spelling and grants

On macOS and Linux, `init` uses the project directory’s on-disk spelling for the configuration path, the preparation receipt, the initial grant and the suggested commands. This matches the project path used by `install`. For example, if the folder is named `Example` and a Mac also opens it as `example`, the grant resource ends in `/Example`.

**Keep your existing history.** The default location still depends on the project path used during preparation. Different capitalization can select a different default history on the same Mac. Check the history named in your existing configuration before preparing anything again. If you need to run `init` again, specify that history with its absolute path. Changing the spelling does not move the history or change an existing grant or approval.

On macOS and Linux, `install` requires the history’s absolute physical path. A relative `--history` can retain the capitalization you typed for the project. If `init` warns about the spelling, verify the file and its history ID. Correct only the `history` path in `irontrellis-hook.json` to match the same file on disk, then review the installation preview. Editing the configuration can make the preparation receipt show “origin unverified.”

Review earlier `repo:` resources against the physical project path, including capitalization. For a user installation without a project binding, check the physical working directory of the event instead.

**Changing directories on macOS and Linux**

The hook checks the physical working directory of each event. Suppose you approved only `/work/app` for this host. An event in `/work/app/src` is inside the project. An event in `/work/other` or a separate worktree outside `/work/app` has no matching approval. The hook refuses tool calls there, even a shell command to return to `/work/app`. Use the host’s own controls to reopen the approved directory. Review and approve a separate worktree in your own terminal before using it.

| File | Fields / role |
|---|---|
| `history.jsonl`, `.head`, `.writer-lock`, `.anchors` | History and side files |
| `history.jsonl.owner-key.json` | Owner key, mode 0600 |
| `history.jsonl.sessions/<sha256(host session id)>.json` | Session key file, 0600. Successful release removes the private key and keeps the record. |
| `history.jsonl.handovers/<sha256(host session id)>.json` | Handover record, 0600 |
| Project `irontrellis-hook.json` | Absolute history path |
| In-project state `.gitignore` | `*`, generated when init places state in the project |

### Session start notice

On an admitted session start, the Claude Code adapter can send “IronTrellis is active. It checks tool calls sent to it before Claude Code decides.” Claude Code controls how it displays this line. A warning takes priority. The hook also omits the line if there is no room alongside the opening context and briefing. Silence alone cannot establish whether a session was admitted.

The notice means that the session passed its admission check. Only tool calls that reach IronTrellis can be checked. Claude Code can still refuse a call that IronTrellis leaves to it.

The Codex and Cursor adapters supply context to the agent at session start. Neither offers this user-facing notice through its current IronTrellis integration. An admission does not show whether a tool call reached IronTrellis or whether an action ran.

### Read a handover file

The hook uses one handover file per host session. A successful write updates that file with open duties, assignees, deadlines, live grants, sessions, tenures and the SURVIVES answer. Grants do not follow a successor. The file grants no authority.

A turn stop sets `final` to `false`. A session end sets it to `true`. Both kinds of record include `endedAt`, so the timestamp alone does not tell you the session ended. The hook writes the file before it tries to release the session key. A final record alone does not confirm release. If the hook reports an uncertain release or you missed its message, check the matching host session ID with `irontrellis-hook session list` as described below.

### Inspect and release session keys

For each agent, the hook admits one session at a time. The local `check`, `session list` and `session release` commands use `--dir` as the starting directory for configuration lookup. It defaults to the working directory. A nonempty `IRONTRELLIS_HOOK_CONFIG` selects the configuration file instead. A relative override resolves from that starting directory. With no override, the search proceeds up the directory tree.

Check the agent and history in the selected configuration. Run `irontrellis-hook session list --dir <path>` to see the session records for that agent. The status describes the local record and the history. It cannot tell you whether the host is still running.

| Status | What it means |
| --- | --- |
| `live` | The key is present and the history still considers this session current. This can persist after an abrupt stop and block a new session. |
| `stale` | The key is present but the history no longer considers this session current. |
| `released` | The record remains after the private key has been removed. This label takes precedence even if the session is still current in the history. |

Find the row for the affected session. The first field after the status selects one host session. Copy the entire field in place of `<target>` below. For a simple ID, the field contains the **host session ID**. For other IDs, the field starts with `--host-id-hex=` and encodes the ID in UTF-16LE. For example, `A B` appears as `--host-id-hex=410020004200`.

The next field identifies the session in the history. It can differ from the host session ID. The last field is the key file path. For structured output, add `--json`. Each entry includes `sessionId`, `keyFile`, `current` and `released`. Use `hostSessionId` to identify the host session. If the text shows `?` or the JSON omits `hostSessionId`, skip that entry. If a record or the folder could not be checked, the command names it and exits with status 1.

Confirm that the host session has ended. If the key is still held, use the same configuration and directory for the command below. Skip rows marked `released`.

```text
irontrellis-hook session release <target> --dir <path>
```

Use `--all` in place of `<target>` only if you intend to release every held key for that agent in that history. The command prints `nothing released` and exits with status 1 when it finds no key to release. It also exits with status 1 when a record could not be checked or rewritten: it names that record, whose key may still be held, and releases the others. Release removes the private key from the local record. If that session is still current when the next session is admitted, the hook advances the control epoch and fences the earlier session.

### When a tool call reports HOOK_STILL_WORKING

On [listed installations](../../CHANGELOG.md#when-a-tool-check-takes-too-long), tool calls share a limited number of places on each route. The hook groups calls by host, project directory and configuration setting. A check holds its place while recording the result.

If you see `HOOK_STILL_WORKING`, wait for any earlier work to finish before retrying. An earlier check or recording may be overdue, or the route may be full. The same message can also appear when the hook cannot confirm that a place is available.

If the message persists when no other call is running, run `irontrellis doctor` from the same installation. Check the `run/workers` directory under the hook’s IronTrellis state directory. The hook requires `run`, `workers` and the directory for this route to be private directories owned by the account running the hook.

### When a session hook reports earlier work

On [listed direct installations](../../CHANGELOG.md#when-a-tool-check-takes-too-long), a session hook with a host session ID can check whether an earlier tool call is still recording. The wait starts at hook startup. A session start or stop can wait up to 10 seconds. At session end, Claude Code can wait up to 3 seconds. At session end on listed installations, Codex checks once without waiting.

- If a start reports [`STORE_BUSY`](REFUSALS.md#irontrellis-hook) and says it made no history or admission changes, wait for earlier work to finish and start the session again. A busy history writer or an inconclusive check can produce the same code.
- If a stop or session end says “this event went on” or “it went on,” the hook continued despite the uncertainty. Read the rest of the reply to see how the event ended. The warning alone does not confirm that recording finished or that the session was released.

### Review an installation on macOS or Linux

Run the `irontrellis-hook install` command for your host and scope without `--write`. Use your own terminal outside the host session. Keep the preview private. It can include values from your environment. For a normal installation or reinstall, read the preview in this order.

| Field | What to check |
|---|---|
| `home`, `uid`, `account` | Check the OS account that will run the host. The account record is `.irontrellis/guard/account.json` under that account’s home. Changing `IRONTRELLIS_HOME` does not move this record. |
| `old`, `proposed` | Compare the host, route, scope, project or user policy, Node runtime and package launcher. A null `old` means this proposal replaces no matching record. |
| `proposed.settings` | For a direct hook, check the host settings path. For the Claude Code plugin, check the source or script path described below. |
| `proposed.selectors`, `errorPolicy` | Check the history path and ID, captured values and whether eligible errors will defer to the host. |
| `changes` | For a direct installation, review the event changes. An empty list of host edits can still accompany an account change. |

**Continue after a typing mistake.** During installation or reinstallation with `--write`, type `review` at the second prompt to see the same proposal again. This approves nothing. Read the full review again and enter the exact confirmation phrase. A changed proposal requires a new installation review.

Press Enter or type `cancel` to stop. If you see `Canceled. Nothing was written.`, keep your prepared project. When ready, repeat only the same install command from the same directory. Skip `init`. Check the entire review before confirming. Cancellation leaves earlier approvals intact. If you saw a warning that changes may have been saved, inspect the account and host settings before retrying.

**Direct Claude Code installation.** Look for `entryScript.path` ending in `.irontrellis/guard/claude-entry`. Compare `previous` with `sha256` in that section. A null `previous` digest means the script is absent. The installer saves the account record, prepares the shared script with mode `0700`, then updates the host settings. The host runs this script by absolute path. The package launcher in `proposed.launcher.path` is one of its arguments. Keep the generated command and arguments together.

The account home must allow execution of the launcher. Neither installation nor `irontrellis doctor` starts it to check. A home directory mounted with `noexec` can prevent startup even when the file has mode `0700`. Check the mount policy with your administrator.

If your launcher has the wrong permissions or more than one hard link, the preview shows `"previous": "unverified"`. Review the path and proposed digest before confirming. The installer creates a new private file and renames it into place. Other links to the old file keep its contents and permissions. The new launcher must pass the usual checks.

If root owns `~/.irontrellis/guard/claude-entry`, `irontrellis doctor` reports `FAIL` and the installer refuses to replace the file, but a host that cannot run the hook may still let the tool call proceed.

**Account verification.** On macOS and Linux, `irontrellis doctor` reports a missing hook account file as `WARN`. If it cannot inspect the path or verify an existing file, it reports `FAIL`. An empty record gives a warning when the doctor finds the Hooks package. This can be expected after removing the last entry. Review the installation before relying on it.

**Other routes.** The Claude Code plugin uses the runtime pin in `proposed.pluginPin`. When the preview identifies a settings source, `proposed.settings` is the path in `plugin.source.path`. If `plugin.source` is null, the preview uses `plugin.files.script` instead. A readable managed setting of `allowManagedHooksOnly: true` prevents direct and plugin enrollment. The installer cannot read macOS managed preferences. If it detects a preferences file or cannot read settings, the preview shows `managedHooksWarning` for direct hooks or an enablement warning for the plugin. Check the policy with your administrator and verify activation in Claude Code. Codex and Cursor use command strings for direct installations.

**Reinstalling a project hook.** An explicit fail-open or fail-closed choice takes precedence. Otherwise, the installer carries forward a previous fail-open choice only for the same host, route and project scope. The project path and directory identity, configuration path and digest, and history path and ID must all match. Check `errorPolicy` in the preview before confirming.

**Confirm the current preview.** Add `--write`. If you used `--dry-run`, replace it with `--write`. Check the displayed proposal again before typing the requested phrase. The usual phrase starts with `install` followed by the first 12 characters of `review`. If either the old or proposed entry has fail-open enabled, it uses `fail-open`, the route and the full review digest. This also applies when turning fail-open off. Check `errorPolicy` to see which setting will take effect. Adding `--json` to this command still requires confirmation.

**Read the JSON result.** On macOS and Linux, a successful installation preview or change with `--json` prints one JSON document on standard output. Help and version requests print text. Without `--write` you get the proposed change with `written: false`. With `--write --json`, keep standard error visible and private. It carries the review, any fail-open warning and the confirmation prompt. The review may contain environment values. Leave the two streams separate.

After a successful install or reinstall, the result contains `written: true` and `settings`, the path shown in `proposed.settings`. An already correct settings file can remain untouched. For `--remove` and `--record-only` the result is the removal or policy report. If fail-open is already off, `--record-only` reports `changed: false` and `written: false` without prompting.

If a script reads the result, capture all of standard output and check the installer’s own exit status. Require both a zero exit status and a complete JSON object with the expected fields. A pipe that closes early can leave a zero exit status and incomplete output. If you requested a write and the result is missing or unclear, check the account record and host settings before trying again.

**Upgrading scripts.** In 1.0.0-rc.4 a confirmed write could print a review followed by a result on standard output. Remove logic that skips a warning or parses a second object. Read the complete result from standard output. Use a separate preview without `--write` if your script needs the proposal. A typing mistake can cause more than one review on standard error. Never merge these streams or automatically answer the confirmation prompt.

After installation, check that the host has activated the intended entries. When [removing a record](#remove-a-recorded-installation-on-macos-or-linux), the order reverses. The installer handles the host change first. The shared `claude-entry` script can remain after removal.

### Prepare a user policy on macOS or Linux

A direct user installation covers every project for that host. Choose it only if one policy suits them all. It precludes a separate project installation for the same host. The [Claude Code plugin](../../plugins/irontrellis/README.md#which-scope-to-install-at) can use both scopes with the same runtime pin and launch command.

**For a new policy**, leave the host session and use your own terminal. Create an empty directory that only you can access (mode `0700`). Keep it outside every working project and avoid any directory that contains a project. Replace `/home/operator/hook-policies/claude-code` below with its absolute physical path. For Codex or Cursor, use a separate directory and replace the agent name with `codex` or `cursor`. If you already have a user policy, skip initialization and preview your existing file.

```sh
irontrellis-hook init --agent claude-code --dir /home/operator/hook-policies/claude-code
```

`init` also writes the next owner key, `….owner-next-key.json`, beside the history it names. Move that file offline before you go on.

Skip the project installation and grant commands that `init` suggests. Its `--allow` option would grant access on the preparation directory. Keep the generated `irontrellis-hook.json` and the history it names in place. Check that you own the file and nobody else can write it. Mode `0600` keeps it private. Review the history, agent and rules before continuing.

**Preview the installation** with the absolute path to the policy file.

```sh
irontrellis-hook install claude-code --scope user --account-policy /home/operator/hook-policies/claude-code/irontrellis-hook.json
```

For the enabled Claude Code plugin, add `--plugin` to this command. Check the scope, policy, history, runtime and settings in the preview. If they match your intent, repeat the same command with `--write` and type the confirmation. Review and reinstall after a policy change. With the same host, route and user scope, a previous fail-open choice carries over only when the absolute policy path, policy digest, history path and history ID all match. Even a formatting edit changes the digest. A user installation does not approve project configuration files. An unapproved file causes a refusal. Review it before removing it to keep the user policy.

**Grant only the intended resources.** With the default write rule and only a user policy, the physical working directory determines the resource. Work in `/work/app` uses `repo:/work/app`. Work in `/work/app/src` uses `repo:/work/app/src`. A grant for the first resource alone does not cover the second. To grant access, adapt just the `irontrellis --history` line in the [grant example](../../packages/hooks/README.md#set-up-a-new-project-on-macos-or-linux). Use the history printed by `init`, your agent ID and the exact resource. Check the [resource limits](#grant-resource-limits) before applying the example to a project or subdirectory.

To check the grant for a working directory, set `history` to the history path printed by `init`. Substitute your agent ID and the exact resource.

```sh
irontrellis --history "$history" --json why --actor claude-code --action write-file --resource repo:/work/app
```

Read `answer.authorization.decision` even when the command exits 0. To check a subdirectory, repeat the query with its own resource, such as `repo:/work/app/src`. Running `irontrellis-hook check` against the policy directory uses that directory as the project, even if the input names a file under `/work/app`.

**What you can verify locally.** A [local check](#local-checks-and-host-prompts) cannot confirm that the installed host dispatches calls under the user policy. Verify the installation in the host. For session management, with `IRONTRELLIS_HOOK_CONFIG` unset, point `--dir` at the policy directory. Confirm the history and session before releasing any key.

```sh
irontrellis-hook session list --dir /home/operator/hook-policies/claude-code
```

### Check the Claude Code installation on macOS or Linux

Run the read-only report for the directory you want to check. Replace `/work/app` with that directory.

```sh
irontrellis-hook choose --status --dir /work/app --json
```

**Read `files` even when the command exits 0.** A completed report can give any of these results.

| `files` | What to check |
|---|---|
| `match` | The selected record passed the local file checks. They know Node by its path and file number, not its content. Verify activation in Claude Code separately. |
| `no matching record` | No recorded route matched this directory. Check the directory and scope before installing. |
| `unverified` | The checks could not finish or a file did not match. Inspect the installation with `irontrellis doctor` before relying on it. |

`recorded` can still show `route`, `scope` and `failOpen` when `files` is `unverified`. The report shows at most one record. A null value means it could not identify one. For a shared plugin, a matching project policy takes precedence over the user policy.

For a direct hook, `managedHooksWarning` means the check stopped because it could not verify the managed policy. A local `remote-settings.json` cache or a macOS managed preferences file can cause this even after installation succeeds. The short status line can still show the recorded route. Check the policy with your administrator and verify activation in Claude Code.

The older `legacyChoice` is informational. The `preview` field suggests a next step, even if no record matched. The report leaves `activation` at `unchecked`.

For a short reminder, use `irontrellis-hook statusline --dir /work/app`. This shows the recorded choice without the full file comparison or a session admission check. Without `--dir`, the status line takes the first nonempty path from `workspace.current_dir`, `cwd` and `workspace.project_dir` in the input. It falls back to the working directory.

### Turn off fail-open without reinstalling on macOS or Linux

Preview the change for the recorded host, route, scope and exact original absolute path. This example selects a Claude Code plugin project. Omit `--plugin` for a direct hook. For user scope, replace the project options with `--scope user --account-policy <file>`.

```sh
irontrellis-hook install claude-code --plugin --scope project --dir /work/app --no-fail-open --record-only --json
```

Check `location` and `priorFailOpen`. If `changed` is false, fail-open is already off and no write is needed. If `changed` is true, `failOpen: false` is the proposed setting. The preview still says `written: false`.

To apply the change, add `--write` or replace `--dry-run` with `--write` in your own terminal outside the host. Review the prompt and type `fail-open`, the route and the full review digest, separated by spaces. Check for `written: true` after confirmation. The command changes only the account record.

### Errors that fail-open can let through

**On macOS and Linux,** if `failOpen` is on for a recorded installation, a tool call that meets one of these errors goes to the host's own permission check instead of being refused. Cursor still refuses.

| Code | Meaning |
|---|---|
| `READ_UNAVAILABLE` | The history, its key file or its pinned head can't be read |
| `FILE_UNAVAILABLE` | A file that the hook needs can't be used |
| `STORE_BUSY` | Another process holds the writer lock |
| `HISTORY_CONFLICT` | Another writer changed the history meanwhile |
| `WITNESS_UNAVAILABLE` | A remote witness can't be reached, or doesn't hold the latest head yet |
| `CAPACITY_CONTROL_ONLY` | The history is full for new work |

Every other error refuses the call, and so do signs of tampering, invalid input and the hook's own deadline.

**On Windows `failOpen` in the project file reaches further.** It also covers input that the hook can't read (`HOOK_INPUT_INVALID`), a damaged or empty history (`INVALID_HISTORY`, `HISTORY_EMPTY`), a key that can't be used (`KEY_UNAVAILABLE`) and errors that the hook doesn't know. These still refuse: a protective rule, a DENY, a history that is read-only, a configuration that can't be loaded, and signs of tampering such as `ROLLBACK_DETECTED` or `WITNESS_SPLIT_VIEW`. If you want none of this, leave `failOpen` off, which is the default.

### If every call is refused

On macOS and Linux, the installed entries refuse every tool call when they cannot start the hook. That happens, for example, when the npm package was uninstalled first.

1. Run `irontrellis doctor` in your own terminal, outside the host.
2. If the package is gone, install the same version again.
3. Install the hook again, or [remove it](#remove-a-recorded-installation-on-macos-or-linux). To uninstall the package, remove the hook first.

Keep a copy of the owner key, `<history>.owner-key.json`, where the agent cannot read it. `irontrellis-hook init` sets up no recovery policy. If the key is lost, nobody can change the grants of that history or admit a session.

### Remove a recorded installation on macOS or Linux

Preview the removal in your own terminal outside the host session. Use the recorded host, route, scope and exact absolute path. For example, these previews select different records.

```sh
irontrellis-hook install codex --remove --scope project --dir /work/app
irontrellis-hook install claude-code --remove --plugin --scope user --account-policy /home/operator/hook-policies/claude-code/irontrellis-hook.json
```

Omit the route option for a direct hook. Use `--plugin` for a Claude Code plugin or `--client` only to remove an existing client record. You can add `--dry-run` or `--json` to a preview. Keep changes to the error policy, `--record-only` and lock review separate.

Check the selected entry, paths, events and any remaining policies. Add `--write` or replace `--dry-run` with `--write`. Type the requested confirmation. For the first example, type `remove codex project`. The command saves the host change before removing the account entry. Removing the last entry leaves an empty account record. Keep the record in place. Removal keeps the project's history and records. By default they are under `~/.irontrellis`.

Uninstalling the package afterwards deletes none of these either:

| Still on the disk | What it holds |
|---|---|
| The folder with the history, by default `~/.irontrellis/projects/<hash>/` | The history, its side files, the owner key and any next key, session keys that were not released, and handover records |
| `~/.irontrellis/guard/` | The account record `account.json` and the shared `claude-entry` script |
| `~/.irontrellis/operator-records/` | This account's operator records |
| `irontrellis-hook.json` in the project | The hook's settings |

The keys stay as sensitive as before. Keep the history for as long as you may have to show it.

**Read the removal report.** The preview shows `written: false`. A completed removal shows `written: true`. The `removed` field identifies the proposed removal, and `remaining` counts all account entries that would remain across hosts. For a direct entry, check `hostChange.action` and `hostChange.events`. Keep the report private because it includes the selected record’s captured settings.

**Missing or re-created project.** Use the same `--remove` command and original path. If `hostChange.project` is `absent` or `recreated`, the installer treats the recorded handlers as absent. Confirming removes only the selected account entry. The installer leaves any plugin pin in place. In those two cases, the installer leaves the settings file alone. Check `hostChange` before confirming. The installer compares the device and inode numbers. If the file system reuses the same inode on the same device, the installer cannot distinguish the new directory from the recorded one. Run `irontrellis doctor` and review any handler left without a matching record. The separate `--record-only` option turns off fail-open and keeps the entry.

**Shared Claude Code plugin.** Removing one of several policies keeps the shared launcher and runtime pin. Check `hostChange.policies` for the remaining plugin policies. If `hostChange.nextPolicyForRemovedScope` names a policy, treat it as a candidate. Removing the record leaves the project configuration in place. A nearer unapproved configuration prevents a remaining policy from applying. [Check the affected directory](#check-the-claude-code-installation-on-macos-or-linux) again after removal.

Before removing the last plugin policy, disable `irontrellis@irontrellis` in Claude Code. Check both user and project settings, especially if the project inherited a user setting. Removal requires explicit local evidence of disablement. It removes the operator pin and leaves the marketplace and managed files alone.

**If removal stops.** Removal stops if the original project path now points to a file or is a symbolic link. It also stops if a parent directory has become a file. Keep the account record intact and review the path with its owner.

For a direct entry, `disableAllHooks: true` in the recorded settings can prevent an exact match even when every handler is present. Review the settings with the host stopped. Keep any required restriction in place. For the last plugin policy, uninstalling the plugin can erase the explicit disabled setting. Absence alone does not confirm disablement. Check the user and project settings for an explicit `false` choice before retrying. Keep the account record intact.

**After an interruption.** Check the host settings and run `irontrellis doctor`. If the account still lists a direct entry and all its handlers are gone, preview the same removal again. A partial or changed handler set requires manual review. If a lock remains, use `irontrellis-hook install --break-stale-lock` to review it. Confirm the installer has stopped before clearing the lock. Check host activation separately after any change.

### Local checks and host prompts

**Read the verdict before acting on a local check.** With `--json`, read `verdict` and `reason` from standard output. In text output, the first word is the verdict in uppercase. A completed local check exits with status 2 for `deny` and 0 for `allow`, `ask` or `defer`. An exit status of 0 alone does not mean the tool was approved. If the command returns no decision, check standard error before continuing. The host event can use different exit codes.

The host name in `irontrellis-hook check` does not select a policy. The command uses the configuration it finds. If you run `irontrellis-hook check codex update_plan` with a configuration that names `claude-code`, the command reports both names on standard error and checks `update_plan` against that configuration. The notice also appears with `--json`, leaving standard output for the decision. Check `--dir` and `IRONTRELLIS_HOOK_CONFIG` before relying on the result. A configuration without a `protocol` field gives no such notice.

On macOS and Linux, `check` matches grants against the physical path of the selected configuration directory. If its spelling differs, the command prints `checked as <physical path>` to standard error, including with `--json`. For example, on a case-insensitive Mac, if the directory is named `Example`, using `--dir /work/example` prints `checked as /work/Example` and gives the same result as this command.

```sh
irontrellis-hook check claude-code Write --dir /work/Example --input '{"file_path":"/work/Example/example.txt"}' --json
```

A nonempty `IRONTRELLIS_HOOK_CONFIG` takes precedence over the directory search. The message describes the local check only. It leaves the history and the host’s project path unchanged. A host using different capitalization can still get a different decision. After `RESOURCE_NOT_ALLOWED`, compare the selected configuration, history and granted resource before changing a grant. You can repeat the local check without preparing the project again.

`irontrellis-hook check` uses the local configuration directory for the project and working directory. It skips the session check and treats the event as able to ask. For example, in a project prepared with the default Codex policy, `irontrellis-hook check codex ProjectSummary` starts its answer with `ASK` and exits with status 0. The policy has no rule for this example tool. Codex's `PreToolUse` event cannot ask, so the hook uses `askFallback` instead. Its default is `deny`. The other setting is `allow`.

| Event | How the hook handles an `ask` decision |
|---|---|
| Claude Code `PreToolUse` | Requests a prompt |
| Codex `PreToolUse` | Uses `askFallback` |
| Cursor `beforeShellExecution` and `beforeMCPExecution` | Requests a prompt |
| Cursor `preToolUse` | Uses `askFallback` for decisions it handles itself. It leaves `Shell` and MCP calls to their separate events. |

`policy.unmapped` defaults to `ask`. Setting it to `deny` refuses an unmapped tool directly. The engine can also return `INDETERMINATE` with `INVALID_INPUT` or `UNSUPPORTED_VERSION`. Those two results use the same prompt rules. An unreadable hook event is a separate input error.

A new `init` writes these rules for Claude Code's built-in tools. An existing project keeps the rules in its own file until `init --force` rewrites that file.

| Answer | Tools |
|---|---|
| Checked against the grants | `Bash`, `PowerShell`, `Monitor`, `Write`, `Edit`, `NotebookEdit`, MCP tools, `ReadMcpResourceTool` |
| Left to Claude Code's own permissions | `AskUserQuestion`, `CronList`, `EnterPlanMode`, `ExitPlanMode`, `Glob`, `Grep`, `ListAgents`, `LSP`, `Read`, `ReadNotifications`, `ReportFindings`, `SetGoal`, `StructuredOutput`, `SubagentHandback`, `TaskCreate`, `TaskGet`, `TaskList`, `TaskStop`, `TaskUpdate`, `TodoWrite`, `ToolSearch`, `WaitForMcpServers`, `WebFetch`, `WebSearch` |
| A prompt on every call | `Agent`, `Artifact`, `ClaudeDesign`, `CronCreate`, `CronDelete`, `EndConversation`, `EnterWorktree`, `ExitWorktree`, `ListMcpResourcesTool`, `OfferChromeSetup`, `Projects`, `propose_skills`, `PushNotification`, `ReadMcpResourceDirTool`, `RemoteTrigger`, `REPL`, `ScheduleWakeup`, `SendFeedback`, `SendMessage`, `SendUserFile`, `SendUserMessage`, `ShareOnboardingGuide`, `ShowOnboardingRolePicker`, `Skill` (except IronTrellis's own), `Workflow`, and any tool that has no rule |

`Agent` starts a subagent; older Claude Code versions call it `Task`, which is left to Claude Code. The request for a prompt is the same in every permission mode. Where no prompt is possible, as in an unattended `claude -p` run, expect a refusal. This comes from reading Claude Code 2.1.333, not from a test run.

One MCP server can need two `call-mcp` grants. `ReadMcpResourceTool` is checked with the server's name as configured. An MCP tool call is checked with the name inside the tool's name, where Claude Code replaces every character other than a letter, a digit, `_` and `-` with `_`. For a server named `files.example` the resources are `mcp:files.example` and `mcp:files_example`.

`decisions.onAllow` controls authorized actions and `decisions.onReadOnly` controls read-only tools. Both default to `defer`, which leaves the decision to the host. When the hook answers `allow` for an authorized or read-only call, do not rely on a host prompt. Cursor receives the same `permission` value for `defer` and `allow`. That value alone cannot tell you whether Cursor will prompt. See [host differences](../../packages/hooks/README.md#hosts).

## Witness commands and policy

```sh
irontrellis witness add https://witness.example.com --verifier-key '<selected verifier key>' --token <token> [--mode sync] [--quorum <n>] [--require-on-open] [--max-unwitnessed <n>]
irontrellis witness status
irontrellis witness sync
```

A token typed here stays in the shell's history and is visible to other programs while the command runs: [how to give it](../WITNESS.md#5-connect-a-history-and-choose-policy).

`add` checks the selected verifier key, registration, prefix and availability of signatures for needed key events before writing. Refusals are `WITNESS_REJECTED`, `KEY_UNAVAILABLE`, `ROLLBACK_DETECTED` or `WITNESS_UNAVAILABLE`; `--allow-offline` binds an unreachable witness and registers later. `init --witness <url> --verifier-key <key> [--token <token>]` binds at creation. HTTPS is required, except for a loopback address or with an explicit `--allow-insecure-http`. Whether an answer is the witness's latest is checked with signatures bound to a fresh nonce.

`IRONTRELLIS_WITNESS_POLICY=<absolute path>` selects a minimum policy, e.g. `{ "witnesses": [{ "url": "…", "verifierKey": "…" }], "requireOnOpen": true }`. Each witness may also carry a token. Opens with witness checks merge the minimum by adding witnesses and raising requirements. An unusable file gives `WITNESS_UNREADABLE` with reason `WITNESS_POLICY_UNREADABLE`.

For [macOS and Linux hook installations](witness-policy.md#54-an-out-of-band-minimum-policy-irontrellis_witness_policy), set the variable in your terminal before preview and confirmation. Verify the path and digest. Reinstall after changing the path or contents, adding a minimum or removing it. A change to the host environment alone has no effect on that selection.

On POSIX, use a file owned by the operator or root, mode 0600 or 0644, in a directory the agent cannot change. On Windows, have an administrator check the access lists of the file and its folder.

`async` is the default mode. `sync` submits before returning, after the local append; an unreachable witness does not fail the write and its statement stays queued, while rollback or split-view evidence throws. Inspect the returned state rather than infer every event is witnessed on return. See [WITNESS §5](../WITNESS.md#5-connect-a-history-and-choose-policy). `maxUnwitnessedEvents` defaults to 1000.

`verify --no-remote` skips consultation; `--allow-unreachable-witness` accepts an outage as a note. `witness sync` needs an owner key. Side-file writes use `<history>.witness.json.lock`; malformed side state is `WITNESS_STATE_UNREADABLE`. `<history>.rotation.pending.json` stores a sealed prepared rotation and blocks writes with `ROTATION_PENDING`. `<history>.key-event-<position>.bundle.json` holds signed data, never a private key. Retired key archives can be needed even for a witness added later.

## Rotation outcomes and offline delivery

| Outcome / command | Meaning |
|---|---|
| `ROTATION_NEEDS_WITNESSES` | Preflight failed before preparation |
| `ROTATION_ABORTED` | No witness accepted, every refusal definite; no local event appended |
| `ROTATION_OUTCOME_UNKNOWN` / `ROTATION_PENDING` | Prepared record retained; an owner command asks the witnesses, delivers it again where needed, and appends it once one records it. It discards it once every one has decided against it, or when a new key file is gone and no witness holds it. Hooks and the gateway leave it alone and are refused meanwhile: run `irontrellis witness sync` |
| `ROTATION INCOMPLETE` / `REMOTE_WITNESS_ROTATION_INCOMPLETE` | Local rotation recorded, some bound witness still lacks it |
| `owner rotate-key --emergency --next-key <file> --reason "key compromise"` | Local-first rotation; queues missing delivery. A committed-key rotation can supersede the retired key's later witness heads; without that commitment conflict may require a successor |
| `irontrellis owner export-key-events [--since <position>]` | One bundle per rotation, including commitment-only rotations; each rotation already writes its own bundle |
| `irontrellis-witness import-key-events --data <dir> <bundle>… [--json]` | Offline import, oldest first, server stopped; takes server lock |
| `POST /v1/admin/key-events` with admin bearer token and JSON bundle | Running-server import; same checks as network delivery |
| `irontrellis witness remove <old-url>` | Owner-signed unbinding; older copies still name that witness |

`MAX_UNWITNESSED` pauses writes, not reads. `REGISTRATION_REFUSED` is sticky until corrected policy; `REGISTRATION_DENIED` means a witness denied a registration it signed. `WITNESS_SPLIT_VIEW` reports inconsistent logs. `WITNESS_AHEAD`/`WITNESS_FORK` and equivocation warnings require investigation. `REMOTE_WITNESS_SUPERSEDED` warns that a pre-rotated rotation overrode old-key heads; `NO_NEXT_KEY_COMMITMENT` identifies an uncommitted epoch. Offline import reports `IMPORTED`, `ALREADY RECORDED` or `REFUSED` with the per-file code; forged or altered signatures are refused. A bundle includes the rotation-head statement and, when supersede may be needed, a `chain` from the last head known at that witness. Exact bundle validation is in [WITNESS](../WITNESS.md).

```sh
curl -X POST -H "Authorization: Bearer <admin token>" -H "content-type: application/json" --data-binary @<bundle> https://witness.example.com/v1/admin/key-events
```

## Windows-specific contracts

- POSIX key/config/policy mode checks do not apply. Set inherited ACLs on the folder before key creation, e.g. `icacls … /inheritance:r /grant:r "<account>:(OI)(CI)F"` (`irontrellis doctor` prints the commands for a history): a new key file, also after a key change, takes the folder's list, not one set on the old file; policy writes are administrator-only and reads available to the agent.
- `IRONTRELLIS_WITNESS_POLICY` must be drive-qualified or UNC. Gateway upstreams name an executable such as `node.exe`, not `.cmd`/`.bat`.
- Witness shutdown handles Ctrl+C, Ctrl+Break and console close. Forced termination relies on fsync before acknowledgement plus torn-tail/stale-lock recovery. There is no SIGHUP; admin-token reload defaults to 5 seconds (`serve --reload-interval`).
- An ordinary replacement on Windows allows three seconds of waiting between retries after a sharing violation; a failed pin replacement is `WRITE_UNCONFIRMED`.
- **Key rotations.** Windows does not let a program replace a file another program has open, so a key rotation with signed dispositions is published by `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` (`-NoProfile -NonInteractive -NoLogo -Command` and one constant text), started without a shell from `System32` with only `SystemRoot`, `PSModulePath`, a private `TEMP`/`TMP` and the files' identities. It runs with the user's own rights and makes Windows' one-step replace; a check that it can work (PowerShell in full language mode, a local NTFS disk, the right to replace, no access list of the file's own) runs before any witness is asked. If a file is in use, the rotation tries again and stops retrying at 10 seconds. One attempt can take longer. Every refusal is `READ_UNAVAILABLE` `[ROTATION_PUBLICATION_BLOCKED]` with a token and a stage ([REFUSALS](REFUSALS.md)). An antivirus exclusion should cover the history's folder. A reader that does not share deletion, such as the Python reader's `open()`, blocks a rotation while it has the file open. Windows writes a Warning-level script-block event (4104) for each helper run, and security software may flag it ([known issue 119](../records/KNOWN-ISSUES-r4.md)).
- **The approval.** Before the first such rotation an administrator runs, in a terminal opened as administrator, `irontrellis windows approve-helper --history <file>` (`--once` for one rotation; `--account <name>` when the administrator's account is not the one that changes the key: the refusal names it; `--any-account` for every account). That step writes only the approval under `HKLM\SOFTWARE\IronTrellis\WindowsHelper\Approvals` and, when neither exists, creates `%ProgramData%\IronTrellis\operator-records`; it runs with the approving account's environment. The approval is tied to the helper text: a release that changes the helper asks again. `irontrellis windows revoke-helper` writes a dated tombstone, which takes effect at the next rotation and never stops one already under way; `irontrellis windows helper-status` and `irontrellis doctor` show the state, and doctor names the audit setting that makes Windows log an administrator's approval (Advanced Audit Policy > Detailed Tracking > Audit Process Creation (Success)). The approval is a record that an administrator knew about and allowed the helper, not a security control: the helper runs with the user's own rights and does only what that user could do. Without an approval a rotation is refused, naming the command, before any witness is asked. IronTrellis's own approval prompt is off in this release.
- **Operator records.** Approvals, refusals and their use are also recorded, one file per Windows account, in `%ProgramData%\IronTrellis\operator-records`: every account can read every file and no account can change another's. The records are advisory and not tamper-evident, are kept per machine, and are not part of a history or its backups. With `--json`, `recorded: false` from `approve-helper` or `revoke-helper` means that the record was not written or could not be confirmed; `notRecorded` says which. The approval or the revocation itself stands.
- A CRLF-converted history still verifies; a byte-order mark is refused. A witness `log.jsonl` with CRLF is refused until restored to LF.

Count these Windows rules as CI-tested only after the Windows CI job's first passing run ([PLATFORMS](../PLATFORMS.md)). They have not been tried in production.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
