# @ramex-labs/irontrellis-hooks

`irontrellis-hook` checks Claude Code, Codex and Cursor calls against recorded grants, admits sessions and records handovers in a signed history.

## Read this first: the same-user limit

**A run-shell grant can give the agent owner authority.** Code running as your user can read your key and sign grants that verify. Granting shell access at setup requires `--i-understand-same-user-risk`. To require human approval for each signature, configure a [signer](../../docs/reference/custody-signers.md). Without an approver it refuses every request.

Session admission needs one owner key or signer reference in `<history>.owner-key.json`. Offline keys and multisignature policies prevent admission. SessionStart refuses before fencing an earlier session (`CONTROL_AUTHORIZATION_INVALID`).

For guide links, find `version` in this package’s `package.json`, select [tag `v<version>`](https://github.com/zerohourzulu/irontrellis/tags) and open `packages/hooks/README.md`.

## Upgrade

**Upgrading means reinstalling.** Keep the history and configuration. Skip `init` on prepared projects. Repeat installation after changing the runtime or approved configuration.

| Platform | Reinstallation |
|---|---|
| macOS and Linux | [Preview each entry](../../docs/reference/operator-integrations-platforms.md#review-an-installation-on-macos-or-linux) in your own terminal outside the host. Check paths, policy, history, previous entries and captured values. Keep the preview private. Add `--write` and type the confirmation after review. Old entries may run the old version. |
| Windows | Preview with `irontrellis-hook install <agent> --dir <project> --dry-run`. After review, replace `--dry-run` with `--write`. Project settings can affect startup and policy selection. See [issue 77](../../docs/records/KNOWN-ISSUES-r4.md). |

On macOS and Linux, `init` grants use the project’s on-disk spelling. Match it in `repo:` resources. [Local checks](../../docs/reference/operator-integrations-platforms.md#local-checks-and-host-prompts) report spelling changes.
## Set up a new project on macOS or Linux

For user scope, [prepare a user policy](../../docs/reference/operator-integrations-platforms.md#prepare-a-user-policy-on-macos-or-linux). For the [Claude Code plugin](../../plugins/irontrellis/README.md#which-scope-to-install-at), verify activation in Claude Code, especially after “plugin enablement unverified for this host version.”

`init` shows names that [stay in the history](../../docs/SECURITY.md#7-storage-privacy-and-older-formats). `--connector-name desk-1` keeps the computer's name out.

Check the project and its parent folders before granting trust. A trusted project can run its own hooks as your account before IronTrellis starts. Keep unknown folders untrusted.

The preview and `irontrellis doctor` compare project history, history ID and policy fields with the applicable account policy. A private receipt beside the history shows only that this account ran `init`. If you see “origin unverified,” inspect the project file before approval.

`irontrellis doctor` and manual grants also need `npm install -g irontrellis@next`.

```sh
npm install -g @ramex-labs/irontrellis-hooks@next
cd /work/app
irontrellis-hook init --agent claude-code --allow write-file --expires +7d
irontrellis-hook install claude-code --scope project --dir /work/app
```

This setup keeps the owner key on disk: [experiments only](../../docs/COMMISSIONING-DISCLOSURE.md#3-where-the-owner-keys-live). Move the next key (`….owner-next-key.json` beside the history) offline. After review:

```sh
irontrellis-hook install claude-code --scope project --dir /work/app --write
irontrellis-hook check claude-code Write --input '{"file_path":"/work/app/a.txt"}'
irontrellis-hook check claude-code Bash --input '{"command":"npm test"}'
```

Answers: `DEFER … ALLOW`, then `DENY  ACTION_NOT_ALLOWED`.

Unset `IRONTRELLIS_HISTORY` before `install`. `init` prepares `irontrellis-hook.json` and creates a format-2 history, owner key, agent, role, appointment and connector session under `~/.irontrellis/projects/<hash>/` (0700). Without `--allow`, [check resource limits](../../docs/reference/operator-integrations-platforms.md#grant-resource-limits) before granting manually.

```sh
irontrellis --history '/path/that/init/printed/history.jsonl' grant g1 --to claude-code --actions write-file --resources repo:/work/app --expires +7d
```

`init --history <file>` reuses a format-2 history with the same owner and controller; a legacy or format-1 one must be migrated first.

For the enabled [Claude Code plugin](../../plugins/irontrellis/README.md), add `--plugin` to both install commands. For Codex or Cursor, replace `claude-code` with `codex` or `cursor`. For Cursor, replace `Bash` with `Shell`. Check host settings before starting a session.

## What happens at each event

**Claude Code session notice.** If you see “IronTrellis is active,” the session passed its admission check. The notice doesn't say that a call was checked or an action ran, and silence tells you nothing ([details](../../docs/reference/operator-integrations-platforms.md#session-start-notice)).

| moment | what the hook does | writes |
|---|---|---|
| session start | Creates the agent, role and appointment if missing, but does not appoint an agent again after the owner unappointed it (`HOOK_AGENT_UNAPPOINTED`); admits `session:<host session id>` with a fresh key in `<history>.sessions/` (only the public key enters the history). A second session of the agent is **not admitted** until the first ends or is released; one started after that is admitted and fences it. After the opening context, the reply carries a short briefing for the agent (at most 1,500 characters): alarms, open items, counts and its own refused requests since its last session. It holds no account name, no recorded text such as a comment or a witness's name, and only codes this release knows; it never changes the admission. | admission (and epoch advance); a briefing line in the operator-record store |
| tool call | After protective rules and session checks (`SESSION_NOT_FOUND`, `SESSION_FENCED`, `SESSION_EXPIRED`), the policy maps tools to actions and resources. By default, read-only tools and ALLOW defer to the host. DENY refuses. INDETERMINATE refuses except for `INVALID_INPUT` and `UNSUPPORTED_VERSION`, which request a prompt. Unmapped tools default to `ask`. [Events that cannot ask](../../docs/reference/operator-integrations-platforms.md#local-checks-and-host-prompts) use `askFallback` (default `deny`). | a refusal for a deny by the grants, a refused INDETERMINATE, or a call without a session (below); none in the history for a protective-rule deny; for every other deny, a line in the operator-record store (below) |
| stop / session end | Tries to save a [handover](../../docs/reference/operator-integrations-platforms.md#read-a-handover-file) with open duties, live grants, sessions and tenures. Only session end attempts key release. Check [`session list`](../../docs/reference/operator-integrations-platforms.md#inspect-and-release-session-keys) if unsure. Revokes nothing. | handover file and, on release, an updated key record |

**`--max-transactions` and budgets [limit no hook call](../../docs/reference/operator-integrations-platforms.md#budgets-dont-count-hook-calls).**

Consolidate grants if proofs exceed the output limit (`OUTPUT_LIMIT_EXCEEDED`). Keep clocks synchronized. A history ahead of this host blocks side effects (`CAUSAL_TIME_INVALID`, or `CLOCK_AHEAD_OF_READER` past 300 seconds).

With `allow`, don't rely on host prompts. On macOS and Linux, `failOpen` applies only to [eligible errors](../../docs/reference/operator-integrations-platforms.md#errors-that-fail-open-can-let-through) after input, installation, policy and signer checks pass. Invalid input, configuration failures, tampering, protective refusals and deadlines still block. Cursor still refuses.

## Refusal records

Verdict first, then the record:

| deny | recorded as |
|---|---|
| by the grants, when the rule's resource renders tool input (`${file_path}`, `${command}` …) | a CONNECTOR refusal: the template and a sha256 of the rendered request (the text stays in a deletable side log, `<history>.refusals.rendered.log`) |
| by the grants, otherwise | a CORE (or BUDGET) refusal signed by **the agent's own session**; replay decides it again |
| of an agent with no current session | a CONNECTOR refusal |
| by a protective rule (`PROTECTED_PATH`, `UNCHECKABLE_INPUT`, `PROTECTED_COMMAND` or `PROTECTION_FAILED`) | nothing in the history (not even a count): those rules decide before the history is opened |
| a denial outside the history, including a spooled refusal | one unsigned local diagnostic after the reply, on a best-effort basis. For `HOOK_TIME_LIMIT`, `HOOK_STILL_WORKING` and `HOOK_NO_ANSWER`, a short helper makes the attempt. [Known issue 103](../../docs/records/KNOWN-ISSUES-r4.md). |

When an account hook on macOS or Linux refuses input with `HOOK_INPUT_INVALID`, look for `errorReason` in the local `malformed-input` diagnostic. The host receives the same message for all six reasons.

| `errorReason` | What to check |
|---|---|
| `INPUT_UNREADABLE` | The hook could not read standard input. Check how the host starts the hook. |
| `INPUT_NOT_UTF8` | Send UTF-8 text. |
| `INPUT_NOT_JSON` | Send one complete JSON value. |
| `INPUT_NOT_OBJECT` | Send an object at the top level. |
| `MISSING_SESSION_ID` | Check `session_id`. Cursor checks `conversation_id` first and accepts `session_id` as a fallback. |
| `INVALID_EVENT` | Check the event fields and the absolute working directory. |

[Recording, signatures and the spool](../../docs/reference/operator-integrations-platforms.md#hook-refusal-records-and-timing).

## Configuration: `irontrellis-hook.json`

On macOS and Linux, of our commands only `irontrellis-hook install` writes `<account home>/.irontrellis/guard/account.json`. The OS supplies the home. The record alone selects `failOpen` (default false). The hook refuses unrecognized entries, unapproved project files and missing or changed bindings.

| Scope | Policy selection |
|---|---|
| Project | Approve the physical directory, configuration path and digest. [Leaving approved projects](../../docs/reference/operator-integrations-platforms.md#project-spelling-and-grants) can block even a return command. |
| User | [Prepare a user policy](../../docs/reference/operator-integrations-platforms.md#prepare-a-user-policy-on-macos-or-linux) you own outside all projects. An unapproved project configuration blocks use. After review, you can remove that file to keep the account policy. |
| Resource paths on macOS and Linux | After reinstalling, `${cwd}` and relative inputs use the physical working directory. Check grants that depend on an alias. `${project}` uses the nearest approved project root, or the physical working directory for a user policy alone. |
| One handler per host and physical project | A user installation covers all projects. For direct hooks, choose user scope or separate project installations. |
| Two hosts in one project | A host without its own IronTrellis entry is not checked. On macOS and Linux, the doctor can warn when it detects a host without an applicable entry (`HOOKS_HOST_NO_ENTRY`). Check activation in each host even if no warning appears. On macOS and Linux, use a user installation for each host, with its own policy file and no project file. Each covers every project for its host. If one host is installed for the project and the other for the user, the one installed for the user refuses every call in that project. See [known issue 152](../../docs/records/KNOWN-ISSUES-r4.md) for the commands. |
| One plugin with two policies | One Claude Code plugin can use both scopes with the same runtime pin and launch command. Project policy takes precedence. |
| Existing entries | Each handler answers. A direct hook's policy takes precedence over the plugin's. Within a route, a project entry takes precedence over a user entry. Check `HOOKS_ENTRY_OVERLAP` in the doctor report. |
| JavaScript helpers | `install` edits host settings, `hookCommand` builds a shell command and `runHook` uses local configuration in your process. These helpers do not provide the account-bound installation or its protections. On macOS and Linux, use `irontrellis-hook install` with `--scope project` or `--scope user` and keep its generated entries intact. |
| Reinstalling on macOS and Linux | A previous fail-open choice carries over only if the host, route, scope, policy path and digest, history path and history ID all match. Project scope also requires the same directory path and identity. |
| Windows | Earlier lookup through `IRONTRELLIS_HOOK_CONFIG` or upward search. The project file selects `failOpen`. A read-only history still blocks tool calls with `failOpen` enabled. Use the successor of a migrated history or migrate a legacy or format-1 file. See [known issue 77](../../docs/records/KNOWN-ISSUES-r4.md). |

On macOS and Linux, if you mistype the installation phrase, type `review` at the next prompt to see the proposal again. Press Enter to cancel. After a confirmed cancellation, repeat the install command.

Check `errorPolicy` in the preview. To change it, choose an option below.

| Route | Defer eligible errors to the host | Restore refusal |
|---|---|---|
| Direct hook | `--fail-open` | `--no-fail-open` |
| Claude Code plugin | `--plugin --fail-open` | `--plugin --no-fail-open` |

To turn off fail-open without reinstalling on macOS or Linux, use `--no-fail-open --record-only`. Use the same host, route, scope and exact recorded absolute project or policy path, even after a move. Preview a direct hook change with

```sh
irontrellis-hook install claude-code --scope project --dir /work/app --no-fail-open --record-only
```

Review the entry, then repeat with `--write` in your own terminal. Type the confirmation to update the account record. This leaves host settings and policy files untouched. Enabling fail-open requires a full installation review.

Start with the file that `irontrellis-hook init` writes. This shortened Claude Code example omits the domain and some rules. Keep your own history path, full `historyId` and connector ID.

```json
{
  "version": "irontrellis-hook-config/1",
  "history": "/home/you/.irontrellis/projects/3f1c9a0b7d2e4c61/history.jsonl",
  "historyId": "0x…",
  "owner": "principal:owner", "controller": "controller:irontrellis-hook",
  "agentId": "claude-code", "roleId": "role:coding-agent", "protocol": "claude-code",
  "connector": { "agentId": "hooks:build-host" },
  "sessionTtlMs": 86400000, "askFallback": "deny", "failOpen": false,
  "decisions": { "onAllow": "defer", "onReadOnly": "defer" },
  "policy": {
    "sideEffecting": [
      { "tool": "Bash",   "action": "run-shell",  "resource": "repo:${project}" },
      { "tool": "Write",  "action": "write-file", "resource": "repo:${project}" },
      { "tool": "mcp__*", "action": "call-mcp",   "resource": "mcp:${server}" }
    ],
    "readOnly": ["Read", "Grep", "Glob", "WebSearch"],
    "unmapped": "ask"
  }
}
```

| Field | How the hook uses it |
|---|---|
| `historyId` | `init` records the first record’s hash as `0x` followed by 64 lowercase hexadecimal digits. The hook refuses a file with a different first record hash (`HISTORY_IDENTITY_MISMATCH`). |
| `policy.readOnly` | The hook checks these tool names before the action rules. |
| `policy.sideEffecting` | The first matching rule wins. Its `resource` template can use `${project}`, `${cwd}`, `${tool}`, `${server}`, `${mcpTool}` and top-level string fields of the tool input. For example, `mcp__calendar__list` gives `mcp:calendar` with the rule above. |
| `enforceFromReadOnlyHistory` | Set this by hand only to enforce from a never-migrated legacy or format-1 history. Each open warns. The hook admits no session and refuses calls at the session check (`FORMAT_READ_ONLY`). The hook cannot open a fenced history for enforcement. |

## Protective rules

They run first and cannot be configured away. [What they refuse](../../docs/reference/hooks-protective-rules.md). The hook checks registered paths and known file names, so it can miss gateway keys such as `worker-1.key` and `gateway-1.key` or a key you named with `irontrellis session admit --new-key`. Keep these keys outside every folder the assistant works in and run the gateway under its own operating system account.

The rules match text, so a variable, an alias or an earlier script gets past them; the boundary is owner-key custody.

## Hosts

Claude Code and Codex deferrals exit 0 with empty stdout and a reason on stderr.

| Host | Project file for direct installation | Events | Ordinary tool decisions |
|---|---|---|---|
| Claude Code | `.claude/settings.json` | `SessionStart`, `PreToolUse`, `Stop`, `SessionEnd` | For `deny`, the hook writes the reason to standard error and exits 2. For `ask` or `allow`, it returns JSON and exits 0. |
| OpenAI Codex CLI | `.codex/hooks.json` | `SessionStart`, `PreToolUse`, `Stop`, `SessionEnd` | For `deny` or `allow`, the hook returns JSON and exits 0. It uses `askFallback` for `ask`. |
| Cursor | `.cursor/hooks.json` | `sessionStart`, `beforeShellExecution`, `beforeMCPExecution`, `preToolUse`, `stop`, `sessionEnd` | Both `defer` and `allow` return `permission: "allow"`. For `Shell` and MCP, `preToolUse` defers to `beforeShellExecution` and `beforeMCPExecution` respectively. These hooks check the session and can ask. For calls it handles itself, `preToolUse` uses `askFallback` for `ask`. The installer sets `failClosed: true` for the three tool events. |

On macOS and Linux, a confirmed installation saves the account record before updating host entries. Review both after any interruption. The host shell or Linux loader can act before IronTrellis starts.

On Windows, Claude Code starts node.exe with the launcher, no shell (the [exec form](https://code.claude.com/docs/en/hooks.md)); a failure refuses tool calls. The launcher must be in your profile folder, and neither on a network share or linked. IronTrellis does not check who can change node.exe's folder (in `C:\Program Files`, administrators). Under a node.exe file other than install's, doctor and the hook read the entry as unverified: use install's file, or install again with yours. A new version in the same file isn't noticed.

On Windows, Codex and Cursor find `irontrellis-hook` through PATH. Verify Cursor honors `failClosed`. To choose another command, use `--command "npx --no-install irontrellis-hook"`.

Some Codex versions start hooks through a login shell. Review its startup files: a slow profile can use up the host's time limit.

### Codex: the first run

Codex runs no hooks until you trust the folder and all four commands. In `/hooks`, compare commands with the installed entries before pressing `t`.

Before reopening a project, wait about a minute on Codex 0.179.0. On 0.163.0, [release the session](../../docs/reference/operator-integrations-platforms.md#inspect-and-release-session-keys) (known issue 150).

### Codex permissions and timeouts

**Check Codex activation.** Under `[features]`, `hooks = false` (formerly `codex_hooks`) disables hooks.

| Installation on macOS or Linux | What `irontrellis doctor <history>` checks |
|---|---|
| Project | With the matching project configuration and Codex entry, the doctor checks the hooks switch (`HOOKS_DISABLED`) and whether an administrator pins it. |
| Direct user | Run the doctor from the working project. A direct user entry triggers the Codex switch and administrator policy checks there, even with an external policy file. See [known issue 153](../../docs/records/KNOWN-ISSUES-r4.md). |

Read `[features]` in `~/.codex/config.toml` (or `$CODEX_HOME/config.toml`) and the project’s `.codex/config.toml`. Check `/etc/codex/requirements.toml`. Confirm activation in `/hooks` in Codex.

- **Keep Codex permissions restrictive.** Codex 0.163.0 and 0.179.0 can allow calls after a timeout. On [listed installations](../../CHANGELOG.md#when-a-tool-check-takes-too-long) on Linux and macOS, the hook aims to refuse at 96 seconds. Codex allows 120 seconds. Elsewhere its timeout applies.
- **IronTrellis checks a command when Codex starts it, not what Codex types into it later.** Don't allow shells, interpreters or other interactive programs to an agent on Codex. An allowed command that reads input counts as everything it can be told to do. By Codex's source and documentation, `web_search` rules don't reach searches by OpenAI's service (not tested). See known issue 151.

## Remote witnesses

The hook uses bound witnesses and `<history>.witness.json`. Detected rollback gives `ROLLBACK_DETECTED`. On macOS and Linux, set the [`IRONTRELLIS_WITNESS_POLICY` minimum](../../docs/reference/witness-policy.md#54-an-out-of-band-minimum-policy-irontrellis_witness_policy) before installation. Reinstall after changes.

## Cost per call

Keep histories small. [Timings and timeout guidance](../../docs/reference/operator-integrations-platforms.md#hook-refusal-records-and-timing).

## Experimental resident guard

Use the ordinary hook. Stop any older [resident guard](../../docs/reference/hooks-resident-guard.md) before upgrading. The daemon closes each client connection without replying or recording a decision. Changing a launcher path by hand invalidates the installed entry.

## Limitations

* Only calls routed through the hook are checked; a call the host makes without asking, or a token the agent already holds, is outside it.
* Allowed calls aren't recorded or charged; the gateway gives receipts.
* Grants are coarse by default (`repo:<project>`); the hook does not classify shell commands.
* **One account.** Run host and guard as the same OS account. Avoid `sudo`. Linux checks the parent account for each event. macOS cannot detect a launch by another account. Programs of that account [can get past the hook](../../docs/OPERATOR.md#what-a-program-of-your-account-can-do).
* [Heap limits](../../docs/OPERATOR.md#54-heap-for-large-histories).
* One admitted session per agent. A session that still holds its key can block the next until expiry or `session release`.

## Commands

**Back up the owner key,** `<history>.owner-key.json`, where the agent cannot read it. Without it you can't change grants or admit sessions. Remove the hook before uninstalling the package. [Every call refused](../../docs/reference/operator-integrations-platforms.md#if-every-call-is-refused). [Stolen key, runaway agent](../../docs/reference/operator-first-hour.md).

On macOS and Linux, put arguments first and use each option once. [Removal, what stays, recovery](../../docs/reference/operator-integrations-platforms.md#remove-a-recorded-installation-on-macos-or-linux). Review an interrupted install with `irontrellis-hook install --break-stale-lock`. Confirm the installer has ended before clearing a stale lock.

```
irontrellis-hook init [--agent a] [--dir p] [--history p] [--owner id] [--controller id] [--agent-id id] [--role id] [--connector-name n] [--allow a,b] [--expires t] [--i-understand-same-user-risk] [--force] [--verbose] [--json]
irontrellis-hook install <agent> [--plugin] --scope project --dir <project> [--fail-open | --no-fail-open [--record-only]] [--write | --dry-run] [--json]
irontrellis-hook install <agent> [--plugin] --scope user --account-policy <file> [--fail-open | --no-fail-open [--record-only]] [--write | --dry-run] [--json]
irontrellis-hook install <agent> --remove [--plugin|--client] --scope project --dir <absolute-path> [--dry-run|--write] [--json]
irontrellis-hook install <agent> --remove [--plugin|--client] --scope user --account-policy <absolute-file> [--dry-run|--write] [--json]
irontrellis-hook check <agent> <tool> [--input json] [--dir p] [--json]
irontrellis-hook session list [--dir p] [--json]
irontrellis-hook session release <host-session-id> [--dir p]
irontrellis-hook session release --host-id-hex=<hex> [--dir p]
irontrellis-hook session release --all [--dir p]
irontrellis-hook choose --status [--json] [--dir p]
irontrellis-hook statusline [--dir p]
irontrellis-hook daemon [--socket path]          (experimental)
```

`check` uses the local configuration directory and skips the session check. It cannot confirm which policy the host uses.

The package depends only on `@ramex-labs/irontrellis`. Apache-2.0.

*Last reviewed on 18 December 2026. This page is revisited at each release.*
