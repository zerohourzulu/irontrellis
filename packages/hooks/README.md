# @ramex-labs/irontrellis-hooks

`irontrellis-hook` runs Claude Code, OpenAI Codex CLI and Cursor sessions under IronTrellis (formerly Continuity): each session is admitted in a signed history, each side-effecting tool call routed through the hook is checked against the recorded grants, and a handover record is written at the end.

## Read this first: the same-user limit

On one OS user there is no hard boundary between the agent and the owner key: anything the agent can run can read the key and record grants the owner never made, and the history verifies clean. **Under the default layout, a run-shell grant is equivalent to owner authority**, so `init --allow run-shell` needs `--i-understand-same-user-risk`. For a real boundary, keep the owner key in a signer that asks a person to approve each signature (docs/reference/custody-signers.md §4); on a host with no person to approve, such a signer refuses every request. This package does not set one up; the protective rules (below) are only a tripwire.

The hook needs the single owner key beside the history (`<history>.owner-key.json`: a key file, or a reference to a signer) to admit each new session. It cannot collect co-signatures, so it cannot serve an owner policy that needs two or more signatures, or an owner key kept offline. Under such a policy SessionStart refuses before writing (`CONTROL_AUTHORIZATION_INVALID`), never shutting out (fencing) an earlier session without admitting a new one.

## 60-second quickstart

```sh
npm install -g @ramex-labs/irontrellis-hooks@next
cd /work/app
irontrellis-hook init --agent claude-code --allow write-file --expires +7d
irontrellis-hook install claude-code --write          # adds the hooks to .claude/settings.json
irontrellis-hook check claude-code Write --input '{"file_path":"/work/app/a.txt"}'   # DEFER … ALLOW
irontrellis-hook check claude-code Bash --input '{"command":"npm test"}'             # DENY  ACTION_NOT_ALLOWED
```

`init` creates, by default outside the project in `~/.irontrellis/projects/<hash>/` (0700), a format-2 history with its owner key, the agent, its role and appointment and the hook's connector session; the project gets `irontrellis-hook.json`. `--allow` records one grant on `repo:<project>`; otherwise grant with the CLI (`init` prints the path):

```sh
irontrellis --history ~/.irontrellis/projects/<hash>/history.jsonl grant g1 --to claude-code --actions write-file --resources repo:/work/app --expires +7d
```

`init --history <file>` reuses a format-2 history with the same owner and controller; a legacy or format-1 one must be migrated first.

## What happens at each event

| moment | what the hook does | writes |
|---|---|---|
| session start | Creates the agent, role and appointment if missing; admits `session:<host session id>` with a fresh key in `<history>.sessions/` (only the public key enters the history). A second session of the agent is **not admitted** until the first ends or is released; one started after that is admitted and fences it. After the opening context, the reply carries a short briefing for the agent (at most 1,500 characters): alarms, open items, counts and its own refused requests since its last session. It holds no account name, no recorded text such as a comment or a witness's name, and only codes this release knows; it never changes the admission. | admission (and epoch advance); a briefing line in the operator-record store |
| tool call | Protective rules, then the session check (`SESSION_NOT_FOUND`, `SESSION_FENCED`, `SESSION_EXPIRED`), then the policy maps the tool to an action and resource. Read-only tools: no decision. ALLOW → no decision (the host's own check runs); DENY → deny; INDETERMINATE → deny, except the two codes about the request itself (`INVALID_INPUT`, `UNSUPPORTED_VERSION`); those and unmapped tools → ask, or `askFallback` (deny) where the host cannot ask. | a refusal for a deny by the grants, a refused INDETERMINATE, or a call without a session (below); none in the history for a protective-rule deny; for every other deny, a line in the operator-record store (below) |
| stop / session end | Writes the handover record (open duties, live grants, sessions, tenures); at the end, releases the session key. Revokes nothing. | nothing |

Refusing INDETERMINATE has two costs. A granted action whose proof is too large to emit (`OUTPUT_LIMIT_EXCEEDED`, on a very large grant set) is refused, not asked: narrow or consolidate the grants. And while the history's newest event is dated after this host's clock, side-effecting calls are refused (`CAUSAL_TIME_INVALID`, or `CLOCK_AHEAD_OF_READER` past 300 s), so keep the clocks in step.

`"decisions": {"onAllow": "allow"}` lets an ALLOW skip the host's own prompt: the grant is then the only check. Unreadable events, missing histories and replay errors are refused (exit 2); with `"failOpen": true` (off by default) they go to the host's own permissions with a warning (on Cursor they stay refused), but never a protective-rule refusal or a finding against the history: a rollback (`ROLLBACK_DETECTED`), a split view, a substituted history, an attestation of a state the history lacks, or an unreadable anchor log or witness state.

## Refusal records

The verdict comes first, then the record:

| deny | recorded as |
|---|---|
| by the grants, when the rule's resource renders tool input (`${file_path}`, `${command}` …) | a CONNECTOR refusal: the template and a sha256 of the rendered request (the text stays in a deletable side log, `<history>.refusals.rendered.log`) |
| by the grants, otherwise | a CORE (or BUDGET) refusal signed by **the agent's own session**; replay decides it again |
| of an agent with no current session | a CONNECTOR refusal |
| by a protective rule (`PROTECTED_PATH`, `UNCHECKABLE_INPUT`, `PROTECTED_COMMAND` or `PROTECTION_FAILED`) | nothing in the history (not even a count): those rules decide before the history is opened |
| any deny the history did not record (a protective rule, malformed input, a configuration or route failure, a read-only history, a session problem, the reader's clock, an integrity finding, or a grants deny whose record was spooled or lost) | one line in the operator-record store on this computer, written after the reply, which it never changes: the code, subreason and class, which `irontrellis brief` shows the next operator. It is advisory and not signed ([known issue 103](../../docs/records/KNOWN-ISSUES-r3.md)) |

CONNECTOR refusals are signed by the hook's own **connector session** (agent `hooks:<host>`), which signs nothing else: they mean "the hook says so", not that the agent signed. Neither session key is the owner key, so a recorded refusal has no owner attestation or witness statement until the next owner write.

Recording waits about `recordBudgetMs` (250 ms, not a hard real-time bound), shared with the drain of refusals spooled before it. A slower write is spooled, then decided again and recorded with a later refusal (allowed calls do not drain the spool); a hook that cannot record in time still denies. That budget plus opening the history must fit inside the host's 30 s `PreToolUse` timeout.

## Configuration: `irontrellis-hook.json`

Found through `IRONTRELLIS_HOOK_CONFIG` or by walking up from the working directory. No secret, but whoever edits it decides what is checked.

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

* `historyId` (written by `init`): a file whose first record hash differs is refused (`HISTORY_IDENTITY_MISMATCH`).
* `policy.sideEffecting`: the first matching rule wins; `resource` is a template over `${project}`, `${cwd}`, `${tool}`, `${server}`, `${mcpTool}` and top-level string fields of the tool input.
* `enforceFromReadOnlyHistory`: set by hand only, to enforce from a never-migrated legacy or format-1 history; every open warns and no session is admitted, so every tool call is denied (`FORMAT_READ_ONLY`). A fenced history is refused regardless.

## Protective rules

They run first and cannot be configured away. Refused (`PROTECTED_PATH`; paths resolved against the cwd and through symlinks): a tool call naming the history or any file sharing its name (pin, lock, keys, connector key, sessions, handovers), the hook config, key references or the out-of-band witness policy; and a write to a host's own configuration, so an agent cannot switch its hooks off for a later session: Claude Code's (`.claude/`, `.mcp.json`, `~/.claude`, `~/.claude.json`), Codex's (the project's `.codex/`, and `config.toml` and `hooks.json` in `CODEX_HOME` or `~/.codex`) and Cursor's (`.cursor/`, `~/.cursor/hooks.json`).

Refused too (`PROTECTED_COMMAND`): a shell call running `irontrellis`, `irontrellis-hook` or `irontrellis-mcp-ops` with a writing subcommand (`cosign` and `upgrade` included), also through `npx`, `env`, `sudo`, `$(…)` and quoting, and, with the owner key in an ssh-agent or Vault, `ssh-add` and `vault`.

Also refused: a file tool's non-string path (`PROTECTED_PATH`; every path key in the input is checked), a non-file input beyond the inspection depth or string bound (`UNCHECKABLE_INPUT`), and any call whose protective check throws (`PROTECTION_FAILED`).

The rules match text, so a variable, an alias or an earlier script gets past them; the boundary is owner-key custody.

## Hosts

| host | settings file `install --write` edits | notes |
|---|---|---|
| Claude Code | `.claude/settings.json` | `SessionStart`, `PreToolUse`, `Stop`, `SessionEnd`; "no decision" is exit 0 with no output |
| OpenAI Codex CLI | `.codex/hooks.json` | same wire shape; "ask" is not supported, so it becomes `askFallback` |
| Cursor | `.cursor/hooks.json` | `sessionStart`, `beforeShellExecution`, `beforeMCPExecution`, `preToolUse`, `stop`, `sessionEnd`; installed with `failClosed: true`; "no decision" is sent as `allow` |

`install` prints the entries, `--dry-run` the diff, and `--write` merges them atomically, changing only IronTrellis's own. It refuses an unsafe merge, or `"disableAllHooks": true` without `--allow-disabled`.

On Linux and macOS each host gets `/bin/sh -c '<wrapper>' <node> <launcher> <agent> <event>` by absolute path; a missing node or launcher refuses guard events.

On Windows, Claude Code starts node.exe with the launcher, no shell (the [exec form](https://code.claude.com/docs/en/hooks.md)); a failure refuses tool calls. The launcher must be in your profile folder, and neither on a network share or linked. IronTrellis does not check who can change node.exe's folder (in `C:\Program Files`, administrators). Under a Node.js other than install's, doctor and the hook read the entry as unverified: run doctor with install's Node.js, or install again with yours.

Codex and Cursor on Windows get `irontrellis-hook <agent> <event>` through PATH; `--command` writes another program (say, `npx --no-install irontrellis-hook`).

Codex runs hooks in your login shell (`$SHELL -lc`, POSIX only), which an agent editing its startup files can take over (use the separate-user setup, Security §2); there a hook failing to start does not block.

### Codex: the first run

After `init --agent codex` and `install codex --write`, Codex needs two things once per project, and until then runs no hooks:

1. **Trust the folder** when Codex asks.
2. **Review the hooks:** type `/hooks`, check that the four IronTrellis hooks in `.codex/hooks.json` each run `/bin/sh -c '…' <node> <…/irontrellis-hook.mjs> codex <Event>`, and trust them (`t`).

Two Codex settings can leave the project unguarded:

- **Hooks turned off:** `[features] hooks = false` (or the older `codex_hooks`) in `~/.codex/config.toml` or the project's `.codex/config.toml` stops all hooks: nothing is checked or recorded, and nothing warns you. A live check (Codex 0.163.0, 23 October 2026) let a disallowed write through unrecorded. `init --agent codex` and `irontrellis doctor` (`HOOKS_DISABLED`) warn about the setting: run `doctor` after changing Codex's config. A guarded project's agent cannot change these files; the same OS user still can. An administrator can pin the hooks on for every user with `hooks = true` in a `[features]` table of `/etc/codex/requirements.toml`; `irontrellis doctor` reports it (`CODEX_HOOKS_PINNED`, `CODEX_HOOKS_NOT_PINNED`).
- **A hook that times out:** Codex 0.163.0 lets the call through when a PreToolUse hook times out, and no Codex setting makes a failed or timed-out hook block; `install codex` gives PreToolUse 120 seconds.

## Remote witnesses

The hook uses the history's bound witnesses and `<history>.witness.json`. A history rolled back behind a witness is refused (`ROLLBACK_DETECTED`), and `IRONTRELLIS_WITNESS_POLICY` adds an out-of-band minimum (docs/WITNESS.md).

## Cost per call

Each call is a separate process that replays the history from a valid snapshot, else from the start: at 10,000 events about a second (docs/BENCHMARKS.md). Keep histories small, or try the resident guard.

## Experimental: the resident guard (off by default)

`irontrellis-hook daemon` keeps the history open in one process of your own user; the host runs `irontrellis-hook-client <agent> <event>`, which falls back to this hook's own answer. It runs as you: no boundary. Details: docs/reference/hooks-resident-guard.md.

## Limitations

* Only calls routed through the hook are checked; a call the host makes without asking, or a token the agent already holds, is outside it.
* Allowed calls are not recorded; use the gateway or runtime API for receipts. Hook checks never charge a budget.
* Grants are coarse by default (`repo:<project>`); the hook does not classify shell commands.
* **One account.** In 1.0.0-rc.3 a hook started as another account is refused (`HOOK_ACCOUNT_UNSUPPORTED`); never start it through sudo by hand ([separate OS users](../../docs/reference/custody-separate-users.md)).
* [Heap limits](../../docs/OPERATOR.md#54-heap-for-large-histories).
* One live session per agent; one that ended without a SessionEnd blocks the next until it expires or `session release` frees it.

## Commands

```
irontrellis-hook <agent> <event>
irontrellis-hook init [--agent a] [--dir p] [--history p] [--owner id] [--controller id] [--agent-id id] [--role id] [--allow a,b] [--expires t] [--i-understand-same-user-risk] [--force] [--verbose] [--json]
irontrellis-hook install <agent> [--dir p] [--command cmd] [--replace-command cmd] [--allow-disabled] [--write | --dry-run] [--json]
irontrellis-hook check <agent> <tool> [--input json] [--dir p] [--json]
irontrellis-hook session list [--dir p] [--json]
irontrellis-hook session release <host-session-id> | --all [--dir p]
irontrellis-hook choose 1 | 2 | 3 | --status | --decline | --use-hook | --reset [--dir p]
irontrellis-hook statusline [--dir p]
irontrellis-hook pin-runtime
irontrellis-hook plugin claude-code <event>
irontrellis-hook daemon [--socket path]          (experimental)
irontrellis-hook-client <agent> <event>          (experimental; runs irontrellis-hook when the daemon can't answer)
```

`check` evaluates one call without a host or the session check. Depends on `@ramex-labs/irontrellis` only. Apache-2.0.

*Last reviewed: 09 December 2026. This page is revisited at each release.*