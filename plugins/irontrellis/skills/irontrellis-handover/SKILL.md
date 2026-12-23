---
name: irontrellis-handover
description: Explain an IronTrellis refusal to the user and hand work over cleanly when a session ends. Use when a tool call was denied by IronTrellis, or when the user asks what this session may do or what it leaves open.
---

# Working under IronTrellis

IronTrellis records grants in a signed history. Only tool calls routed through the hook reach its checks. The hook checks mapped actions against grants. Unmapped tools follow the configured policy.

## When a tool call is denied

- Tell the user which action was refused and give the reason shown. Claude Code may label a refusal as a hook error. Look for `IronTrellis · DENY:` and the text that follows it. If the message concerns installation, configuration or a timeout, report that problem and any suggested next step. A refusal alone does not mean the user needs to grant more access.
- Stop the refused action. Do not try another tool, a script, a different path or a settings change to get the same result.
- If the refusal names an action on a resource (for example `write-file on repo:/home/you/app`), the history does not allow it, and its code says why (for example `NO_AUTHORITY`, `REVOKED`, `PROHIBITED` or a `BUDGET_` code). If the work needs the action, say which action on which resource it needs and what the code says, and leave the decision to the user. Grants, prohibitions and budgets are recorded by the owner, outside this session.
- If the code is `PROTECTED_PATH` or `PROTECTED_COMMAND`, no grant allows the call: it touches what IronTrellis protects (its own files, keys and commands, or Claude Code's configuration). Only the user changes those, in their own terminal.
- Any other refusal (for example `SESSION_NOT_FOUND`, `SESSION_FENCED`, `SESSION_EXPIRED` or `CONFIG_CHANGED`) is not about grants: tell the user what it says, including any step it names, such as starting a new session.

## What this session may do

Use the session’s opening context to plan. Distinguish permissions, prohibitions and actions the hook could not decide. If the session was not admitted, explain the reason shown. Tell the user early when a task needs permission the session lacks.

## When the session ends

Before you stop, summarize what is finished, what is open and what the next session needs to know. A handover record can list open duties, live grants and sessions. Say it was saved only if you have confirmation.

## Settings that are not yours

The user controls the IronTrellis configuration, Claude Code settings, plugin settings and installation choices. Do not edit them or run `irontrellis-hook install`, `init`, `choose` or `pin-runtime`. For plugin setup or reinstallation, direct the user to the plugin README. They should leave the host session and use their own terminal to preview `irontrellis-hook install claude-code --plugin` with the appropriate project or user scope. They should check the preview before confirming a write. The old numbered choices and `pin-runtime` cannot approve a plugin installation.
