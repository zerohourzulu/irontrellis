# Separate OS users

In 1.0.0-rc.3 the coding-agent hook runs in the single-account setup only. Keeping the owner key under a separate OS account is supported for the MCP gateway, and for the hook in a later release. This page says what each one supports and what the hook refuses. [CUSTODY.md §8](../CUSTODY.md#8-separate-os-users) has the rest of the custody advice.

## The hook: one account

The hook runs as the account that runs the agent's host. At each session start it signs control events with the owner key beside the history and writes the session's key file ([CUSTODY.md §9](../CUSTODY.md#9-hooks-and-gateways)), so that account holds the owner key, or reaches the signer a key reference names.

A hook started as another account is refused (`HOOK_ACCOUNT_UNSUPPORTED`) before it reads its input:

- **Through sudo:** sudo says it was called by another account, and its command line runs this hook's launcher (the program and the launcher are compared by path, never as text inside other arguments).
- **On Linux, through su or runuser:** the process that started the hook runs as another account.

What this check does not catch: a wrapper script started through sudo, a path to node or the launcher that holds a space, and a switch with a shell of the other account in between. macOS has the sudo check only, and Windows is not covered.

## The MCP gateway: the owner key kept out of the gateway's case

The gateway serves calls with session keys and needs no owner key: keep the owner key out of the gateway's case (its history file plus its private record directory) and bring it back only for owner writes such as revoke. Tested on Linux with real accounts. In 1.0.0-rc.3 the case belongs to one account; an owner write from a separate account needs an administrator to hand the case over, which this release does not automate or document.

## What the hook cannot look at, it refuses

- A path in a tool call that the hook's account cannot resolve is refused (`UNCHECKABLE_INPUT`).
- While an owner key file beside the history cannot be read or is not a valid key or key reference, every call is refused (`UNCHECKABLE_INPUT`), naming the file and the reason.

**No value from a private file is shown.** A refusal names a key file or key reference by its path and gives a fixed reason. In its message and in its JSON detail it never shows:

- a value read from the file (a version, a signer kind, a field name, a socket, an address, a key name, a program or its arguments, a file the reference names);
- any text a signer wrote (its error output).

The one exception is a key's id or public key, which name a key and are not secret: don't put secret text in a key id. A signer that wrote error output is reported with how many bytes it wrote, and the next step names `irontrellis signer test --ref <file>`.

The owner-run diagnostics (doctor, signer test) show signer paths and the signer's own output on purpose. In the single-account setup, the hook refuses those diagnostics to the agent.

## Do not start the hook through sudo by hand

When sudo cannot run the hook (no rule for it, or it asks for a password), it exits 1. Claude Code treats exit 1 from a `PreToolUse` hook as a non-blocking error, so the tool call goes ahead unchecked. And a hook that sudo does start as another account is refused (`HOOK_ACCOUNT_UNSUPPORTED`), so every tool call is denied.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
