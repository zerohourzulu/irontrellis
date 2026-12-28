# The hook's protective rules

This page lists what the coding-agent hook's protective rules refuse. They run first and cannot be configured away. Moved from the [hooks package README](../../packages/hooks/README.md#protective-rules), word for word; the README keeps what the rules are for and where they stop.

Refused (`PROTECTED_PATH`; paths resolved against the cwd and through symlinks): a tool call naming the history or any file sharing its name (pin, lock, keys, connector key, sessions, handovers), the hook config, key references or the out-of-band witness policy; and a write to a host's own configuration, so an agent cannot switch its hooks off for a later session: Claude Code's (`.claude/`, `.mcp.json`, `~/.claude`, `~/.claude.json`), Codex's (the project's `.codex/`, and `config.toml` and `hooks.json` in `CODEX_HOME` or `~/.codex`) and Cursor's (`.cursor/`, `~/.cursor/hooks.json`).

The hook checks registered paths and known file names, so it can miss gateway keys such as `worker-1.key` and `gateway-1.key` or a key you named with `irontrellis session admit --new-key`. Keep these keys outside every folder the assistant works in and run the gateway under its own operating system account.

Refused too (`PROTECTED_COMMAND`): a shell call running `irontrellis`, `irontrellis-hook` or `irontrellis-mcp-ops` with a writing subcommand (`cosign` and `upgrade` included), also through `npx`, `env`, `sudo`, `$(…)` and quoting, and, with the owner key in an ssh-agent or Vault, `ssh-add` and `vault`.

These rules don't count calls, and neither does the hook: `--max-transactions` and budgets [count no hook call](../../packages/hooks/README.md#what-happens-at-each-event).

**Commit messages.** The rules read the whole command, so `git commit -m` is refused (`PROTECTED_PATH`) when the message names a protected file, and `git commit -F -` with a heredoc can be refused too (`UNCHECKABLE_INPUT`). Write the message to an ordinary file with the assistant's file tool, then run `git commit -F <file>`. The agent still needs the grants for both steps.

Also refused: a file tool's non-string path (`PROTECTED_PATH`; every path key in the input is checked), a non-file input with text deeper than 16 levels, or with more than 4,096 object keys and strings together, or one that names more files and folders than the check looks up (`UNCHECKABLE_INPUT`; use a shorter command, or split it in parts), and any call whose protective check throws (`PROTECTION_FAILED`).
