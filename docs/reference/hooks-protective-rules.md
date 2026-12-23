# The hook's protective rules

This page lists what the coding-agent hook's protective rules refuse. They run first and cannot be configured away. Moved from the [hooks package README](../../packages/hooks/README.md#protective-rules), word for word; the README keeps what the rules are for and where they stop.

Refused (`PROTECTED_PATH`; paths resolved against the cwd and through symlinks): a tool call naming the history or any file sharing its name (pin, lock, keys, connector key, sessions, handovers), the hook config, key references or the out-of-band witness policy; and a write to a host's own configuration, so an agent cannot switch its hooks off for a later session: Claude Code's (`.claude/`, `.mcp.json`, `~/.claude`, `~/.claude.json`), Codex's (the project's `.codex/`, and `config.toml` and `hooks.json` in `CODEX_HOME` or `~/.codex`) and Cursor's (`.cursor/`, `~/.cursor/hooks.json`).

Refused too (`PROTECTED_COMMAND`): a shell call running `irontrellis`, `irontrellis-hook` or `irontrellis-mcp-ops` with a writing subcommand (`cosign` and `upgrade` included), also through `npx`, `env`, `sudo`, `$(…)` and quoting, and, with the owner key in an ssh-agent or Vault, `ssh-add` and `vault`.

Also refused: a file tool's non-string path (`PROTECTED_PATH`; every path key in the input is checked), a non-file input beyond the inspection depth or string bound (`UNCHECKABLE_INPUT`), and any call whose protective check throws (`PROTECTION_FAILED`).
