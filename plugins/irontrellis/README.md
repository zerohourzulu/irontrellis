# The IronTrellis™ plugin for Claude Code

The plugin checks Claude Code tool calls against grants in a signed IronTrellis history. It runs on macOS and Linux. On Windows, use the [direct hook](../../packages/hooks/README.md) and review the Windows limits in [known issue 77](../../docs/records/KNOWN-ISSUES-r4.md).

Use one route per project. If you use the direct hook, you do not need to enable the plugin too.

## Upgrade

**Upgrading means reinstalling.** Update the plugin and the npm package together. Keep the history and project configuration. Skip `init` for an existing project and repeat the preview and confirmation below. The plugin refuses tool calls when it cannot verify its runtime or installation. If it reports an older npm package, upgrade the package in your own terminal before reinstalling.

## Install

1. Keep unknown folders untrusted. Review the project, its parent folders and any existing hooks. A trusted project can run its own commands as your account before IronTrellis starts.
2. In your terminal, run `npm install -g @ramex-labs/irontrellis-hooks@next`. To use `irontrellis doctor`, also install the matching CLI with `npm install -g irontrellis@next`.
3. In Claude Code, run `/plugin marketplace add zerohourzulu/irontrellis` and `/plugin install irontrellis@irontrellis`. Check where Claude Code enabled the plugin. For user scope, follow [Prepare a user policy](../../docs/reference/operator-integrations-platforms.md#prepare-a-user-policy-on-macos-or-linux) with `--plugin` and skip steps 4–6. For one project, choose local or project scope and continue below.
4. Leave the host session. For a **new** project, prepare its history and configuration in your own terminal with `irontrellis-hook init --agent claude-code --dir /work/app`. Replace `/work/app` throughout with your actual project directory.
5. Preview the installation. Check the physical project path, policy, history, captured settings, Node executable and launcher. Keep the preview private.

```sh
irontrellis-hook install claude-code --plugin --scope project --dir /work/app
```

6. If the preview matches your intent, run the command below and type the requested confirmation. Check the settings, then start a new Claude Code session.

```sh
irontrellis-hook install claude-code --plugin --scope project --dir /work/app --write
```

Only a confirmed plugin installation records the runtime and launcher in the OS account's guard directory. Neither `init` nor enabling the plugin in Claude Code approves the installation. The earlier `choose` shortcuts and `pin-runtime` cannot approve it either.

## Which scope to install at

Claude Code's local settings apply to you in this project. Project settings are shared with other users of the project. User settings can enable the plugin everywhere. Check the scope again after re-enabling a plugin.

For Claude Code 2.1.x, a project preview checks user, shared project, local and managed settings in that order. A user preview skips the two project files. Later files take precedence for the plugin choice. A project can inherit your user setting. The installer refuses enrollment if the effective setting disables the plugin or if the review finds a project definition of the `irontrellis` marketplace. The installer also checks the installed script and hook definitions against this release in the account’s plugin cache.

Check `plugin.source` in the [installation preview](../../docs/reference/operator-integrations-platforms.md#review-an-installation-on-macos-or-linux). The installer warns about a source inside the project. If the source is null, `proposed.settings` names the cached `scripts/launch.sh` file. That path alone cannot tell you whether the plugin is enabled.

A readable managed setting of `allowManagedHooksOnly: true` prevents enrollment. The installer cannot read macOS managed preferences. If it detects a preferences file or cannot read a settings source, it warns that it cannot verify enablement. A warning leaves the decision to you. Check with your administrator before relying on the plugin.

If you see “plugin enablement unverified for this host version,” review Claude Code's settings and the plugin in a new session. You can confirm the installation after checking them. The installer and `irontrellis doctor` read local files without starting Claude Code. Device management, server policy and session options can affect which hooks actually run. A missing policy cache tells you nothing about the current server policy.

IronTrellis records a separate approval for your OS account. A project approval binds the physical directory and configuration file. If the file changes, review the changes and reinstall. A user approval uses one policy for all projects. It requires `--scope user --account-policy <file>` in place of the project options, with a policy you own outside all projects. Only a project installation approves a project configuration. An unapproved configuration causes a refusal. After review, remove the unapproved file if you want to keep the account policy.

This version allows **one handler per host and physical project**. A direct user installation of the Claude Code hook prevents a separate project installation, including the plugin. The same plugin can have both a user policy and a project policy when the runtime pin and launch command are identical. The project policy takes precedence. Claude Code runs the plugin once.

Use the [read-only installation report](../../docs/reference/operator-integrations-platforms.md#check-the-claude-code-installation-on-macos-or-linux) to compare the selected record with its files. Run `irontrellis-hook choose --status --dir /work/app` and read the file result even if the command exits 0. A legacy choice has no authority. Verify activation in Claude Code separately.

## Checking the recorded policy

On macOS and Linux, `irontrellis-hook statusline` shows the recorded route and fail-open setting for the current directory. Changing directories can change the selected policy. Use `--dir <path>` to check a specific location. Verify plugin activation, installed files and session separately. To display the hint in Claude Code, add this setting.

```json
{ "statusLine": { "type": "command", "command": "irontrellis-hook statusline" } }
```

In an existing status line script, forward Claude Code's JSON to `irontrellis-hook statusline` on standard input. The command uses the first nonempty path among `workspace.current_dir`, `cwd` and `workspace.project_dir`, in that order. With no path it uses its working directory. If your script already saved the current directory in `current_dir`, run `irontrellis-hook statusline --dir "$current_dir" </dev/null`. The `--dir` option takes precedence and the redirection supplies an empty input stream.

## What the guard protects in a set-up project

On macOS and Linux, the guard uses the environment values IronTrellis recorded when you installed the hook. A settings folder, plugin cache or plugin root named only by the running session is unprotected. Start Claude Code with the same `CLAUDE_CONFIG_DIR` you used at installation. If you change it, reinstall the hook from your own terminal with the new value. Do not rely on the guard to protect this plugin or its cache.

When the guard runs, it allows the agent to read the following files and folders and blocks changes to them. Make changes yourself in your own terminal.

- Your default Claude Code settings in `~/.claude/settings.json` and the project and local settings files
- `~/.claude.json` and the project’s `.mcp.json`
- The project’s `.claude/` folder, nested `.claude/` folders, your `~/.claude/` folder and files named `.claude.json` or `.mcp.json`. Claude Code can write to `projects/`, `plans/` and `todos/` in its user folder.
- The installed IronTrellis packages, Node.js and the launcher the guard uses. The guard tries to block global changes and changes to IronTrellis packages made with `npm`, `pnpm`, `yarn` or `bun`, as well as `brew` commands that change Node.js or upgrade everything.
- IronTrellis files including `irontrellis-hook.json`, the history and its keys, session keys and `~/.irontrellis`

Names are compared without regard to case on macOS and Windows, where the file system ignores case; on Linux a name in different case is a different file, which Claude Code does not read.

A folder that holds any of these, the history's folder among them, cannot be moved or deleted either, and `git clean` and `git stash -u` are refused. A shell command that names any of these may only read it (best effort), with programs such as `cat`, `grep`, `ls`, `jq` and `git log` or `git diff`; others are refused, and so are extracting, patching or checking out files into a folder that holds them (`tar -x`, `unzip`, `patch`, `git apply`, `git checkout`, `git switch`, `git restore`, `git stash`, `git reset --hard`). If the config disappears during a session, the session's tool calls are refused until it is back.

One exception: when you develop IronTrellis in its own checkout (its root `package.json` is the IronTrellis workspace), the guard's code inside that checkout is not protected, except under any `node_modules` folder. A project that installs IronTrellis into its `node_modules` keeps it protected.

These are tripwires, not a boundary. File tools are checked by the path they write, through symlinks. Shell commands are matched by pattern, which is best effort: a command can build a path at run time. A same-user agent with an unrestricted shell can always find another way, which is why the grants matter. The real boundary for the owner key is a separate operating-system user or a key held by a signer (see the hooks README, "Read this first: the same-user limit").

## Refusals as Claude Code shows them

For a policy denial, look for `IronTrellis · DENY:` and the reason. Claude Code may show a label such as `PreToolUse:Write hook error:` followed by the hook command in square brackets, the refusal on its own line and the plugin name. Installation and startup errors can use different wording. Read the message before changing any grants.

If Claude Code reports `timed out; blocking because onFailure is "block"`, the command can appear with `${CLAUDE_PLUGIN_ROOT}` as written. See the version limits below.

The plugin’s `irontrellis:irontrellis-handover` skill explains refusals and handovers. The hook treats this skill as read-only. By default, Claude Code applies its own permission rules. With `decisions.onReadOnly` set to `allow`, don’t rely on a prompt. Other skills follow your policy.

## Limits

- Protective-rule refusals, such as an attempt to edit your Claude Code settings, are not recorded in this release: the guard decides them before it opens the history, so Claude Code shows the refusal but the history holds no record of it. Refusals by the grants are recorded, bounded and best effort (see the hooks README).
- A refusal the guard records is signed with a session key, not the owner key. It carries no owner attestation, and no remote witness covers it, until the owner's next write, such as the admission of the next session.
- The guard needs the single owner key beside the history (the key file, or a reference to the signer that holds it) to admit each new session. It cannot collect co-signatures, so it can't yet be used with an owner approval policy that needs two or more signatures, or with an owner key kept offline.
- If the node, the launcher or the guard's built code (`dist/`) is deleted, or the guard crashes, both routes refuse tool calls; the other events only warn.
- The PreToolUse hook sets `"onFailure": "block"` on both routes, so a guard that times out, cannot start or fails refuses the call. Claude Code 2.1.309 honors it. Claude Code 2.1.100, 2.1.200 and 2.1.250 load the hooks file with it and run its hooks; whether a timed-out hook blocks there was not tested.
- Claude Code's ConfigChange hook could block settings edits during a session. IronTrellis does not use it yet.
- A project can use a plugin enabled in your user settings. Project approval still covers only the specified physical project.
- On macOS and Linux, you can [turn off fail-open without reinstalling](../../docs/reference/operator-integrations-platforms.md#turn-off-fail-open-without-reinstalling-on-macos-or-linux). Use `install claude-code --plugin` with the recorded scope, the exact original absolute path and `--no-fail-open --record-only`. If the preview shows a change, repeat with `--write` in your own terminal. This also works after a project moves.
- Only the approved account record selects `failOpen`. New entries refuse by default. On macOS and Linux, a reinstall keeps a previous fail-open choice only if the host, route, scope, policy path and digest, history path and history ID all match. Project scope also requires the same directory path and identity. After editing the policy, choose fail-open again only if you still want it. To let Claude Code decide on eligible errors, add `--fail-open` to the plugin installation. To restore refusal, use `--no-fail-open`. Review and confirm the change in your own terminal. A missing or stale installation, invalid input or a failed verification still refuses tool calls.
- A script, or a `git config` textconv or filter, written earlier and run later is not seen by the shell rules.
- Extraction into a folder that holds no Claude Code configuration yet is allowed, even if that folder later becomes one.
- Archives other than tar and zip (7z, cpio, pax) are not recognized.

## The MCP gateway

The plugin does not start the IronTrellis MCP gateway. To route tools through it, register the gateway yourself with its own config (see the gateway's README).

## License

Apache-2.0. See LICENSE.

*Last reviewed on 18 December 2026. This page is revisited at each release.*
