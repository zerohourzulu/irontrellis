# The experimental resident guard

**Use the ordinary hook for host events.** The client route is unavailable in this release. The package excludes the experimental C client. Its C source only prints a refusal and exits 2. It never sends the request to a daemon or starts another hook. Stop older daemons and reinstall the ordinary hook. Changing an installed launcher path by hand invalidates the approved entry.

The experimental daemon runs under your account on Linux or macOS. The [single-account limit](../../packages/hooks/README.md#limitations) applies. The daemon closes every incoming connection without reading a request, sending a reply or recording a decision. It keeps no history or owner key open between calls. Earlier performance figures for cached decisions do not apply.

## Upgrading

1. Stop any older daemon before upgrading. Keep the history and configuration.

2. On macOS or Linux, open your own terminal outside the host. Follow the [installation guide](../../packages/hooks/README.md#upgrade). For example, preview a prepared Codex project with `irontrellis-hook install codex --scope project --dir /work/app`. For a user entry, supply `--scope user --account-policy <file>` instead of the project options.

3. [Review the installation preview](operator-integrations-platforms.md#review-an-installation-on-macos-or-linux) for the paths, policy, captured settings and entries being replaced. Repeat with `--write` and type the confirmation. Restart the host and verify that it uses the installed commands.

### How a direct entry handles startup

On Linux and macOS the installed wrapper checks that the runtime and launcher are there. If the initial check fails for a tool call, the wrapper writes a fixed `HOOK_NO_ANSWER` line to standard error and exits 2. For a session event, it exits 1 silently. A later failure to start the program can produce a shell diagnostic or a session exit of 126 or 127.

During a tool check, the wrapper forwards `SIGTERM`, `SIGINT` or `SIGHUP` to the child. It gives the child a short interval to finish, then stops any remaining child and waits for it to exit. It preserves a completed exit 0 or 2. Other child statuses become exit 2, with an extra refusal line for Codex. A full standard error stream can delay a refusal past the host's time limit.

## Checking the installation

Run `irontrellis doctor <history>` in your own terminal. With a history, even a single `HOOKS_FAIL_OPEN` warning gives exit 1. If you omit the history, the doctor checks local installation files and, on macOS and Linux, account approvals. It reports `HISTORY_REQUIRED` and marks the audit `SKIPPED`. Exit 3 means the missing history was the only FAIL, even if warnings appear. Exit 1 means another check failed too. See [doctor exit status](custody-diagnostics.md#doctor-exit-status).

On Linux and macOS, installation requires a built-in `printf` in `/bin/sh`. The doctor reports `HOOKS_SHELL_PRINTF_UNAVAILABLE` if it cannot verify this. A `HOOKS_DEVELOPMENT_TREE` warning means the local package includes test support. Use a packaged installation for guarded sessions.

With a history, the doctor also flags Windows Codex and Cursor entries that depend on PATH (`HOOKS_WINDOWS_PATH_UNVERIFIED`). It does not run those commands. `HOOKS_PROJECT_ENV` identifies files with environment settings to review. The doctor checks the selected configuration’s directory, which can be outside the working project. The doctor lists the path and omits names and values. Review the settings before trusting the project. A file check cannot tell you which settings the host uses or what a session hook will return.

A successful import check applies only to the Hooks package beside the CLI, with the same version. The doctor starts a separate Node process with an empty environment. It excludes the selected configuration’s directory (the working directory if no configuration was found) and directories it identifies in the settings it reads. An external user policy can leave the working project outside these checks. Use a trusted installation outside the project. For a local check, run `irontrellis doctor` from the project with `IRONTRELLIS_HISTORY` and `IRONTRELLIS_HOOK_CONFIG` unset and no `--hook-config`. `HOOKS_LOAD_UNVERIFIED` warns about a path it could not verify. Run the doctor from the installation the host uses. `HOOKS_LOAD_FAILED` names a file and the kind of failure. That finding, `HOOKS_REINSTALL_NEEDED` and `HOOKS_LAUNCHER_UNSUPPORTED` make the doctor exit with a nonzero status.

If you find an earlier client entry, stop the old daemon and reinstall the ordinary hook. Run the doctor again from the installation the host uses.

For earlier client settings, the doctor may report a missing socket (`HOOK_GUARD_ABSENT`) or an unverified guard version (`HOOK_GUARD_VERSION_UNVERIFIED`). A socket can remain after a guard stops. Its presence cannot identify the running build or confirm a version mismatch.

**Earlier witness behavior.** A version 1 guard can reuse a recently verified witness answer, even after reopening the history. A newly started hook may ask again and refuse because the witness has a later history head or is unavailable. In those cases the older guard can leave the decision to the host’s permissions. For witness-dependent decisions, use `irontrellis-hook` directly and keep host permissions restrictive. A valid, recent answer sealed by the owner can still satisfy the ordinary hook. See the [witness cache rules](witness-policy.md).

## About the experimental protocol

The following sections describe earlier experimental builds and the internal protocol checks. The public socket in this release does not run these checks. This applies to both protocol versions. Installed host entries use the ordinary hook.

The protocol covers Claude Code and Codex `PreToolUse`, plus Cursor `beforeShellExecution`, `beforeMCPExecution` and `preToolUse`. A request includes the input, working directory and selected settings.

## What happens to a call

| What the client observes | What happens next |
|---|---|
| No request could have been sent | Run the full hook locally. |
| A complete, timely decline or withdrawal for this call | Run the full hook once with the original input and remaining time. A decline means the guard did not decide. A withdrawal discards a provisional decision. |
| The request might have been sent, but the reply is missing, late or unusable | Refuse the call with `HOOK_NO_ANSWER`. The client never tries a second decision. |

A decline label cannot grant permission. Every valid decline has the same effect, even if the client does not recognize the label. If the client cannot confirm what happened after sending, it reports “Some files may have been written; check the history with irontrellis status.” A missing operator record cannot establish that nothing happened. Check the history before retrying.

**Time and size limits.** The two-second guard wait starts with the client and includes input, encoding and connection. The client needs at least 250 ms left to start sending. Each read uses the remaining time. The full hook gets no extra time on return. If the saved input reaches 4,194,304 bytes, or the encoded request would exceed 4,194,304 bytes including the final line feed, the client runs the full hook locally. It passes along the complete input, including any unread remainder.

In builds with request handling, the daemon has at most two seconds from accepting a connection. The monotonic clock sets that limit even if the system clock moves backward. For a complete version 2 request from the same build, the daemon also checks the client’s start time before screening and before choosing a reply. It closes the connection without a reply if two seconds have passed since that start. A start time in the future cannot extend the daemon’s limit.

**Host timeouts.** Keep the host’s permissions restrictive. If the executable or its runtime is missing, the host applies its own failure policy. When the launcher cannot load the hook, it tries to refuse the call with a reason and exit 2. If standard error accepts no bytes before a reply has begun, the Codex launcher tries a denial on standard output and exits 0 only after sending that entire denial. Lost output or a timeout can leave the host without a usable answer. SIGKILL, SIGQUIT, SIGUSR2, SIGALRM, SIGXCPU, forced termination on Windows, an abort or an out-of-memory condition can stop the process before it answers. Codex can let the call proceed in that case. The ordinary hook’s time-limit assurance does not extend to the experimental client.

## Protocol compatibility

The daemon in this release never sends a tool verdict. The version 2 protocol reserves verdicts and recording receipts for future use. Only a denial identified as a tool decision can qualify. A diagnostic refusal cannot qualify, even if it prints identical text. The client also requires the expected host output, matching request ID, valid digest and explicit intent to record. Any uncertainty after sending gives the refusal above.

A `written` receipt requires complete delivery to the host. Its digest covers the formatter name (`verdictKind`) and the exact canonical reply. Only `replyTool` can qualify. The guard checks the exchange and digest and claims the recording once. Additional bytes received before that claim invalidate the receipt. Later input or disconnection cannot undo a claim or trigger a second recording. Only a matching `done` confirms completion. A missing confirmation produces no second reply. A digest alone cannot identify the sender.

**Version 2 requests.** The guard checks framing and request ID first. An unknown top-level field closes the request without a reply. Adding one requires a new protocol version. A missing client version or a different version string gets a version decline. A client version of the wrong type closes the request. A matching build requires all remaining fields, including an absolute `cwd`, integer start time in milliseconds since the Unix epoch and only supported environment names with string values.

**Version 1 requests.** A complete, bounded version 1 request has six fields (`v`, `protocol`, `event`, `stdin`, `env` and `cwd`). The numeric values `1`, `1.0` and `1e0` mean version 1. Earlier experimental builds respond with `{"fallback":"CLIENT_VERSION"}` on one line and close without screening or deciding the call. The older client runs the ordinary hook. A version 2 client that receives a version 1 reply after sending refuses the call.

## Reading the shutdown counts

In this release, connections to the public socket leave all decision and hand-back counters at zero. The following descriptions also cover internal checks and earlier experimental builds.

The first line reports zero resident answers, opens and cache hits. The “sent to the hook” total counts each selected hand-back once, including older clients. The second line reports version 2 declines and withdrawals. A third line, `LEGACY_V1=<count>`, appears only for a positive number of version 1 hand-backs. These counts describe what the guard selected. They cannot confirm that the hook finished.

A separate `WALL_CLIP=<count>` line appears last only when the count is positive. It counts requests that reached a wall-clock limit while the monotonic timer still had time left. It also counts a client start time in the future once. In that case the daemon screens the request under its own time limits. This diagnostic can reflect time already spent by the client or a clock adjustment. The diagnostic itself adds nothing to the hand-back or protection counts.

The guard reports the first applicable reason in this order.

| Reason | Meaning |
|---|---|
| `CLIENT_VERSION` | A usable request ID came with a missing or different client version. |
| `MALFORMED_INPUT` | Standard input was invalid JSON, was not an object or was a malformed tool event. |
| `PROTECTIVE` | The guard recognized a protection or stopped for one of the two reasons below. |
| `WITNESS_POLICY` | A witness policy setting or file name was visible. |
| `NO_VERIFIED_HANDLE` | The check finished without a verified history handle, including when the policy remained unknown. |

The guard closes an unusable request without a decline. This includes an unknown protocol or non-tool route with valid object input, a failed screen or a screen that ran out of time. A withdrawal for a change during a provisional decision has its own counter, `CHANGED_DURING_DECISION`. It remains zero in this release.

When a command or path already establishes a protection, the guard counts it in `PROTECTIVE` alone, even if the route or setup also prevents a decision. It makes no additional file reads to refine the label. Two separate subtotals cover calls for which the guard could establish no independent protection.

* A difference in `SSH_AUTH_SOCK` or `IRONTRELLIS_CHALLENGE_PROFILE` is a route stop (`ROUTE_STOP`) when no protection has been established. The daemon checks the route before loading configuration. A route stop takes precedence even if configuration would also fail. It does not predict a refusal.
* A precaution (`PRECAUTION`) covers a name or setup the guard cannot resolve. Examples include a configuration it cannot load, a refused session route and a configuration change since admission. A project with a root `package.json` can be a checkout. A pinned program or one named in hook settings inside that project and outside `node_modules` can count as a precaution. The full hook reads the manifest to decide whether an exemption applies.

Subtract both subtotals from `PROTECTIVE` to get a lower bound on the number of calls involving protections. The preliminary check can stop before it has enough information to establish a protection. For actual refusals, use the ordinary hook’s decisions. If the guard cannot complete the preliminary check and sends no answer, there is no decline to count.

**Broken setup and version 2 counts.** The preliminary check parses the runtime pin and hook settings. It checks names and file attributes for the history and its owner keys. It never reads those records. When the only obstacle is a setup file it cannot load, key metadata it cannot check, or a history folder it cannot list, the guard counts a precaution within `PROTECTIVE`. Report precautions separately. They do not establish that the ordinary hook refused a call.

With a stable setup, the preliminary check reads the pin and settings but never opens the history. A supported settings alias that still resolves to the same file keeps its usual classification. The check saves the physical path during its first inspection and requires it to resolve the same way again. Just before opening that exact path, it checks that the target is a regular file without following a final link. It opens the file read-only in nonblocking mode with link following disabled for the final component. It checks the type and identity on the open descriptor before reading anything.

These platforms have no atomic way to open only a regular file. If the layout changes after the last check, the preliminary check can open the history or a newly appeared special file once. It closes the unexpected file without reading it, counts exactly one precaution and passes the call to the full hook. It never reads history or owner key contents.

Some problems require reading a record to recognize. A current, next or retired owner file may look readable and within the size limit while its contents are invalid. For any call with no non-empty name to check, including `TodoRead {}`, `Write {content}`, `Bash {}`, `Read {}`, `X {}` or `Write {file_path: ""}`, the preliminary label can still be `NO_VERIFIED_HANDLE` (or `WITNESS_POLICY` with a visible policy). The client runs the full hook once. It reads the record and refuses with `UNCHECKABLE_INPUT`. These labels measure the handoff, never the final decision.

**When the full hook must check the setup.** A precaution sends the call to the full hook. An early label cannot tell you whether owner records with readable metadata have valid contents. These examples show when the ordinary hook refuses with `UNCHECKABLE_INPUT`.

| Setup | Calls | Preliminary result |
|---|---|---|
| The history folder cannot be listed | TodoRead with no input fields | Precaution |
| Hook settings cannot be loaded | Read, Grep or TodoRead with no input fields | Precaution |
| The runtime pin cannot be loaded, including a malformed pin that appears usable | Read or TodoRead with no input fields | Precaution |
| A readable owner record contains invalid data | TodoRead with no input fields or Write with content only | The call can reach the ordinary hook with the cold or visible witness label |

For context on performance and the cost of checking the history, see the [historical measurements](../BENCHMARKS.md#the-resident-guard). They describe earlier builds.

*Last reviewed on 18 December 2026. This page is revisited at each release.*

## An older client that reports HOOK_NO_ANSWER

The client route is unavailable in this release. If an older experimental client reports `HOOK_NO_ANSWER` after sending a request, it cannot establish whether a decision was recorded. “Some files may have been written; check the history with irontrellis status.” Check before retrying, even if no operator line appears. Stop the old daemon, reinstall the ordinary hook and run `irontrellis doctor` from the same installation. The sections above explain the version checks and shutdown counts.
