# Guard reply checks for Node and C

These examples check the first response using in-memory bytes and elapsed times. They do not start a client, daemon or host hook.

## Contract

Decline labels have no rank. Every valid decline means the guard refused to decide and the client must run the full ordinary hook once. A client, other consumer or later build must never skip a check, grant permission or choose a weaker path based on a label. Use `finishAction` or `abortAction` in Node and `itw_finish_action` or `itw_abort_action` in C. These return no label to dispatch on. Keep the detailed outcomes for diagnostics and tests only.

Use one wait object and one exchange ID for the whole request. Measure time from the client's own start, including setup, with a monotonic clock. The remaining-time operation updates the high-water mark. Arm the two-second timer once before connecting, using the remaining time. Partial input cannot extend it. Only a failure before the first possible send leaves the request unsent. Unsolicited input before that send, even after setup expiry, is a protocol error and results in refusal.

Begin the request immediately before trying to write. A write failure after this point may follow a partial send. Refuse on doubt. The only exception that permits the local hook after sending is a complete named decline or withdrawal for this exchange. The local hook makes its own decision within the original budget.

LF completes the candidate. Pass all bytes observed through commitment. Even a single surplus byte seen before commitment invalidates the response. On ready, take a fresh elapsed reading after decoding and finish in the same callback. Waiting for close would delay a hand-back, and a verdict expecting a receipt may never close first. Once finished, a later close or data callback cannot change the outcome or cause another answer. On timeout or error before commitment call abort.

The verdict result requests validation only. Its digest covers the canonical host reply. Validate the host form and the recording intent separately before output. Keep the returned values private to the caller. They are not frozen. In C, keep the wait object off small stacks, check initialization and read the counted streams only after a check-verdict result.

## Client decision before Core binding

MR-539 addendum 08. The real guard still returns no resident decisions. The offline clients check a verdict only for the locally selected tool route, after the exchange, frame and digest checks. Only a denial in the host formatter's exact form with `writes=true` qualifies. Claude Code and Codex blocking replies require exit 2, empty stdout and a nonblank reason on stderr. A Codex tool denial requires exit 0 and its PreToolUse deny object. Cursor needs its deny object with matching messages and either exit 0 or exit 2 with a nonblank reason. Structured output includes the final LF. A warning on stderr never establishes recording intent.

Use one `GuardClient` or initialized `itd_client` per exchange. The C caller uses the embedded wait for begin and receive, then only `itd_finish` or `itd_abort` to consume the result. Supply a synchronous elapsed clock, read again after validation. Only a delivery action gives the caller the checked reply and its bound receipt. Ignore subsequent callbacks. Keep the C client off small stacks.

A bad or missing frame gives `NO_VALID_RESPONSE`. A different host form, including exit 0 with empty stdout and diagnostic stderr, gives `NOT_A_DENIAL`. A valid denial without intent gives `MISSING_INTENT`. Expiry during validation gives `EXPIRED`. Each means H8 `HOOK_NO_ANSWER`, cause guard, possible effect. Refuse without a receipt or an ordinary-hook retry. The generic codec still represents either recording bit and H10 still checks formatter parity.

**Deferred with S14.** An allow path needs a written recording-intent rule and a separate ruling before activation.

## Before sending

Only the two-argument installed tool entry is eligible. The client supplies its installed version (nonempty printable ASCII without spaces), original start in integer milliseconds since 1970, absolute working directory and unchanged stdin. A fresh 16-byte exchange ID is required. Use `itq_fresh_request` with a 33-byte destination for the ID and a lookup for the selected environment. It requests 16 bytes from the operating system for each exchange and publishes the lowercase hex ID only with a complete frame. A short read or an unavailable source leaves the request local. The ID ties messages to this exchange. It cannot authenticate a sender. A zero byte count in C or no request in Node means the call stays local before sending. Never send any prefix left in the scratch space. Check the remaining time before writing.

The Node entry adapter checks the enabled host and platform before reading the input. It rounds the front’s original wall start down to integer milliseconds for the frame only. It does not restart the monotonic timer. On Unix, the C encoder stays local if a directory or selected environment value is invalid UTF-8. Node may already have decoded such bytes as the Unicode replacement character. Byte parity for those operating-system strings requires valid UTF-8. Both encoders check the original stdin bytes.

The offline C fixture uses the fixed-ID encoder for the comparison with Node. It compares every frame byte through LF and the real selector’s answer. For each accepted frame it also generates two fresh C requests, checks that their IDs differ and reproduces both complete frames with the corresponding IDs. The C fixture also passes synthetic read counts to the conversion step. Counts zero through fifteen and seventeen yield no ID, no lookup and no frame. It leaves the OS source unchanged. This checks binding and formatting. It does not measure entropy quality, simulate an OS error or exercise a transport.

## Cost of the preliminary check

The preliminary check uses names, file attributes and access checks for the owner records. Before reading any settings or runtime pin, it compares every candidate with the observed history, pin, witness, absolute policy, pending owner and rotation records, connector, head and anchors. It also checks the opened descriptor against the observed identity. No session directory is enumerated. A direct session entry or a setup file with an additional link on the same device as the session folder counts as a precaution. This can overcount unrelated hard links. It does not change the ordinary hook's decision.

The additional-link check applies to the whole project. When the session folder exists and a settings file or runtime pin has multiple hard links on the same device as that folder, every otherwise clear call reaching the setup check counts as a precaution. Some calls already counted as protective can move into the precaution subset too. The effect lasts as long as that layout does. Examples include hard-linked home snapshots, a deduplicated Nix store and manually shared settings. A symbolic link alone does not increase the link count. Do not read the precaution total as a count of actual refusals.

The identity list covers the fixed record names above and direct session entries. It does not enumerate auxiliary files such as state journals, dispositions, refusal logs, reader pins or handovers. These checks assume a stable layout and do not establish the order of changes on a live filesystem. The observation assumes a stable setup. It cannot establish a single instant for all the files. The guard is limited to supported Unix entries. A Windows access check would not establish readability.

The strict retired-name check reads the folder entries before limiting the matching names. Its cost grows with the folder. The runtime pin reader has no byte limit. The two-second client budget still includes the time spent waiting for the guard. Measure both costs before activation and keep the full hook’s own checks intact.

## After a possible send

A guard refusal after a possible send does not establish whether a decision was recorded. Use the fixed guard cause of `HOOK_NO_ANSWER` and carry its `possible` effect through to any operator record. The existing worker helper receives a code alone and assumes no effect. Do not use that code-only route for a guard refusal. The guard-only local v2 object carries the same route and call slot, the code `HOOK_NO_ANSWER`, the cause `guard` and the effect `possible`. The receiver must first confirm the nonce and its reservation independently. It compares the route and slot with that binding. The object carries no session or configuration. A failure to record the operator line cannot change the refusal. Before activation, verify delivery of the saved line and the separate S43 rule that the guard never writes a decision without the required `written` message.

## Selecting a denial for delivery

The guard receives a completed local decision with its final host reply, recording intent and, for a denial, its original explanation and formatter. The tool form also needs its tool event. A representable reply keeps its exact stream bytes and exit code.

A denial may use the fixed short explanation only if the original formatter reproduces the denial and its own output cannot be encoded. The guard keeps any separate warnings on standard error. If the warnings alone caused the overflow, or the short reply still cannot be represented, the guard closes without an answer or a record. A client that already sent the request refuses locally. The hook does not decide a second time.

Use the receipt object paired with the selected line. Its digest covers the selected reply, including warnings. Keep the full decision for the record. Selection itself makes no write.

## After a complete host reply

The Node receipt module and C client header have no transport or storage. Use one object per side per exchange. Supply the request ID, the canonical reply digest and the independently checked recording intent. The decoded flag alone cannot establish that intent. The guard binds its own copy before sending its verdict.

On incomplete delivery call `close()`. Only after all bytes have been accepted by the system, pass the front's delivery classification and its original completion reading to `ClientReceipt.delivered`. Send the returned line once. A short or lost write has no retry. A late denial already classified as deliverable by the front has no further stay. An on-time reply with recording intent waits for `done` until the earlier of the host limit and 250 ms from completion. Use the same elapsed clock after sending and on each callback. Arm the timer with the remaining time. Losing the channel ends the wait. No result changes the host reply.

The exact UTF-8 words have these field orders, compact JSON and one terminating LF. The receipt uses `v, kind, id, sha256` with kind `written`. The completion uses `v, kind, id` with kind `done`. Pass all observed bytes to `GuardReceipt.receive` before claiming. On `ready` call `claim()` immediately in that callback. Only a true result starts the pending recording work. After it finishes, `recorded()` returns the completion line once. A channel closure before the claim cancels it. Closure after the claim cannot undo the work.

MR-539 addendum 07. Extra bytes or a duplicate before claim invalidate the sequence. The guard exposes the local reason in `notWrittenReason`. If the channel closes before the claim without a malformed receipt, the reason is “Not written. The receipt closed before the recording claim.” A malformed receipt keeps its own reason. After claim it finishes exactly one recording. Neither a later duplicate nor a disconnect can reopen that choice. The client cannot observe the claim. Its recording state is unsent before release, possible after release, and confirmed only after a complete matching `done` within the wait. When uncertain, `operatorLine()` or `itr_operator_line` gives the possible-effect sentence to the operator status view. This status does not add a host answer, persistent line, helper call, wire word or extra wait.

In C, check `itr_init` before use. Pass it the bound ID and canonical digest as terminated strings. `itr_delivered` returns the number of bytes to send from `written`, including LF. Zero means no send, regardless of any bytes in the buffer. Use `itr_remaining_ms` and `itr_receive` on the same object. On failed delivery or channel loss use `itr_close`.

The offline cases exercise the two receipt states with counted bytes and supplied clock readings. The C comparison checks the client’s receipt bytes, response parsing and wait limits. It does not establish host delivery, recording durability, live S14 or S43 behavior, or parity of the complete clients.

## Reproduce the offline comparison

After building Hooks, run `python3 -I -B test/support/step1b-check.py` from `packages/hooks` with Node on PATH. It checks all three readers, the request encoder, the client receipt and the client decision, and fails on a mismatch. The explicit `--c-only` option builds C fixtures and runs the two original Python-driven suites without Node or a Hooks build. The combined command is separate from the Node test suite.

To run only the wait comparison on macOS, use the platform C compiler as shown below. On Linux with OpenSSL headers, add `-lcrypto` after the source path.

```sh
out=$(mktemp -d) || exit 1
cc -std=c11 -O2 -Wall -Wextra -Wconversion -Wsign-conversion -Werror -pedantic \
  test/support/step1b-wait-reference.c -o "$out/wait" &&
node test/support/step1b-wait-cross.mjs "$out/wait"
```

The comparison uses whole buffers and single-byte fragments. The C reader also checks input before send, a full buffer without LF, fragments too large to fit, missing and invalid elapsed readings where representable, partial input, timeout, close ordering and reuse. The Node-specific callback cases are in `test/guard-wait.test.mjs`. Passing these examples establishes no live timing, delivery or recording result.
