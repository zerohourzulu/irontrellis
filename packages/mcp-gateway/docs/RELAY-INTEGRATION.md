# Relay integration and command results

The relay records an admitted call's wait for anchoring in the signed history. This page defines the 1.0.0-rc.3 host configuration and the r4 command and step-writer contracts. The live-anchoring requirements and deployment limits remain those in [LIVE-ANCHORING.md](LIVE-ANCHORING.md).

## Configure the relay in an embedding host

Add this block to an otherwise complete `gateway.json`:

```json
{
  "relay": {
    "expiresAfterMs": 86400000
  }
}
```

`expiresAfterMs` is an integer from 1,000 through 2,592,000,000 milliseconds; the default is 86,400,000. The relay also requires the gateway's connector session and live anchoring supplied by the embedding host.

In 1.0.0-rc.3, the embedding host passes both `relay` and `anchoring` to `createGateway`. The JSON relay block carries data; it does not configure the installer callback required by live anchoring. `gateway.json` has no anchoring serializer or installer-module field. The relay block cannot name a module to import; installer code is supplied by the embedding host. See the [host API configuration](LIVE-ANCHORING.md#host-api-configuration), including `readInstanceImmutables`, report custody and the installer's responsibilities.

A CLI-served gateway configured with `relay` and no host-supplied anchoring must refuse at startup. The refusal names the missing anchoring integration, gives the next step of using an embedding host, and points to `LIVE-ANCHORING.md`; it must not silently ignore the relay block. Supplying the block alone does not make a CLI-served gateway an anchored gateway.

## Relay format labels

The two labels first read by release 1.0.0-rc.3 are listed in the generated [format-release reference](../../../docs/reference/format-releases.md):

| Label | Meaning |
|---|---|
| `irontrellis-relay-authorization/1` | The authorization hash for a session-signed relay row. It binds the row payload, event id, event type, timestamp, preceding history head and session binding. |
| `irontrellis-relay-command/1` | The hash domain for an operator command's deterministic, intent-scoped row id. |

These labels belong to relay authorization and command identity. Relay rows are part of format-2 version set 2.4. The formulas are implemented in Core's [`events.ts`](../../core/src/events.ts).

## What a command result establishes

The r4 interpretation of `RECORDED` with `written: true` is that this invocation established that the logical command is recorded after its append attempt. It does not attribute the physical append to this process. For example, this invocation can receive an unknown write result, another process can record the same command, and the subsequent lookup can establish that the command is recorded.

`ALREADY_RECORDED` with `written: false` means the command was found before a new append attempt. Its `recorded` metadata identifies the original row; `relay` shows the chain as observed now. A later release, hold, cancellation or reschedule may therefore appear in `relay`. Success establishes that the command is in the history once; it does not establish that its effect is still the chain's current state.

Repeat an uncertain command with the same operation and command id. Use a new command id for a new decision. `WRITE_UNCONFIRMED` retains `written: "UNKNOWN"`; it does not establish either presence or absence of the row.

## When a step writer closes

The run-scoped writer's window ends when Core regains control from the host hook and synchronously closes the projection. A microtask queued by the hook can run after its returned promise is fulfilled but before that Core continuation. A step accepted in that interval still belongs to the hook's chain and must settle before dispatch validation begins.

After a normal return, Core drains every accepted step. After a throw or rejection, Core closes the writer, refuses steps that have not begun, and drains the step already in flight before continuing the run's failure path. Calls after closure refuse with `INVALID_INPUT` and reason `RELAY_STEP_CLOSED`.

The host must await each required relay write and stop dispatch when it fails. Draining an unawaited failure does not turn a host's `READY` answer into a refusal by itself.

## Command ids and collisions

Core derives an operator row's event id as:

```text
"relay:" + hashCanonical(["irontrellis-relay-command/1", intentId, commandId], "sha256")
```

The command id is scoped to the intent. The same id and command inputs identify the same logical command, even when other operator rows occur between attempts.

This derivation does not reserve an exclusive namespace. Another writer that knows the intent and command id can use the derived event id first. A collision with another event, or reuse for different command inputs, refuses with `RELAY_COMMAND_ID_REUSED`; choose another command id. Use an unpredictable unique id when deliberate preemption matters.
