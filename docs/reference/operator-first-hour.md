# A stolen key or a runaway agent • the first hour

## 1. Stop the programs now

Stop the agent, automatic restarts, hook host, gateways, relays and direct provider access. Confirm they stopped. Hooks can start fresh sessions or fail open. Keep the owner connected to witnesses. Use trusted tools and the authoritative history. Replace bracketed placeholders.

For an exposed or missing owner key, go to step 3. Otherwise do step 2 before calls and copies.

## 2. Stop old sessions and remove permissions

As owner, run these in order with the required approvals.

```sh
irontrellis handover <agent> --history <file>
irontrellis epoch advance <agent> --from <current> --to <next> --history <file>
irontrellis revoke <permission-id> --history <file>
```

Use the current session’s epoch and that number plus one. If no session is current, skip epoch advance and revoke now. A wrong epoch changes nothing. After TRANSITION_REJECTED check `irontrellis export --history <file> | grep -A 12 CONTROL_EPOCH_ADVANCED`. Use this agent’s last `toEpoch` as `--from`.

Check which prohibitions depend on these permissions. Preserve needed restrictions first, then revoke the agent's live permissions and the parents of its delegations. Check later permissions too. Find them with `irontrellis export --history <file> | grep -A 40 AUTHORITY_GRANTED`. Revoke each permission `authorityId` whose `granteeId` is this agent. Check the full export if matches are incomplete. Never revoke a prohibition to stop work.

Epoch advance stops old sessions only. `authorize` may still say ALLOW. Repeat handover and check each affected action.

```sh
irontrellis authorize --actor <agent> --action <action> --resource <resource> --history <file>
```

Expect DENY (exit 2). Check the actual answer. Investigate any remaining authority. Keep programs stopped.

## 3. If the owner key was stolen

Preserve a private copy of the history and side files. Restrict signer access. For an available current key and the committed next key on file, fetch the latter from safe storage.

```sh
irontrellis owner rotate-key --next-key <next-key-file> --reason "key stolen" --history <file>
```

Confirm ROTATED and witness delivery. Secure the newly generated next key offline immediately. Keep retired keys and receipts. If both keys were copied, someone else may rotate first. Preserve competing histories. A separate copy can still verify.

For multiple owners collect the required approvals with `irontrellis cosign` on each owner’s computer. For KEY_UNAVAILABLE follow [owner recovery](../OPERATOR.md#43-recovering-lost-or-stolen-owner-keys) if policy permits. Restore authorized signer access before further writes. Never restart an unfinished rotation from scratch.

Rotation leaves agents, grants and sessions in place. List all agents with `irontrellis export --history <file> | grep -A 5 AGENT_CREATED`. Run handover for each. Apply step 2 to suspect agents and revoke unexplained permissions.

## If a command fails

- ROLLBACK_DETECTED — another copy reached the witness first, or yours is old. Keep all programs stopped. Keep every copy. Never accept rollback or remove the witness. Never use `--accept-loss`. Call the witness operator and contact the maintainers. If a thief wrote the later events and your copy is complete, see the end of [owner recovery](../OPERATOR.md#43-recovering-lost-or-stolen-owner-keys).
- HISTORY_CONFLICT — identify the reported process, stop it safely and retry after it exits. Keep the lock file.
- WITNESS_UNAVAILABLE or ROTATION_NEEDS_WITNESSES — keep work stopped. Contact the witness operator. See [witness operations](witness-operations.md), §§6.4 and 7.6. Required witness access can block even emergency rotation. Check the recorded head before retrying. Complete witness delivery with `irontrellis witness sync --history <file>` once reachable.
- ROTATION_BATCH_INCOMPLETE — preserve the marker and finish the pending change with the owners. A successful status command does not clear the hold.

## 4. Call, preserve and trace

Alert other owners, incident lead and provider. Ask them to halt pending work and preserve logs. Include the privacy lead when needed. Give IDs and UTC times privately. Send no keys.

Keep restricted copies of history, pin, receipts, pending files, gateway records and host logs. Store owner and next keys separately. Compare the head with independent checkpoints.

```sh
irontrellis verify --history <file> --expect-history-id <id>
irontrellis brief --history <file>
irontrellis survives <agent> --history <file>
irontrellis export --history <file> > <new-private-file>
```

Check configured witnesses with `irontrellis witness status --history <file>`. Read each result even on exit 0. NO_WITNESS is expected for an unwitnessed history. Match events and open duties to provider receipts. Allowed hook calls may leave no history entry. Check host logs. Never repeat an uncertain call blindly.

**Prepare beforehand.** Record history path and ID, agent names, next-key location and emergency numbers separately.

## Put these dates in your calendar

Record actual deadlines. Defaults below. Add `--history <file>` to `irontrellis` commands.

| When | What stops and what to do |
|---|---|
| Hook agent, 24 hours | Checked calls can fail. Operator, check `irontrellis-hook session list`. Close the old host session and start another with owner approval. |
| Gateway sessions, 7 days | Calls stop. The last-day warning appears only at startup. Finish jobs. Owner, run `irontrellis-mcp-gateway renew --config <gateway.json>` and restart the client. Early renewal requires `--fence`, ending both agents’ other current sessions too. |
| Suggested gateway grants, 7 days | Calls relying on them stop. Renewal does not extend permissions. Owner, review with `irontrellis export`. |
| Initial hook grant, 30 days | Permission ends. Owner, replace either grant only if needed with `irontrellis grant <new-id> --to <agent> --actions <actions> --resources <resources> --expires <time>`. |
| Hook connector, 365 days | **Put the connector's recorded `expiresAt` in your calendar;** it is 365 x 24 hours after setup, and nothing announces it. `irontrellis export` shows it. From then on two kinds of refusals are no longer recorded. Owner, renew it before that day: [Hook connector near or past its end](operator-integrations-platforms.md#hook-connector-near-or-past-its-end). |
| Witness answer, at most 24 hours | Required checks can block sooner. Operator, restore service and check `irontrellis witness status`. |
| Timed prohibition ends | Restrictions lapse. Grants can work again. Owner, review `irontrellis export` beforehand. |
| Event budget | New jobs need 12 free slots, even in OPEN mode. Owner, check `canDeclareJob` with `irontrellis capacity --json` regularly. |
