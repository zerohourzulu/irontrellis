# Gateway known limitations

`reconcile-fenced` can record a host-scoped admission-lapse closure when a still-current session's configured local key
file is missing and the other reconciliation checks pass. The exclusive lease covers cooperating processes using that
storage directory. It is not a distributed lock and does not disable another copy of the key or a programmatic signer
already held in memory. The closure reports only `NOT_DISPATCHED_BY_THIS_HOST`; it does not establish what another host
or the provider did. See [operations](OPERATIONS.md#reconcile-a-lapsed-admission) for the required checks.

The storage-generation check detects loss or replacement of the attempt directory, not deletion of an individual
attempt file while its containing directory remains intact. A missing file alone cannot establish that a request
was never sent. Preserve attempt records, stop the gateway, and review the retained history and external outcome
before using `irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>`.

Packing never removes a record file. `irontrellis-mcp-ops pack` and packing at close add segments under `<storage>/packed/` and leave every original file in place, so a record directory only grows. The retention policy event of version set 2.4 cannot be written yet (`RETENTION_INACTIVE`). See known issue 81 in the repository's `docs/records/KNOWN-ISSUES-r3.md`.

The relay needs an embedding host. A gateway started from the command line cannot run it: live anchoring is supplied only by a host that calls `createGateway`, and `gateway.json` has no field for it. A gateway started with a `relay` block and no live anchoring refuses to start (`INVALID_CONFIG`, reason `RELAY_ANCHORING_REQUIRED`).

