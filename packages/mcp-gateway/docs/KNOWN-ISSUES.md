# Gateway known limitations

`reconcile-fenced` can record a host-scoped admission-lapse closure when a still-current session's configured local key
file is missing and the other reconciliation checks pass. The exclusive lease covers cooperating processes using that
storage directory. It is not a distributed lock and does not disable another copy of the key or a programmatic signer
already held in memory. The closure reports only `NOT_DISPATCHED_BY_THIS_HOST`; it does not establish what another host
or the provider did. See [operations](OPERATIONS.md#reconcile-a-lapsed-admission) for the required checks.

The storage-generation check detects loss or replacement of the attempt directory, not deletion of an individual
attempt file while its containing directory remains intact. A missing file alone cannot establish that a request
was never sent. Preserve attempt records. Leave the gateway running while you look: it remembers what it sent, and a stop
makes it forget. Review the retained history and external outcome
(the provider can show a call late, so allow for its delay) before using `irontrellis-mcp-ops reconcile-fenced --config <gateway.json> --operation <operation-id>`. If the call may
already have been sent, the command changes nothing until you add `--allow-possible-second-send` or
`--provider-shows-no-call`. Add one of them only if the provider shows that the job was not carried out; with any doubt, add none
([what to look for](OPERATIONS.md#reconcile-a-lapsed-admission)).

Some losses leave no sign that a call was sent. While the gateway runs, it remembers what it sent. After a restart it can
send such a call a second time:

- **An older copy of the storage directory was put back.** The copy was made after the job was admitted and before the call
  was sent, and the gateway uses live anchoring. If the copy holds a recovery permit that was not used yet, and no other
  trace is left, the call can also go out again without live anchoring. This lasts until the permit expires, 15 minutes
  after it was given, or until the history changes.
- **Older copies of both the history and the storage directory were put back**, from before the job was admitted.
- **The job was admitted with live anchoring, but its call was sent while anchoring was off**, and the attempt file is lost.
- **The attempt file and the barrier records of a job were both lost**, its kept request is still there, and the gateway uses live
  anchoring. Nothing shows the loss then. If the kept request is lost too, the gateway sends nothing: the outcome is unknown.
  Put that file back only after the provider shows that the call isn't there: with it, the gateway sends the job without a permit.

A job that was admitted before the host turned live anchoring on has no kept request. After the change its outcome is unknown too,
and the gateway doesn't send it.

Don't put back an older copy of the storage directory or the history while a job's outcome is open. If you had to, check
with the provider before you run the job again. If the call is there, never run the job again. Without a relay, no command stops it
([what to do](OPERATIONS.md#reconcile-a-lapsed-admission)).

A job that waited and whose access was then withdrawn needs the owner. The gateway no longer closes it by itself, because it
can't prove that the call was never sent. Two limits apply to such a job:

- **The agent's key.** While the agent's session is still current, `reconcile-fenced --provider-shows-no-call` closes the job
  only once the key file named in `gateway.json` is gone. With the key file there it refuses (`KEY_UNAVAILABLE`).
- **The relay's list.** After the owner closed the job, `relay-queue` still shows it as it was, with a next step that no longer
  fits. A run of a closed job sends nothing. `irontrellis-mcp-ops relay-cancel` takes the job off the list, unless it was
  never registered there (`RELAY_UNKNOWN_INTENT`).

Packing never removes a record file. `irontrellis-mcp-ops pack` and packing at close add segments under `<storage>/packed/` and leave every original file in place, so a record directory only grows. The retention policy event of version set 2.4 cannot be written yet (`RETENTION_INACTIVE`). See known issue 81 in the repository's `docs/records/KNOWN-ISSUES-r4.md`.

The relay needs an embedding host. A gateway started from the command line cannot run it: live anchoring is supplied only by a host that calls `createGateway`, and `gateway.json` has no field for it. A gateway started with a `relay` block and no live anchoring refuses to start (`INVALID_CONFIG`, reason `RELAY_ANCHORING_REQUIRED`).

An empty host lease file is never removed without you. A gateway killed while it starts can leave `gateway-host.lock.json` empty. Every start then refuses (`HOST_ALREADY_OWNED`) until you stop everything that uses the storage directory and run `irontrellis-mcp-ops recover-dead-host --config <gateway.json> --confirm-all-stopped` ([An empty lease file](OPERATIONS.md#an-empty-lease-file)). On Windows that command removes the file only on a local fixed NTFS drive. Elsewhere on Windows it refuses (`EXCLUSION_UNPROVEN`), and the owner of the storage directory must check the file before anything is done with it. A lease file that holds bytes that are not a lease record is never removed by a command: the refusal says to keep a copy and delete it by hand.

A file put back at the lease's name is checked by its identity at one moment. After a start or `recover-dead-host` puts a set-aside lease file back, it checks that the name holds the same file (the same device and file number) with one link. A different file that the file system gave the same file number, which some file systems do with a number just freed, passes that check. The command then refuses from what is at the name, as a start does, and removes nothing.
