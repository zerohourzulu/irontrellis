# Witness service configuration and storage reference

This page is the exact reference for running the witness server, `irontrellis-witness`: its commands and signals, its `config.json`, its data directory and backups, and its health and metrics endpoints. It is for whoever operates a witness. How to deploy and maintain one is in [The remote witness §4](../WITNESS.md#4-run-and-maintain-the-service). This page states exact fields, codes and limits; it is not a new audit of the engine or a deployment test.

The four witness reference pages share one section numbering: §4 is the [service reference](witness-service.md), §5 the [client policy](witness-policy.md), §6 and §7 the [findings and rotation reference](witness-operations.md), and §9 and §10 the [protocol reference](witness-protocol.md). §3 and §8 are sections of [The remote witness](../WITNESS.md).

### Commands and signals

`irontrellis-witness init` creates the data directory (0700), the checkpoint key `witness-key.json` (0600) and `config.json` (0600), and prints the **verifier key** (`witness.example.com+<8 hex>+<base64>`): the only thing clients trust. The origin (first line of every checkpoint) defaults to `irontrellis-witness/<name>`; `--origin` sets another (never the literal `irontrellis-witness-latest/1`, the first line of the latest notes, §9.8). `init` refuses a directory that already holds a key, a config or a log. `token create` prints a registration token (`itw_` + 43 base64url characters, 256 bits) once and stores only its SHA-256 in `adminTokenHashes`. `serve` replays the log, logs one JSON object per line on stderr (the readiness line is `"msg":"listening"`), and serves plain HTTP. `irontrellis-witness verifier-key --data <dir>` prints the verifier key again.

Registration needs the admin token by default (`registration: "token"`); give it to whoever connects histories (`irontrellis witness add … --token`). Statements, key events and reads need no token: they are owner-signed, and everything the witness serves is meant to be public to its clients. The admin token also opens `POST /v1/admin/key-events`, the out-of-band delivery of an owner's key-event bundle (§7.3); `irontrellis-witness import-key-events --data <dir> <bundle>…` does the same offline while the server is stopped (it takes the server lock). Either way the bundle gets exactly the checks of the network route: the token or the lock only gate the channel.

Signals: SIGTERM or SIGINT stops accepting, finishes appends in flight, releases the lock and exits 0; SIGHUP reloads `adminTokenHashes` from the config (revoke a token by deleting its hash, then SIGHUP). `serve --reload-interval <seconds>` re-reads them whenever the config file changes instead (0 turns it off; otherwise 1 to 86,400 seconds, any other value is a usage error; if the config can't be read, the earlier tokens stay valid; off by default; 5 s by default on Windows, which has no SIGHUP and stops the server on Ctrl+C, Ctrl+Break or a closing console: [PLATFORMS §4](../PLATFORMS.md#4-processes-signals-and-locks)). `--reload-interval` adds a timer; on POSIX, SIGHUP still reloads. Every command takes `--json`, `--help` and `--version`; every usage error exits 2, including a bad `init --name` or `--origin` and a bad `serve --listen`, checked before anything is created. With `--json`, an error is `{ error: { code, message, errorReason?, nextStep, outcome } }` with `code` one of `USAGE`, `INPUT_TOO_LARGE`, `DATA`, `CONFIG`, `FILE_UNAVAILABLE` or `INTERNAL`, or the library's own code.

`serve`, `token create` and `import-key-events` take `--config <file>` for a config outside the data directory. `serve` and `import-key-events` take `--force-unlock`, which overrides a server lock left by a process that is not running (a lock that is not a regular file is never removed). First stop every host, container and automatic restart that uses this data directory: another host's process can't be seen from here. Two servers on one log show clients two logs, and that can't be repaired. `serve` refuses to start when the key's name differs from the config's `name`, or when the key file is readable by other users on POSIX (run `chmod 600`); it warns when the data directory is.

**The account.** `token create` writes `config.json` anew, so the file then belongs to the account that ran the command. Run it as the server's own account. With the systemd unit, plain `sudo irontrellis-witness token create` leaves a file of root that the service cannot read at its next reload or start; use the `systemd-run` command at the top of `irontrellis-witness.service`.

#### A lock left after a hard stop

A server that ends without its clean stop (a kill, `docker rm -f`, power loss) leaves `server.lock`. The next start takes the lock over by itself when it can tell that the holder is gone. It cannot tell when the lock names another host, as after a new container without a fixed host name, or when another program now has the old process number. Then `serve` is refused with "another witness server holds the lock". The data is not the cause: do not restore a backup.

First make sure that no witness server runs on this data directory. Then:

* **Docker** (names as in [Run the witness with Docker](WITNESS-IMAGE.md)): start one container with the image's own arguments and `--force-unlock`.

  ```sh
  docker rm -f irontrellis-witness
  docker run -d --name irontrellis-witness --hostname irontrellis-witness \
    -v irontrellis-witness-data:/data -p 127.0.0.1:8411:8411 "$image" \
    serve --data /data --listen 0.0.0.0:8411 --force-unlock
  ```

  Once it is healthy, stop it with `docker stop irontrellis-witness` (that releases the lock), remove it, and start the usual container without `--force-unlock`. A container that keeps the option would override a living server's lock at every start. With the fixed `--hostname`, a replacement container takes a left lock over by itself.
* **systemd:** `sudo systemctl stop irontrellis-witness`, `sudo rm /var/lib/irontrellis-witness/server.lock`, `sudo systemctl start irontrellis-witness`.

### 4.2 Configuration (`config.json`)

| key | default | meaning |
|---|---|---|
| `name` | (required) | the witness name, also the checkpoint key's name: 1..128 of letters, digits and `._:/-`, starting with a letter or digit |
| `origin` | `irontrellis-witness/<name>` | first line of every checkpoint; one printable ASCII line of at most 256 characters, with no leading or trailing space, not `irontrellis-witness-latest/1` |
| `listen` | `127.0.0.1:8411` | `host:port` (IPv6 as `[::1]:8411`); `serve --listen` overrides it |
| `registration` | `"token"` | `"token"`: `POST /v1/histories` needs `Authorization: Bearer <admin token>`; `"open"`: anyone may register |
| `adminTokenHashes` | `[]` | lowercase SHA-256 hex of each accepted admin token, compared in constant time |
| `rateLimit` | `{ "perIpPerMinute": 1200, "perHistoryPerMinute": 600, "monitoringPerIpPerMinute": 6000 }` | token buckets, burst one minute's worth; `0` disables one. Each API request with a recognized route and allowed method counts against its client address (`perIpPerMinute`) before body reading. Health and metrics share a separate bucket. `perHistoryPerMinute` applies twice to the posts for one history: to what one address sends for it, whatever it is, and to what the witness records for it, from all addresses together. The second counts only a statement or key event that verified and was new; a request that does not verify, or a repeat of something the witness already holds, never uses it up. In both, key-event posts (`…/key-events`) have their own bucket of the same size, so a flood of statements signed with a leaked key cannot starve the owner's rotation delivery. Clients that reach the witness through a proxy share one address unless `trustProxy` is set; `/healthz` and `/metrics` have their own, more generous per-address bucket (`monitoringPerIpPerMinute`), so probes neither starve the API nor get starved by it |
| `maxHistories` | `10000` | registrations beyond it get 503 `HISTORY_LIMIT_REACHED` |
| `checkpointIntervalMs` | `0` | `0`: a checkpoint after every append; otherwise at most one per interval (0..60 000), and a reply waits for the checkpoint that covers it |
| `trustProxy` | `false` | `true`: the peer is a trusted proxy and the client address is the last `X-Forwarded-For` hop; or a list of proxy addresses to skip from the right |
| `requestTimeoutMs` | `10000` | whole-request receive timeout (408), at least 100 |
| `metricsToken` | (none) | when set, `GET /metrics` needs `Authorization: Bearer <metricsToken>` (401 otherwise); 16..512 visible ASCII characters. `/healthz` stays open |

Unknown keys are refused, so a typo cannot silently weaken a limit. The origin and the key cannot change for an existing data directory (the server refuses to start when the last checkpoint does not verify with them); a new key means a new directory (§8).

### 4.6 The data directory, backups and key custody

| file | content |
|---|---|
| `log.jsonl` | one canonical JSON line `{"index":N,"entry":{…}}` per Merkle leaf (§9.3). The only source of truth: at start the server replays it and rebuilds the tree and every history's state (below) |
| `checkpoints.jsonl` | every checkpoint issued, `{note, size, time}`, for audit |
| `witness-key.json` | `{version: "irontrellis-witness-key/1", name, publicKey, verifierKey, privateKey}` (0600); the private key is a signed-note signer key `PRIVATE+KEY+<name>+<hash>+<base64>` |
| `config.json` | §4.2 (0600) |
| `server.lock` | the single-writer lock |

Each append is written and fsynced before anything that depends on it is answered, so a crash loses nothing acknowledged. At start a torn final line (a crash mid-append, never acknowledged) is cut off with a warning. Any other malformed, non-canonical, out-of-order or rule-breaking line, or a log that no longer matches the last signed checkpoint (fewer entries than a checkpoint covered, or a different root), stops the server with the file and line named. After a storage failure while serving, or when its own stored supersede does not validate (witness protocol §9.2), the server refuses writes with 503 `INTERNAL`, `/healthz` answers 503 `failed`, and it needs a restart once the cause is fixed. Until then it issues no checkpoint: a request that a published checkpoint covers is still answered, and one that needs a new checkpoint gets the same 503. A checkpoint line that couldn't be stored whole was never published. The server cuts it back at once, or at the next start.

**After a 500 or 503 for a statement,** or no answer at all, it may still be in the log: the entry can be stored although its checkpoint wasn't. Send the same statement again once the server answers, unchanged. A previously recorded head can return 200 with its receipt. Check for a later superseding rotation, and compare the position and hash with your history before you decide anything else. `irontrellis witness sync` does this for the latest head of a history.

**One broken line in `checkpoints.jsonl`.** Versions before 1.0.0-rc.5 could join a new line to an incomplete one after a full disk. The server then stops at every start with `checkpoints.jsonl line N: not JSON`. Don't put an older backup in its place: that is a rollback for clients that saw a later checkpoint, and they can report a split view. Work on a copy:

1. Stop the service and make room on the disk. Copy the whole data directory to a new place that only the server's account can read (it holds the private key): `cp -Rp <dir> <copy>`. `diff -r <dir> <copy>` must print nothing. From now on, change nothing in the original directory.
2. Run `irontrellis-witness check-log --data <copy>`. Go on only if its one `problem` is line N of `checkpoints.jsonl`, "not JSON". Note the number of `entries`.
3. In the copy, write the corrected file under a new name, with the line's number for N: `cp -p checkpoints.jsonl checkpoints.new`, then `sed 'Nd' checkpoints.jsonl > checkpoints.new`.
4. Compare: `diff checkpoints.jsonl checkpoints.new` must print two lines only, `Nd…` and the broken line after `<`. So one line is gone and all others are the same, byte for byte. No number after `"size":` in the broken line may be larger than `entries`. Then `mv checkpoints.new checkpoints.jsonl`, still in the copy.
5. Run `check-log` on the copy again. It must say `Log VALID` with the same number of entries. That alone isn't enough: a note that the file has no checkpoints or ends in a torn line means stop.
6. On each client, run `irontrellis witness status --no-remote --json` for the affected history. Match the saved `origin` and `verifierKey` with `config.json` in the copy and with `irontrellis-witness verifier-key --data <copy>`. Check that the copy holds the matching history, position and hash (`historyId`, and `latest` of this witness). A text match alone does not establish this; this command compares the three in one entry:

   ```sh
   node -e 'const [file,id,position,hash]=process.argv.slice(1);const found=require("fs").readFileSync(file,"utf8").trim().split("\n").some((line)=>{const {entry}=JSON.parse(line),head=entry.signedStatement?.statement.head;return entry.historyId===id&&head?.position===Number(position)&&head.hash===hash});console.log(found?"recorded in the copy":"NOT in the copy")' <copy>/log.jsonl <historyId> <position> <hash>
   ```

   If a client saved a checkpoint, compare its root at the same size. The client's `<history>.witness.json` has it as `checkpoint.note`: size and root are its second and third lines. In the copy, compare with the line of that size in `checkpoints.jsonl`, or with the `root` that `check-log` prints if the size is `entries`. Stop and ask the maintainers if you cannot confirm the evidence.
7. Start the service on the copy (`--data <copy>`). It signs a checkpoint for the whole log. Keep the original directory.

In every other case leave the service stopped, change nothing and ask the maintainers: more than one broken line, a broken line in `log.jsonl`, or evidence that is missing or different.

**Start-up.** After a crash, start one program first, then the others. If the witness answers 503 because it lost its data directory lock, start it again ([known issue 175](../records/KNOWN-ISSUES-r4.md#start-one-after-crash)). The server first verifies the note of the last complete checkpoint record (its key, origin and size). Entries that checkpoint covers are replayed with the structural rules, and the root is compared the moment the tree reaches that size: the comparison shows they are the entries the witness signed. Every entry past the last checkpoint is re-verified with all acceptance rules (owner signatures, signer standing, rotations) before a new checkpoint is signed. With no checkpoint, every entry is re-verified; a last checkpoint that does not verify stops the server after every entry is re-verified (a forged entry is named first). A checkpointed prefix is committed to, not proven valid: `check-log` is the full verifier. A log that ends with a supersede pending (witness protocol §9.2) is valid; start-up logs a warn line, "incomplete rotation", naming the history, the `SUPERSEDED` leaf and the stage.

**Offline audit.** `irontrellis-witness check-log --data <dir>` replays the log under the acceptance rules, re-verifies every owner signature and key-event authorization (a `ROTATED` leaf carries the `previousHead` its owner signature binds, so it is verified from the leaf alone; a `SUPERSEDED` leaf's range must cover exactly the heads held after its last good head, ending at its own leaf, with the latest head and the count it names, and its rotation must be pre-rotated against the commitment the log recorded), recomputes the tree and checks every checkpoint in `checkpoints.jsonl`. It is read-only, prints `VALID` (exit 0) or `INVALID` with its problems (exit 1), and reports histories with recorded equivocations. It reports every `checkpoints.jsonl` problem and the first `log.jsonl` problem (later lines cannot be judged against a state that is already wrong). Warnings do not make a log invalid: a supersede pending gives one per history ("incomplete rotation: history … has a SUPERSEDED at leaf N whose head (or rotation) is not recorded yet", and JSON `incompleteRotations`), and a last checkpoint that does not cover the whole log gives another. `--verifier-key <vkey> --origin <origin>` audits a copy without the private key. It establishes that the log is internally consistent and signed by that key; it does not show that clients were shown the same log.

### 4.7 Monitoring

`GET /healthz` answers `{ status: "ok", entries, checkpointSize, checkpointAgeMs }`, or 503 with `status: "failed"` after a storage failure or when its own stored supersede does not validate. `GET /metrics` is Prometheus text; scrape it from inside your network (both proxy examples in `packages/witness/deploy/`, for Caddy and nginx, hide it), and set `metricsToken` (§4.2) to require `Authorization: Bearer <metricsToken>` on it. Both go through their own per-address rate limit (`rateLimit.monitoringPerIpPerMinute`, default 6000 a minute). Metrics: `irontrellis_witness_info`, `_entries`, `_entries_by_kind{kind}`, `_histories`, `_supersedes_pending` (histories with a supersede recorded but not completed), `_equivocating_histories`, `_equivocations_capped_total`, `_log_bytes`, `_checkpoint_size`, `_checkpoint_age_seconds`, `_appends_total`, `_append_seconds_total`, `_storage_failed` (after a storage failure or a stored entry that does not validate), `_requests_total{route,method,status}`, `_rejections_total{code}`, `_request_seconds_total`.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
