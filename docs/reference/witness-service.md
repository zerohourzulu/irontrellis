# Witness service configuration and storage reference

This page is the exact reference for running the witness server, `irontrellis-witness`: its commands and signals, its `config.json`, its data directory and backups, and its health and metrics endpoints. It is for whoever operates a witness. How to deploy and maintain one is in [The remote witness §4](../WITNESS.md#4-run-and-maintain-the-service). This page states exact fields, codes and limits; it is not a new audit of the engine or a deployment test.

The four witness reference pages share one section numbering: §4 is the [service reference](witness-service.md), §5 the [client policy](witness-policy.md), §6 and §7 the [findings and rotation reference](witness-operations.md), and §9 and §10 the [protocol reference](witness-protocol.md). §3 and §8 are sections of [The remote witness](../WITNESS.md).

### Commands and signals

`irontrellis-witness init` creates the data directory (0700), the checkpoint key `witness-key.json` (0600) and `config.json` (0600), and prints the **verifier key** (`witness.example.com+<8 hex>+<base64>`): the only thing clients trust. The origin (first line of every checkpoint) defaults to `irontrellis-witness/<name>`; `--origin` sets another (never the literal `irontrellis-witness-latest/1`, the first line of the latest notes, §9.8). `init` refuses a directory that already holds a key, a config or a log. `token create` prints a registration token (`itw_` + 43 base64url characters, 256 bits) once and stores only its SHA-256 in `adminTokenHashes`. `serve` replays the log, logs one JSON object per line on stderr (the readiness line is `"msg":"listening"`), and serves plain HTTP. `irontrellis-witness verifier-key --data <dir>` prints the verifier key again.

Registration needs the admin token by default (`registration: "token"`); give it to whoever connects histories (`irontrellis witness add … --token`). Statements, key events and reads need no token: they are owner-signed, and everything the witness serves is meant to be public to its clients. The admin token also opens `POST /v1/admin/key-events`, the out-of-band delivery of an owner's key-event bundle (§7.3); `irontrellis-witness import-key-events --data <dir> <bundle>…` does the same offline while the server is stopped (it takes the server lock). Either way the bundle gets exactly the checks of the network route: the token or the lock only gate the channel.

Signals: SIGTERM or SIGINT stops accepting, finishes appends in flight, releases the lock and exits 0; SIGHUP reloads `adminTokenHashes` from the config (revoke a token by deleting its hash, then SIGHUP). `serve --reload-interval <seconds>` re-reads them whenever the config file changes instead (0 turns it off; otherwise at least 1 second, a smaller value is a usage error; off by default; 5 s by default on Windows, which has no SIGHUP and stops the server on Ctrl+C, Ctrl+Break or a closing console: [PLATFORMS §4](../PLATFORMS.md#4-processes-signals-and-locks)). `--reload-interval` adds a timer; on POSIX, SIGHUP still reloads. Every command takes `--json`, `--help` and `--version`; every usage error exits 2, including a bad `init --name` or `--origin` and a bad `serve --listen`, checked before anything is created. With `--json`, an error is `{ error: { code, message } }` with `code` one of `USAGE`, `INPUT_TOO_LARGE`, `DATA`, `CONFIG` or `INTERNAL`.

`serve`, `token create` and `import-key-events` take `--config <file>` for a config outside the data directory. `serve` and `import-key-events` take `--force-unlock`, which overrides a server lock left by a process that is not running (a lock that is not a regular file is never removed). `serve` refuses to start when the key's name differs from the config's `name`, or when the key file is readable by other users on POSIX (run `chmod 600`); it warns when the data directory is.

### 4.2 Configuration (`config.json`)

| key | default | meaning |
|---|---|---|
| `name` | (required) | the witness name, also the checkpoint key's name: 1..128 of letters, digits and `._:/-`, starting with a letter or digit |
| `origin` | `irontrellis-witness/<name>` | first line of every checkpoint; one printable ASCII line of at most 256 characters, with no leading or trailing space, not `irontrellis-witness-latest/1` |
| `listen` | `127.0.0.1:8411` | `host:port` (IPv6 as `[::1]:8411`); `serve --listen` overrides it |
| `registration` | `"token"` | `"token"`: `POST /v1/histories` needs `Authorization: Bearer <admin token>`; `"open"`: anyone may register |
| `adminTokenHashes` | `[]` | lowercase SHA-256 hex of each accepted admin token, compared in constant time |
| `rateLimit` | `{ "perIpPerMinute": 1200, "perHistoryPerMinute": 600, "monitoringPerIpPerMinute": 6000 }` | token buckets, burst one minute's worth; `0` disables one. The per-history bucket counts statement posts; key-event posts (`…/key-events`) have their own per-history bucket of the same size, so a flood of statements signed with a leaked key cannot starve the owner's rotation delivery; `/healthz` and `/metrics` have their own, more generous per-address bucket (`monitoringPerIpPerMinute`), so probes neither starve the API nor get starved by it |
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

Each append is written and fsynced before anything that depends on it is answered, so a crash loses nothing acknowledged. At start a torn final line (a crash mid-append, never acknowledged) is cut off with a warning. Any other malformed, non-canonical, out-of-order or rule-breaking line, or a log that no longer matches the last signed checkpoint (fewer entries than a checkpoint covered, or a different root), stops the server with the file and line named. After a storage failure while serving, or when its own stored supersede does not validate (witness protocol §9.2), the server refuses writes with 503 `INTERNAL`, `/healthz` answers 503 `failed`, and it needs a restart once the cause is fixed.

**Start-up.** The server first verifies the note of the last complete checkpoint record (its key, origin and size). Entries that checkpoint covers are replayed with the structural rules, and the root is compared the moment the tree reaches that size: the comparison shows they are the entries the witness signed. Every entry past the last checkpoint is re-verified with all acceptance rules (owner signatures, signer standing, rotations) before a new checkpoint is signed. With no checkpoint, every entry is re-verified; a last checkpoint that does not verify stops the server after every entry is re-verified (a forged entry is named first). A checkpointed prefix is committed to, not proven valid: `check-log` is the full verifier. A log that ends with a supersede pending (witness protocol §9.2) is valid; start-up logs a warn line, "incomplete rotation", naming the history, the `SUPERSEDED` leaf and the stage.

**Offline audit.** `irontrellis-witness check-log --data <dir>` replays the log under the acceptance rules, re-verifies every owner signature and key-event authorization (a `ROTATED` leaf carries the `previousHead` its owner signature binds, so it is verified from the leaf alone; a `SUPERSEDED` leaf's range must cover exactly the heads held after its last good head, ending at its own leaf, with the latest head and the count it names, and its rotation must be pre-rotated against the commitment the log recorded), recomputes the tree and checks every checkpoint in `checkpoints.jsonl`. It is read-only, prints `VALID` (exit 0) or `INVALID` with its problems (exit 1), and reports histories with recorded equivocations. It reports every `checkpoints.jsonl` problem and the first `log.jsonl` problem (later lines cannot be judged against a state that is already wrong). Warnings do not make a log invalid: a supersede pending gives one per history ("incomplete rotation: history … has a SUPERSEDED at leaf N whose head (or rotation) is not recorded yet", and JSON `incompleteRotations`), and a last checkpoint that does not cover the whole log gives another. `--verifier-key <vkey> --origin <origin>` audits a copy without the private key. It establishes that the log is internally consistent and signed by that key; it does not show that clients were shown the same log.

### 4.7 Monitoring

`GET /healthz` answers `{ status: "ok", entries, checkpointSize, checkpointAgeMs }`, or 503 with `status: "failed"` after a storage failure or when its own stored supersede does not validate. `GET /metrics` is Prometheus text; scrape it from inside your network (both proxy examples in `packages/witness/deploy/`, for Caddy and nginx, hide it), and set `metricsToken` (§4.2) to require `Authorization: Bearer <metricsToken>` on it. Both go through their own per-address rate limit (`rateLimit.monitoringPerIpPerMinute`, default 6000 a minute). Metrics: `irontrellis_witness_info`, `_entries`, `_entries_by_kind{kind}`, `_histories`, `_supersedes_pending` (histories with a supersede recorded but not completed), `_equivocating_histories`, `_equivocations_capped_total`, `_log_bytes`, `_checkpoint_size`, `_checkpoint_age_seconds`, `_appends_total`, `_append_seconds_total`, `_storage_failed` (after a storage failure or a stored entry that does not validate), `_requests_total{route,method,status}`, `_rejections_total{code}`, `_request_seconds_total`.

*Last reviewed: 09 December 2026. This page is revisited at each release.*
