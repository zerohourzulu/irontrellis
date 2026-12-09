# Experimental: Rekor v2 anchoring backend (prototype)

This folder holds a prototype backend for the draft profile in [PROFILE.md](PROFILE.md). The backend publishes an `irontrellis-anchor-statement/1` to a Sigstore Rekor v2 (rekor-tiles) log as a `hashedrekord` entry signed by a dedicated publisher key. It then verifies that the exact statement bytes are included under a log-signed checkpoint.

The folder is not a published package and makes no stability promise. The profile is a proposal that no ruling has adopted.

Core now ships its own Rekor v2 path (`packages/core/src/rekor.ts`, `irontrellis anchor --kind rekor` and `anchor verify`; [docs/reference/anchoring-rekor.md](../../docs/reference/anchoring-rekor.md)). It took this folder's Merkle and signed-note checks and its publisher-key approach, but logs the owner-signed head attestation rather than an `irontrellis-anchor-statement/1`, and does not check witness cosignatures or consistency. This folder stays the place for the statement profile, witnesses, tiles and monitoring.

**Public logs are never written.** `guardWriteUrl` refuses `*.sigstore.dev` and `*.sigstage.dev` outright, and refuses any other non-loopback host unless the caller passes `allowRemote`.

## Files

| File | What it does |
|---|---|
| `src/merkle.mjs` | RFC 9162 leaf and node hashes, inclusion and consistency verification, and proof construction. |
| `src/note.mjs` | C2SP signed-note checkpoints with an Ed25519 log key, and `cosignature/v1` witness lines. |
| `src/tiles.mjs` | Reads C2SP tlog-tiles over HTTP or from a directory: hash tiles, entry bundles, and proofs built from tiles. |
| `src/profile.mjs` | The draft manifest, trust root and load checks, and statement building and binding. |
| `src/client.mjs` | `submitStatement`, `verifyRekorAnchor`, `monitorPublisher`, `headlineOf` and the write guard. |
| `tools/record-fixture.mjs` | Records `test/fixtures/local-rekor-v2.json` from a local server. |

## Tests

Run from this folder with Node 22.18 or later. No build or install is needed, because the code imports Core's `.ts` sources directly.

```
node --test "test/*.test.mjs"     # offline: 16 tests; the 3 live tests skip
```

## Running a local Rekor v2

The server is rekor-tiles with its POSIX backend. Nothing leaves the machine.

```
git clone https://github.com/sigstore/rekor-tiles && cd rekor-tiles
go build -o rekor-server-posix ./cmd/rekor-server/posix
openssl genpkey -algorithm ed25519 -out log-priv.pem && openssl pkey -in log-priv.pem -pubout -out log-pub.pem
./rekor-server-posix serve --http-address=127.0.0.1 --http-port=3003 --grpc-address=127.0.0.1 --grpc-port=3004 \
  --hostname=rekor-local.irontrellis.test --storage-dir=$PWD/log --signer-filepath=$PWD/log-priv.pem --checkpoint-interval=1s
```

Then run the tests against it:

```
REKOR_LOCAL_URL=http://127.0.0.1:3003 REKOR_LOCAL_TILES=<rekor-tiles>/log REKOR_LOCAL_LOG_PUB=<rekor-tiles>/log-pub.pem \
REKOR_LOCAL_ORIGIN=rekor-local.irontrellis.test node --test "test/*.test.mjs"
```

In POSIX mode the server does not serve the read API (`GET /api/v2/checkpoint` answers "not implemented"). The tests therefore read the checkpoint and tiles from `--storage-dir`, which is the same static layout rekor-tiles' compose file serves through nginx.

## Limits

- Log and witness keys must be Ed25519. ECDSA checkpoint keys are not handled.
- `hashedrekord` 0.0.2 is the only entry kind.
- Nothing here runs Core replay, checks the `/2` attestation or applies the A-185.2 signer test. Those stay with `verify` and the outbox (PROFILE.md R.4 and R.6 (d)).
- There is no RFC 3161 timestamp, so a report's `time` is always `null`.
- The test witness's seed is published in `test/scenario.mjs`. That witness is for tests only.
