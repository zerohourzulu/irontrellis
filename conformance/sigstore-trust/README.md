# Pinned Sigstore trust documents

`irontrellis anchor --kind rekor --log sigstore|sigstore-staging` and `anchor verify --log …` take the public Sigstore Rekor v2 logs from these files, never from a typed URL or key. `node scripts/generate-sigstore-trust.mjs` turns them into `packages/core/src/sigstore-trust-data.ts`, and `packages/core/test/sigstore-trust.test.mjs` checks that the module is their data.

| File | What it is |
|---|---|
| `<env>/targets.json` | The TUF targets metadata that lists the two documents below with their sha256 and length. `targets.url` is where it was read. |
| `<env>/trusted_root.json` | The transparency logs: base URL, public key, validity window. |
| `<env>/signing_config_rekor_v2.v0.2.json` | The Rekor v2 URLs a client writes to, with validity windows. |
| `production/checkpoint.txt` | A production checkpoint with its log signature and four witness cosignatures (fixture for parts c and e). |
| `staging/checkpoint-log2026-1-us-east4.txt` | A staging shard's checkpoint (fixture). |

## Where they come from

Every file was read with HTTPS GETs from the test VM. No log entry was written and no timestamp was requested.

- **Production** (targets v14, sha256 `6a697f7f…`): from Astra's read-only fact check, 4 Nov 2026, fetched 02:35:03Z (`astra-h1-factcheck-01.tgz`, sha256 `da10bec9…`). Her report `H1-CORRECTED-FACTS-02` records that the targets, snapshot and timestamp chain was signature-checked, and that the two documents match their targets hashes. The checkpoint (sha256 `f4df3d38…`) comes from `astra-h1-witness-factcheck-02.tgz`, 02:48:39Z, and its four witness cosignatures verify under the operators' published keys (`H1-WITNESS-VERIFICATION-02`).
- **Staging** (targets v28, sha256 `f7b603d5…`): the targets metadata is from `astra-h1-factcheck-03.tgz` (`H1-CORRECTED-FACTS-03`: byte for byte the signature-verified root-signing-staging copy, 03:45:48Z). The two documents it lists by hash were fetched by the Builder at their TUF consistent-snapshot paths (`collect-staging-trust-01.sh`, kept with the gate records), and each matched its v28 hash. The regional checkpoint (sha256 `ef0cc197…`, 03:46:30Z) is from `astra-h1-factcheck-04.tgz`.

The tests do not re-verify the TUF signatures; they check the hash links from targets metadata to documents, and that the captured checkpoints verify under the resolved keys.

## Refreshing

When Sigstore rotates a shard or a key beyond these documents, fetch the new targets metadata and the documents it names, verify the TUF chain, replace the files, and run `node scripts/generate-sigstore-trust.mjs`. The generator refuses any document whose sha256 or length is not the one its targets metadata lists.
