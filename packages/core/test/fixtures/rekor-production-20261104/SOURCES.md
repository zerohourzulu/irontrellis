# Real Sigstore production bytes, 4 November 2026

Test data for `test/rekor-production-real.test.mjs`. All of it is public log data, and none of it is secret. No key file
is here; the owner key of the test history never left the test machine.

| file | SHA-256 | source |
|---|---|---|
| `history.jsonl` | 01f616e4ef8242fb11b9cae411b0e5706f743cbc8ce9f455af1d3c7b166938fd | The throwaway test history of the one approved production run (h-prod-03, 4 November 2026, 14:58:50Z; owner "owner", agents `test-agent-1` and `test-agent-2`). It records two Rekor anchors on `log2025-1.rekor.sigstore.dev`: entries 183725441 and 183725594. |

Each anchor's receipt carries everything the offline check needs:
- the log entry with its inclusion proof and checkpoint;
- two RFC 3161 timestamps from `timestamp.sigstore.dev`, one over the attestation and one over the inclusion
  checkpoint;
- the log's later checkpoint, cosigned by the four witnesses this release names;
- for the second anchor, a 22-hash consistency proof from the first anchor's tree.

So nothing is read from the network.

The run wrote exactly these two entries and was checked twice:
- by the run itself (anchor verify, verify, ALL PASS);
- by an independent audit against the pinned production trust root (its 26 archive members, the checkpoint
  signatures, inclusion, the publisher signatures, the attestation binding, the owner signatures with tamper controls,
  and the consistency).

The file is byte-identical to `h/prod-test-01.jsonl` in that run's kept archive (keep.tgz, SHA-256 fcb71310…).
