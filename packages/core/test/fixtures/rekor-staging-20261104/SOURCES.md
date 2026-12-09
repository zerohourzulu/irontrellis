# Real Sigstore staging bytes, 4 November 2026

Test data for `test/rekor-staging-real.test.mjs`. All of it is public or test-only, and none of it is secret. No key file is here; the owner key of the test history never left the test machine.

| file | SHA-256 | source |
|---|---|---|
| `history.jsonl` | c43c408e0385a461fa085261b92203c56b4c1774a7e992cbfb72489ad7c3590b | The throwaway test history of the staging run (owner "owner", deployment `local:<random uuid>`, agents `test-agent-1` and `test-agent-2`). It records two Rekor anchors: entries 6360062 and 6360063 on `log2025-alpha3.rekor.sigstage.dev`. |
| `tile-0-x024-843.bin` | 7272ee61b3e7432aed3705fbdc1fc0a5df36911d67f887af6f319369dda34838 | GET `https://log2025-alpha3.rekor.sigstage.dev/api/v2/tile/0/x024/843` (full tile, 8192 bytes) |
| `tile-1-097.p12.bin` | 33f673ff9370f4ef3daa645455958fbdb50483e8068794a90a6c9d5272f88608 | GET `…/api/v2/tile/1/097.p/12` (384 bytes) |
| `tile-2-000.p97.bin` | 38ce1616a98370bda6e2be1789b8dd79920185bf3fa45a42ccea52ba5fc5f1e5 | GET `…/api/v2/tile/2/000.p/97` (3104 bytes) |
| `tsa-token-diag-02.der` | c9944c65ced2aac2c40a975635e3a393bc585f72293e00e14abe8f2afc7a7c19 | The TimeStampToken from one POST to `https://timestamp.sigstage.dev/api/v1/timestamp` (tsa-diag-02, 4 Nov 2026 13:52:13Z, approved), over the digest and nonce below. genTime 2026-11-04T13:52:14Z; it verifies under the pinned staging `trusted_root.json` timestamp authority 0, whose chain is `tsa-certchain-staging.pem`. |
| `tsa-request-diag-02.txt` | fd0c98996f2a586e3d7ad85e5aa634d3d09c587facb842507e349cebc1203f68 | That request's digest (SHA-256 of the literal string `irontrellis-tsa-diagnostic-01`) and nonce. |
| `tsa-certchain-staging.pem` | cc545e6c187bb4d7ea966d23c6aa312ca8d5386c33f10307aba2ade853ae764f | GET `https://timestamp.sigstage.dev/api/v1/timestamp/certchain`: byte-for-byte the pinned staging `trusted_root.json` timestamp authority 0 (P-384) |

The three tiles are exactly those `consistencyProofFromTiles(6360063, 6360064)` asks for: a 15-hash proof between the two checkpoints the receipts hold (roots `c9e4e7f6…` and `10a233f6…`). The reads were made with GET only, read-only.
