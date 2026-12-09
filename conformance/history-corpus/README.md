# Old-history corpus

The project rule: a history written by an older version stays readable by every newer one, either built in or through a dedicated reader for its format. This folder turns that rule into a gate. It holds real files written by older versions, and the verdicts the version that wrote them gave. Every build must read them and give the same verdicts.

```sh
pnpm build
pnpm check:history-corpus          # node conformance/history-corpus/run.mjs  (add --matrix to see every check)
pnpm test:history-corpus           # the gate's own tests, and the Continuity 0.3 directory reader's
```

CI runs both, and the release workflow runs the gate before publishing.

## What is in the corpus

`ENTRIES.json` lists the entries (117 in the rc.3 candidate); `generate/entries.mjs` writes it. An entry points at frozen files where they already are, or at files under `corpus/`:

| Writer | Files | Format |
| --- | --- | --- |
| Continuity Core 0.2.2 | the reference package's recorded histories, as single files and as event arrays | `continuity-portable-file-store/0.2`, `continuity-event/0.2` |
| Continuity 0.3.0-preview.10.2 | `corpus/continuity-0.3.0-preview.10.2/`: the portable file before migration, and the directory store its own migration wrote, with the `continuity-migrated-file/1` marker that replaced the file | `continuity-directory-history/1` (profile `continuity-segmented-local/1`) |
| The format-1 engine | `conformance/v1/histories/`, as files and as event arrays | `irontrellis-portable-file-store/1`, `irontrellis-event/1` |
| The format-2 specification generator | `conformance/v2/` (profile `frozen-r2.3`, read once with it and once with the default) and `conformance/v2-g3/` | `irontrellis-portable-file-store/2` |
| IronTrellis 1.0.0-rc.2 | the engine-derived format-2 suites, and `corpus/irontrellis-1.0.0-rc.2/`, written by its own CLI: a history with grants, a budget, checkpoints, a local anchor and a session-signed refusal; an owner key rotation with its key-event bundle; a history whose last event a session signed; a history bound to a remote witness that is now gone; both migrations (Continuity and format 1) with their plans and fences; and five export views | pins (`.head`), anchor logs (`.anchors`), snapshots (`.state`, `.state.journal`), witness state (`.witness.json`), `.migrated` fences, migration plans, `irontrellis-export/2` views |

The release writer checks cover both rc.1 source archives, all four rc.2 tags and the historical commits that first supplied the captured 2.1–2.4 examples. The 2.1–2.4 commits are development writers. Each format-2 example includes its public signed pin. The current reader calls `verify()` and compares the head, state root, event types and version fields with that historical writer’s saved results. Legacy and format-1 files predate format-2 state roots. Their checks compare the head recorded by the original writer. The format-1 conformance files shipped without pins, so their head comparison runs with unpinned verification enabled. The corpus tests change one byte in a scratch copy of each portable format and require the record-integrity error.

The published [Continuity SDK 0.3.0-preview.10](https://registry.npmjs.org/@ramex-labs%2fcontinuity/0.3.0-preview.10) wrote the E6 directory fixture with its migration API. Its receipt binds the migration and instance IDs and every output file to that command. With the directory or its migration marker as input, the installed `irontrellis verify` command checks the segments, genesis, migration prefix and replay to the manifest head. The published writer and the current reader agree on all 15 events and the head at position 14. The CLI lists the checks available in this format. A repository checkout also includes `scripts/read-continuity-directory-history.mjs` for conversion to a portable legacy file.

Both rc.1 source editions have the original format-1 writer’s authority-history head. The original edition contributes this independent head comparison. The full format-1 CLI matrix runs on the final edition. The four rc.2.x capture fixtures contain genesis, principal, agent and checkpoint records. The earlier rc.2 corpus adds sessions, rotation, witnesses and migration. Each capture used that commit’s source, the retained build dependencies and Node 24.19.0. The 2.1 capture explicitly selected 2.1 while that commit’s default remained 2.0.

No private key is in the corpus: reading needs none.

## The checks

Each entry runs its checks on a fresh copy in a temporary directory, so nothing here is ever opened for writing:

| Check | What runs |
| --- | --- |
| `verify`, `verify-unpinned` | `irontrellis verify --no-remote`, and with `--allow-unpinned` |
| `status`, `export` | `irontrellis status`, `irontrellis export` (the events, hashed) |
| `queries` | `survives` and `handover` for the first agent, `authorize` and `why` for the first grant, at the head's time; the answers are hashed |
| `checkpoint-verify`, `migrate-status` | `irontrellis checkpoint verify`, `irontrellis migrate --status --history` |
| `export-verify` | `irontrellis export verify <view>` |
| `replay` | the core library's `replay` on an event array |
| `directory-reader`, `directory-manifest` | `scripts/read-continuity-directory-history.mjs` on a Continuity 0.3 store, and the head its manifest records |

A verdict is the exit status, the error code, and the fields that carry meaning: `ok`, failure codes, format, head, state root, projection head, read-only reason, pin and anchor-log status, decisions and answer hashes. Note codes are compared too, but a changed note list is reported, not failed.

## The rules

- **The oldest record wins.** `expected/<release>.json` holds what a release observed. A check's expectation is the one in the oldest file that has it, so a later release must read a history exactly as the first release that recorded it did.
- **A change is declared, never silent.** A verdict may change only through an entry in `ACCEPTED-CHANGES.json`: the entry, the check, the release, the reason, and the exact observation now accepted. Anything else that differs fails. The six declared changes cover two export views and two read commands on each of two Continuity directory stores.
- **Nothing recorded disappears.** A recorded entry or check that no longer runs fails the gate. An entry no release has recorded fails too (`--allow-new` while you prepare a recording).
- **Frozen.** `corpus/` and `expected/` are listed in `FROZEN.sha256`, and `scripts/check-frozen-vectors.mjs` pins that list. A release adds files and appends lines; no listed line changes.

## Adding a release

1. Build the release, and write its corpus with its own CLI: `generate/release-corpus.sh <its checkout> <out> <this repository>` (the header says how to add the witnessed history). Copy the output to `corpus/<release>/` without key files.
2. Add the new entries in `generate/entries.mjs`, and run it.
3. Record with that release's build: `node conformance/history-corpus/run.mjs --record <release> --cli <its bin/irontrellis.mjs> --core <its packages/core/dist/index.js>`. This also records the release's verdicts on the older entries; they never replace an older record.
4. Append the new files to `FROZEN.sha256`, and update its pinned sha256 in `scripts/check-frozen-vectors.mjs`.

## Accepted changes today

1.0.0-rc.2.2 made `irontrellis export verify` refuse a view that starts after the genesis with no owner signature over its starting state (`START_NOT_AUTHENTICATED`, exit 1). Two 1.0.0-rc.2 views in the corpus start that way: 1.0.0-rc.2 accepted them, 1.0.0-rc.2.3 refuses them. They stay readable: `--allow-unauthenticated-start` checks the transition alone, and the library's `verifyExportView` still returns `ok`.

The original rc.2 directory fixtures now pass both `status` and `verify` at their manifest heads. The four changes are recorded against the corresponding frozen refusals.

## Gaps the corpus records

The gate records what each release does today, refusals included, so a gap is visible and can't get worse unnoticed:

- **Histories without their pin.** A format-1 or format-2 history copied without its `.head` file verifies only with `verify --allow-unpinned`. Every other read command refuses it with `ROLLBACK_DETECTED`, although the library reads it with `allowUnpinned`.
- **A witness-bound history whose witness is gone.** With `requireOnOpen`, `verify --no-remote` works, but `status`, `export` and every question fail with `WITNESS_UNAVAILABLE`. The library reads it with `witness: false`.
- **The frozen r2.3 rules.** `conformance/v2` verifies only with `IRONTRELLIS_CHALLENGE_PROFILE=frozen-r2.3`; under the default it is `INVALID_HISTORY` at position 11.
- **Continuity's original core.** The `continuity-event/0.1` and `continuity-event/0.2-local-intake.1` histories in the reference package are refused (`UNSUPPORTED_VERSION`), as the Continuity 0.2.2 reference itself refuses them (`EVENT_DATA_INVALID`). No reader for those rules is in this repository.
