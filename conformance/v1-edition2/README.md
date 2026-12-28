# Format-1 generator, edition 2 (prototype for KNOWN-ISSUES 19)

`conformance/v1/generate.mjs` is frozen (`conformance/FROZEN.sha256`). Its `--check` can no longer finish: `migrateHistory` now writes format 2, so the generator's fresh `migrated-v1` is an `irontrellis-event/2` history. It then re-signs that history with format-1 hashing to build `replay/v1/rejects-shortened-migrated-prefix` (`conformance/v1/generate.mjs:538-549`), and `replay` refuses the re-signed events with `CONTROL_AUTHORIZATION_INVALID` instead of `TRANSITION_INVALID`. The generator throws at `generate.mjs:325`, called from `:550`, and the crash leaves `conformance/v1/.work/` and `packages/reference-0.2/tests/fixtures/handover-history.jsonl.migrated` behind.

This directory holds an unfrozen copy of the generator with the fewest changes needed to make it run. It proves that the frozen files are still what the generator produces:

```sh
pnpm --filter @ramex-labs/irontrellis build
node scripts/with-test-seams.mjs conformance/v1-edition2/generate.mjs --check     # with the next line: pnpm conformance:check:v1-edition2
node scripts/with-test-seams.mjs --test conformance/v1-edition2/test/edition.test.mjs
```

## The changes, and nothing else

`test/edition.test.mjs` diffs this file against the pinned frozen generator and fails on any change outside these places:

| | Frozen lines | Change |
| --- | --- | --- |
| E1 | 1–21 | The header. |
| E2 | 22–39 | `--check [--against DIR]` and `--out DIR` options; `--out` must be a new or empty directory, outside `conformance/v1` by its real path. The scratch directory moves to the OS temp directory (a TMPDIR at or inside the repository, by its real path, is refused) and is removed on exit and on an uncaught error. A signal stops the run at once; after a signal, a SIGKILL or a power loss the directory stays there (`irontrellis-v1-edition2-*`), never in the repository, and the next run names it without deleting it. |
| E3 | 198–209 | `migrated-v1` is the frozen format-1 migration, read only if its sha256 matches the one `FROZEN.sha256` records. Today's format-2 migration of a *copy* of the fixture is cross-checked against it: same ids, types, timestamps and data on all 26 events, and the same `migratedFrom` source genesis and head. Only fields fixed by the target format (genesis `domain`/`policyVersion`/`versions`, and `declarationAuthorization`) and owner signatures may differ. |
| E4 | 685, 701 | The edition writes only to `--out`, never to `conformance/v1`. |

Every vector, including those derived from `migrated-v1` (migration, authorization and survives), still comes from the current engine through the frozen code.

## What it does not prove

`migrated-v1.json` and `migrated-v1.jsonl` are taken as given, not regenerated. The engine no longer has a format-1 migration, and no published build does (npm has `1.0.0-rc.2` and later only). So the format-1 bytes of that history are covered by the hash gate, by the replay vectors over it, and by the event-by-event cross-check with the format-2 migration. They are not covered by re-running a format-1 migrator.
