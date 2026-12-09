# SPEC r5.2 — Erratum 02: §7.3 automatic checkpoints at creation and the genesis count

Effective text: r5.2 plus this erratum. It clarifies the "Emission (writer contract)" paragraph of §7.3 `STATE_CHECKPOINT` (docs/spec/SPEC-IRONTRELLIS-CORE-v2-EFFECTIVE-r5.2.md:669) and nothing else. It changes no rule: replay does not judge where an automatic checkpoint falls (writer behavior only), and the writer in 1.0.0-rc.3 already does what it says. Precedence unchanged.

---

## A-209 — §7.3 Emission: the genesis count and the creation batch

**Why.** Read literally, the paragraph's sentence "After an append that leaves the counter `≥ everyEvents` the writer attempts at most one automatic checkpoint" puts a checkpoint right after the creation append when `everyEvents` is 1 or 2: the creation append [`DEPLOYMENT_INITIALIZED`, `PRINCIPAL_CREATED`] leaves the counter at 2. The writer does not do that, by ruling: creation is one atomic initialization.

**What the writer does** (read and tested in 1.0.0-rc.3):
- `createLocalOwner` → `createWithSigner` (packages/core/src/owner.ts:6573) writes the creation batch in one append; no automatic checkpoint is attempted on that path (the automatic checkpoint runs only after a write: owner.ts:3318, :3768, :5506, :5630, :5797, :6121, :6263 through `checkpointAfterCommitted` (:3307) and `autoCheckpoint` (:3355-3377)).
- When the batch ends with the counter due, the checkpoint is due (`checkpointDue`, owner.ts:2556), still due after a reopen (opening appends nothing), and the next write emits it: `checkpoint:3`, over the state at position 2.
- After that the interval runs as written: with `everyEvents: 1` checkpoints at positions 3, 5, 7; with `everyEvents: 2` at 3, 6.
- Tests: packages/core/test/new8-checkpoint-first.test.mjs:11 (interval 4) and :59 (intervals 1 and 2).

**The clarification.** In §7.3 "Emission (writer contract)", after the sentence that ends "attempted or failed checkpoints do not reset it.", read:

> Before the first accepted checkpoint, the count starts at genesis (position 0). The creation batch is not interrupted by an automatic checkpoint; a checkpoint due at its end is emitted with the next write.

Together the two sentences say: the creation batch triggers no checkpoint; the interval counts genesis; the first checkpoint is emitted by the first write after the interval is reached.

**Unchanged.** "At most one automatic checkpoint per append"; the suppression rules (§5.2.1 step 2, `RESERVED`/`FULL`, `CHECKPOINT_SUPPRESSED`); "opening a history never appends"; replay (`STATE_CHECKPOINT` checks, §7.3 first paragraph).
