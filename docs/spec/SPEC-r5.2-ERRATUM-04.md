# SPEC r5.2 — Erratum 04: §16.1 a read-only history and `failOpen`

Effective text: r5.2 plus Errata 02 and 04. This erratum corrects one clause that appears twice, in rule 12 "Read-only histories" (docs/spec/SPEC-IRONTRELLIS-CORE-v2-EFFECTIVE-r5.2.md:917) and in §16.1 (1) (line 1092). It makes the rule stricter. Precedence unchanged.

---

## A-210 — §16.1 (1): a hook refuses a read-only history also with `failOpen`

**Why.** Both places say that a hook treats the refusal of a fenced, legacy or format-1 history as an error: "deny unless `failOpen`". `failOpen` is for a history that is unavailable for a moment. A read-only history does not become writable by itself, so every later call would pass unchecked until someone migrates it.

**The correction.** In both places, for "a hook treats the refusal as an error (deny unless `failOpen`)", read:

> a hook refuses the call, also when `failOpen` is approved

**What 1.0.0-rc.4 does.** On macOS and Linux the hook refuses the call. Approved `failOpen` covers only the errors that the hook lists as recoverable (packages/hooks/src/hook.ts, `RECOVERABLE_TOOL_ERRORS`), and `FORMAT_READ_ONLY` is not one of them. On Windows, 1.0.0-rc.4 keeps the earlier behavior: with `failOpen` set, the hook leaves the decision to Claude Code or Codex. Windows does not meet the corrected rule yet.

**Unchanged.** The opt-in `enforceFromReadOnlyHistory` and its limits; which histories are read-only; `verify`, `inspect`, queries, export and `migrate` keep reading them.
