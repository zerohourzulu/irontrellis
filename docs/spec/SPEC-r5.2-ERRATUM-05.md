# SPEC r5.2 — Erratum 05: adapter editions, genesis and event fields in version sets 2.1 to 2.4, and two rules on error codes

Effective text: r5.2 plus Errata 02, 04 and 05. This erratum corrects nine places where the text says less than the implementation in 1.0.0-rc.3 and later does, or names another error code. It changes no accepted history. Precedence unchanged. File names below are under packages/core/src.

The **effective set** is the latest version set named by the genesis or by an accepted `HISTORY_VERSION_UPGRADED` at an earlier position. So an upgrade applies from the following position.

---

## A-212 (1) — §5.1.1: which adapter editions a genesis may select

**Why.** §5.1.1 speaks of a 2.1 genesis only. A genesis of set 2.2, 2.3 or 2.4 declares the renamed query envelope too, and replay judges it by that literal (events.ts, `isFormat2_1Versions`; adapter-editions.ts, `adapterPolicyAllowedForVersionSet`).

**The correction.** In "Adapter editions", for the sentence that starts "A 2.1 genesis selects E1–E3 or E7–E9", read:

> A format-2 genesis with the renamed query envelope (sets 2.1, 2.2, 2.3 and 2.4) selects E1–E3 or E7–E9. A 2.0 genesis selects E1–E6. Any other selection is `EVENT_DATA_INVALID` at the genesis schema stage.

This concerns the original genesis, independent of later upgrades.

**The hashes of E7 to E9.** §5.1.1 describes them without giving the values. Each is the Keccak-256 of the canonical text of `{ schemaVersion: "continuity-adapter-policy/0.2", profiles }`, with the extension field below where there is one. `profiles` holds the five descriptors of E4 in the same order, with the renamed remote-report descriptor of §5.1.1 in place of the original.

| Edition | Extension field | Policy hash |
|---|---|---|
| E7 | none | `0x0495d47d6cf21aea0cd4a051fc388ec11bfdf7bff86a368d0e7a9333bcba0719` |
| E8 | `semanticExtension: "continuity-attempt-observation-duty/1"` | `0x7a165597cc5407639793633575814fc1f5d3b7e8c4e071af8f814258709f517d` |
| E9 | `semanticExtensions: ["continuity-attempt-observation-duty/1", "continuity-attempt-duty-review/1"]` | `0xfd6954be0a1b1b28380ec0e305032522640e365b3332d3ffdf3f1d7cb8265512` |

The descriptor hash of the renamed remote-report profile is `0x2893bd9b00b3d565ddd1d2944506a46ed553daa87a5ef973a37ddc6670534af1`. The other descriptors and the hashes of E1 to E6 are in section F.3 of the [legacy semantics, part 01](../legacy-semantics/01-canonical-replay-store.md).

## A-212 (2) — type 43, `REFUSALS_RATE_LIMITED`: `cause`

**The correction.** To the row for code 43 in docs/HISTORY-FORMAT.md, and to its challenge `irontrellis-rate-count-authorization/1`, add:

> `REFUSALS_RATE_LIMITED` requires `cause`, either `RATE_LIMITED` or `COALESCED`, at effective set 2.3 or later. At 2.2 omit `cause` and interpret the count as `RATE_LIMITED`. Earlier sets do not admit this event. Include `cause` in the signed challenge exactly when present.

(events.ts, `rateCountData`; state.ts, the transition of type 43; session-auth.ts, `rateCountChallenge`.)

## A-212 (3) — §10.1 and Appendix B row 38, `REQUEST_REFUSED`: `hookEvent` and `hostCallId`

**The correction.** To the closed record and the challenge, add:

> At effective set 2.3 or later, `REQUEST_REFUSED` permits two independently optional `Identifier` fields, `hookEvent` and `hostCallId`, for every refusal source. Earlier sets forbid both. Include each in the signed challenge exactly when present.

(events.ts, the schema of type 38; state.ts, `applyRequestRefused`; session-auth.ts, `refusalChallenge`.)

## A-212 (4) — §5.1.1 and Appendix B row 0: `writtenBy`

**The correction.** For "A 2.1 genesis MAY include `writtenBy`", and for "(2.1 only, §5.1.1)" in row 0, read:

> Genesis `writtenBy` is optional in sets 2.1, 2.2, 2.3 and 2.4.

A 2.0 genesis still refuses it. The rest of "Written by" applies unchanged (events.ts, `format2GenesisOptionalKeys`).

## A-212 (5) — §6.5.2: names in `ownerPolicy.byType`

**The correction.** To the types a key of `byType` may name, add:

> The names of control types 44–49 are permitted in `ownerPolicy.byType` in every set, even before the events are available.

(types.ts, `CONTROL_EVENT_TYPES`; owner-policy.ts, `ownerPolicyFailure`, rule 3.)

## A-212 (6) — Appendix A and Appendix B, row 15: an admission that lapsed

**The correction.** To both rows, add:

> From effective set 2.3 a `TRANSACTION_OUTCOME_RECORDED` with status `NOT_DISPATCHED_AUTHORITY_LAPSED` is outside the ordinary limit of 16 outcomes per intent. It carries `intentId`, `status`, `attesterId`, `evidenceReference`, the lifecycle authorization fields, `lapses` and `observation`, without `noEffect`. All remaining transition checks still apply.

`lapses`, `observation` and `evidenceReference` are those of [Addendum 03](SPEC-r5.2-ADDENDUM-03.md), section 3 (events.ts, the schema of type 15; state.ts, the check of `MAX_OUTCOMES_PER_INTENT`).

## A-212 (7) — type 43, `REFUSALS_RATE_LIMITED`: a count signed by a connector

**The correction.** To the row for code 43 in docs/HISTORY-FORMAT.md, add:

> A failed count signature is `REFUSAL_AUTHORIZATION_INVALID`, unless a session rule names its own code. In a count signed by a connector (`signedBy: CONNECTOR`), `connectorId` must differ from `actorId`; otherwise the event is `TRANSITION_INVALID`.

(state.ts, the transition of type 43. It checks the signature first.)

## A-212 (8) — §6.5.3, last paragraph: a malformed authorization

**The correction.** For "every shape failure is `EVENT_DATA_INVALID`", read:

> The shape of `additionalControlAuthorizations` is checked at C4 under the error rules of A.2. When the primary control step is reached, missing or malformed `controlAuthorization` is `CONTROL_AUTHORIZATION_INVALID`.

(events.ts, the schema of `additionalControlAuthorizations`; owner-keys.ts and replay.ts, the check of the primary signature.)

## A-212 (9) — Appendix A, A.2, after C4: named input bounds

**The correction.** After C4, add:

> For format 2, exceeding a named input bound gives `INVALID_INPUT`. Other closed-schema failures give `EVENT_DATA_INVALID`. After the separate source and additional authorization checks, check the named bounds of the effect before its closed schema, except in the fields listed under "When the schema checks a bound" in [history-events.md](../reference/history-events.md#when-the-schema-checks-a-bound). Check those bounds when the closed schema reaches the field. The first failure decides. The primary authorization remains a separate control check.
>
> Wherever this specification assigns `EVENT_DATA_INVALID` to a shape failure, including §§6.5.2–6.5.4 and 18 and Appendix A, apply A-212 (8) to the primary `controlAuthorization` when its check is reached and A-212 (9) to exceeded named input bounds when their checks are reached.
>
> Appendix F invariant 22 concerns the policy rules after applicable input bounds have passed.

For example, an Identifier over 256 UTF-8 bytes at an Identifier check gives `INVALID_INPUT`. So do more than 64 owner keys, 16 bound witnesses, 16 counterparty keys, 16 count batches or 64 covered event IDs. More than 63 additional control authorizations gives `EVENT_DATA_INVALID`: that limit isn't a named input bound.

(events.ts, the pass over the named limits before the closed schema.)

**Unchanged.** Every other rule of r5.2, all vectors, and every history that replay accepts today.
