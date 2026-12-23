// MEASUREMENT SUPPORT (item 17, step 1, M7): the verdict on one trial by the plan-05 ruling's event clock rule (Astra,
// files/20261214-astra-rc33-plan05-ruling-01.md, "Clock decision"; 20261214T155335Z). Timestamps only, so the rule can be
// checked on either side of a boundary (test/step1-m7-verdict.test.mjs).
//   - Both clocks: the unrounded parent exit, and the event's own exit: the larger of the process's exit monotonic reading and
//     its exit wall reading less timeOrigin (Node's clock), plus the applicable lead.
//   - The lead from the hook's OWN origin readings (HOOK_TIMING "origin" records, one per stage taken): a reading without a
//     fallback is a direct reading (exact); macOS's "not Linux" is the hook's rule, lead 0; any other fallback hides the lead:
//     between 0 and the full 2,000 ms cut. Over the stages taken: the lower bound is the smallest, the upper the largest.
//   - Late only on a measured miss (the parent exit past the bound, or the event exit with the lower lead past it); in time
//     only when the parent exit and the event exit with the upper lead are inside the bound (inclusive); otherwise
//     inconclusive: never a pass and never a proved miss.
//   - A required record that is missing, dropped or from another process makes the trial invalid; nothing defaults. Core never
//     reached (an empty list) is an observation, not missing data. A miss established without the missing records is kept.
//   - Plan 06 conditions (Astra's plan-06 review, item 2): m7Requirements (Core and the hook's records for every M7 event; the
//     session wait's origin, start and end; the admission's origin unless an early busy Start); every stage actually taken
//     present once, every reading finite within 0 to 2,000 ms with its pair; seamCheck (section 1) kept apart from valid; the
//     control's reserve margin strict (t < reserve).
export const LEAD_CUT_MS = 2_000;

/** The applicable lead's bounds from the hook's own origin records. */
export function leadBounds(origins, platform) {
  const stages = origins.map((o) => {
    if (o.fallback === undefined) return { stage: o.stage, leadMs: o.leadMs, basis: "direct reading", lower: o.leadMs, upper: o.leadMs };
    if (platform !== "linux" && o.fallback === "not Linux") return { stage: o.stage, leadMs: 0, fallback: o.fallback, basis: "the hook's rule outside Linux", lower: 0, upper: 0 };
    return { stage: o.stage, leadMs: o.leadMs, fallback: o.fallback, basis: "hidden by its fallback: 0 to the full cut", lower: 0, upper: LEAD_CUT_MS };
  });
  return { stages, lowerMs: Math.min(...stages.map((s) => s.lower)), upperMs: Math.max(...stages.map((s) => s.upper)) };
}

/**
 * One bound by both clocks: "late" (a measured miss, by which clock), "in time", or "inconclusive". Inclusive (t <= bound)
 * unless strict (the control's reserve margin, plan 05: t < bound, so an exit exactly at the reserve is not inside it).
 */
export function boundVerdict(boundMs, parentExitMs, exitLowerMs, exitUpperMs, strict = false) {
  const inside = (t) => (strict ? t < boundMs : t <= boundMs);
  const by = [];
  if (!inside(parentExitMs)) by.push("parent exit");
  if (!inside(exitLowerMs)) by.push("event exit with the lower lead");
  if (by.length > 0) return { boundMs, ...(strict ? { strict } : {}), verdict: "late", by };
  if (inside(parentExitMs) && inside(exitUpperMs)) return { boundMs, ...(strict ? { strict } : {}), verdict: "in time" };
  return { boundMs, ...(strict ? { strict } : {}), verdict: "inconclusive", why: "the upper bound crosses it with no measured miss" };
}

/**
 * Plan 06 section 1's seam STOP check (Astra's plan-06 review, item 2), kept per trial apart from the verdict's valid flag: the
 * hook's and Core's records are recorded, from this trial's own process (timeOrigin equal to the process notes'), with no
 * drops. An empty Core list (never reached) is recorded data.
 */
export function seamCheck({ notes, hook, core }) {
  const failures = [], origin = notes?.timeOrigin;
  if (typeof origin !== "number") failures.push("process notes missing (no timeOrigin to match)");
  for (const [name, d] of [["hook", hook], ["Core", core]]) {
    if (d?.state !== "recorded") { failures.push(name + " timing not recorded: " + (d?.reason ?? "no record")); continue; }
    if (d.dropped !== 0) failures.push(name + " timing dropped " + d.dropped);
    if (typeof origin === "number" && d.timeOrigin !== origin) failures.push(name + " timing from another process");
  }
  return { pass: failures.length === 0, failures };
}

/**
 * What an M7 trial must show (Astra's plan-06 review, item 2): Core's and the hook's records for every event (Start, Stop and
 * End alike), the session wait's origin, start and end, and the admission's origin, unless an early busy Start returned
 * before admission (hook.ts 804-810; its session-wait end is then not "clear").
 */
export function m7Requirements({ eventKind, hook }) {
  const end = hook?.state === "recorded" ? hook.records.find((r) => r.kind === "session-wait-end") : undefined;
  const busyStart = eventKind === "start" && end !== undefined && end.outcome !== "clear";
  return { coreRequired: true, requiredStages: busyStart ? ["session-wait"] : ["session-wait", "admission"], requireSessionWait: true };
}

/**
 * judgeTrial({ platform, deadlineMs, reserveMs?, parentExitMs, notes: { timeOrigin, exit: { perf, wall } }, hook: { state,
 * timeOrigin, dropped, records }, core?: { state, timeOrigin, dropped, calls }, coreRequired }).
 */
export function judgeTrial({ platform, deadlineMs, reserveMs, parentExitMs, notes, hook, core, coreRequired, requiredStages, requireSessionWait = false }) {
  const invalidReasons = [];
  const origin = notes?.timeOrigin;
  if (notes === undefined || typeof origin !== "number" || typeof notes.exit?.perf !== "number" || typeof notes.exit?.wall !== "number") invalidReasons.push("process notes missing (timeOrigin or the exit readings)");
  if (typeof parentExitMs !== "number" || !Number.isFinite(parentExitMs)) invalidReasons.push("no parent exit (the call did not exit within its bound)");
  const origins = hook?.state === "recorded" ? hook.records.filter((r) => r.kind === "origin") : [];
  // Astra 20261214T175758Z, 180326Z: whether the hook's origins are complete (every stage taken recorded once, every reading
  // usable), from this process and undropped, decided by these same checks; only then may their lower lead serve a miss on an
  // invalid trial (otherwise the unknown lead counts as zero).
  let originsComplete = false;
  if (hook?.state !== "recorded") invalidReasons.push("hook timing missing: " + (hook?.reason ?? "no record"));
  else {
    let complete = true;
    if (hook.dropped !== 0) { complete = false; invalidReasons.push("hook timing dropped " + hook.dropped + " records"); }
    if (typeof origin !== "number" || hook.timeOrigin !== origin) complete = false;
    if (typeof origin === "number" && hook.timeOrigin !== origin) invalidReasons.push("hook timing from another process (timeOrigin " + hook.timeOrigin + ", not " + origin + ")");
    if (origins.length === 0) { complete = false; invalidReasons.push("no origin reading of the hook (no stage recorded)"); }
    // every stage actually taken is present, once (no stage silently skipped); every reading usable
    for (const stage of requiredStages ?? []) {
      const n = origins.filter((o) => o.stage === stage).length;
      if (n !== 1) { complete = false; invalidReasons.push("stage " + stage + " taken but " + (n === 0 ? "not recorded" : "recorded " + n + " times")); }
    }
    for (const o of origins) {
      const ok = Number.isFinite(o.leadMs) && o.leadMs >= 0 && o.leadMs <= LEAD_CUT_MS && Number.isFinite(o.perfAtPair) && Number.isFinite(o.wallAtPair);
      if (!ok) { complete = false; invalidReasons.push("origin reading of stage " + o.stage + " not usable (lead " + o.leadMs + ", pair " + o.perfAtPair + "/" + o.wallAtPair + ")"); }
    }
    originsComplete = complete;
    if (requireSessionWait) for (const kind of ["session-wait-start", "session-wait-end"]) {
      const n = hook.records.filter((r) => r.kind === kind).length;
      if (n !== 1) invalidReasons.push(kind + " " + (n === 0 ? "missing" : "recorded " + n + " times"));
    }
  }
  if (coreRequired) {
    if (core?.state !== "recorded") invalidReasons.push("Core timing missing: " + (core?.reason ?? "no record"));
    else {
      if (core.dropped !== 0) invalidReasons.push("Core timing dropped " + core.dropped + " calls");
      if (typeof origin === "number" && core.timeOrigin !== origin) invalidReasons.push("Core timing from another process (timeOrigin " + core.timeOrigin + ", not " + origin + ")");
    }
  }
  const valid = invalidReasons.length === 0;
  const exitNodeMs = invalidReasons.some((r) => r.startsWith("process notes")) ? null : Math.max(notes.exit.perf, notes.exit.wall - origin);
  const usable = origins.filter((o) => Number.isFinite(o.leadMs) && o.leadMs >= 0 && o.leadMs <= LEAD_CUT_MS);
  const lead = usable.length === 0 ? undefined : leadBounds(usable, platform);
  const event = { exitNodeMs, leadLowerMs: lead?.lowerMs ?? null, leadUpperMs: lead?.upperMs ?? null, stages: lead?.stages ?? [],
    exitLowerMs: exitNodeMs === null || lead === undefined ? null : exitNodeMs + lead.lowerMs, exitUpperMs: exitNodeMs === null || lead === undefined ? null : exitNodeMs + lead.upperMs,
    ...(core?.state === "recorded" ? { coreReached: core.calls.length > 0 } : {}) };
  // A miss established without the missing records is kept (plan 06 section 6: a valid miss is never erased): the parent exit,
  // or Node's exit plus the readings' lower lead where the hook's origins are complete, own and undropped, else plus zero (a
  // lead is never negative; the minimum of the remaining readings alone cannot establish a miss: Astra 20261214T175758Z).
  const kept = (bound, strict) => {
    const inside = (t) => (strict ? t < bound : t <= bound);
    const by = [];
    if (typeof parentExitMs === "number" && Number.isFinite(parentExitMs) && !inside(parentExitMs)) by.push("parent exit");
    if (exitNodeMs !== null && !inside(exitNodeMs + (originsComplete ? (lead?.lowerMs ?? 0) : 0))) by.push("event exit with the lower lead");
    return by.length > 0 ? { boundMs: bound, ...(strict ? { strict } : {}), verdict: "late", by, incompleteRecords: true } : { boundMs: bound, ...(strict ? { strict } : {}), verdict: "invalid" };
  };
  const judge = (bound, strict = false) => (valid ? boundVerdict(bound, parentExitMs, event.exitLowerMs, event.exitUpperMs, strict) : kept(bound, strict));
  return { valid, invalidReasons, seamCheck: seamCheck({ notes, hook, core }), parentExitMs: parentExitMs ?? null, event, deadline: judge(deadlineMs), ...(reserveMs === undefined ? {} : { reserve: judge(reserveMs, true) }) };
}
