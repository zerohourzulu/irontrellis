// MEASUREMENT SUPPORT (item 17, step 1, M8 of step1-m7-m9.mjs): the accounting of one M8 trial, from timestamps only, so that
// the rules can be checked on either side of a boundary without a hook process. The live loop calls it with
// performance.now() readings; a test calls it with chosen times. All times are in ms on the parent's clock.
//   answerEnd(at)        the end of the front's standard output (the host's answer), whenever its callback runs;
//   stopReason(now)      before each look: why the observation stops now, or undefined;
//   answered()           whether an answer counts as seen (the probe starts once it does);
//   record(seenAt, o)    one look at the call's own slot: o = { generationKnown, present, marked };
//   slotNeverSeen(now)   whether to stop because the call's slot was never seen after the answer;
//   result()             the trial's figures.
// Rules (Astra 20261214T145759Z): the answer counts as seen only if its raw stdout-end time is at or before the fixed answer
// cutoff (t0 + answerCutoffMs), whenever its callback ran; a later end is kept apart (lateAnswerAt). The observation window
// is [.., answer + observeMs] for an answer in time, else it ends at the cutoff. A clearing, a freeing or a mark counts only
// if its own look time is inside that window; a look after it is kept apart (clearedLateAt, freedLateAt). The first stop
// fixes the observations: nothing recorded after it counts.
export function m8Account({ t0, answerCutoffMs, observeMs, slotSeenMs }) {
  const cutoff = t0 + answerCutoffMs;
  let answerAt, stopped = false, answerKnownInLoop = false;
  let markAt, clearedAt, freedAt, clearedLateAt, freedLateAt, everMarked = false;
  const inTime = () => answerAt !== undefined && answerAt <= cutoff;
  const windowEnd = () => (inTime() ? answerAt + observeMs : cutoff);
  return {
    /** The raw end of standard output; the first one only. */
    answerEnd(at) { if (answerAt === undefined && Number.isFinite(at)) answerAt = at; },
    stopReason(now) {
      if (stopped) return "stopped";
      if (inTime()) answerKnownInLoop = true;
      let reason;
      if (freedAt !== undefined) reason = "slot freed";
      else if (now >= windowEnd()) reason = inTime() ? "observation window ended" : "no answer within the answer bound";
      if (reason !== undefined) stopped = true;
      return reason;
    },
    answered: () => !stopped && inTime(),
    record(seenAt, o) {
      if (stopped) return;
      const inWindow = seenAt <= windowEnd(), markedNow = o.present && o.marked;
      if (markedNow && inWindow) { everMarked = true; markAt ??= seenAt; }
      if (everMarked && !markedNow && clearedAt === undefined) { if (inWindow) clearedAt = seenAt; else clearedLateAt ??= seenAt; }
      if (inTime() && o.generationKnown && !o.present && freedAt === undefined) { if (inWindow) freedAt = seenAt; else freedLateAt ??= seenAt; }
    },
    slotNeverSeen(now, generationKnown) { const out = !stopped && inTime() && !generationKnown && now - answerAt > slotSeenMs; if (out) stopped = true; return out; },
    result: () => ({ answerSeen: inTime(), answeredAt: inTime() ? answerAt : undefined, lateAnswerAt: answerAt !== undefined && !inTime() ? answerAt : undefined, answerKnownInLoop,
      markAt, everMarked, clearedAt, freedAt, clearedLateAt, freedLateAt }),
  };
}
