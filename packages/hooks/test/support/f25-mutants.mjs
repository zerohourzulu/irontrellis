// f25 (SPEC-F25-02 section 17): the source mutants of the hook's f25 tests (packages/hooks/test/f25-hook.test.mjs), applied
// in a child process through a module load hook (as packages/core/test/support/f24-mutants.mjs does for f24). Each entry
// rewrites one exact fragment of one built module and must match exactly once; the child reports which entries were applied
// (support/f25-mutant-hook.mjs), so a contrast can never pass vacuously. The fragments are the built JavaScript (dist).
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';

const OL = '/packages/hooks/dist/operator-lines.js', HK = '/packages/hooks/dist/hook.js', BRF = '/packages/core/dist/briefing.js';
// Item 17 step 1 (1.0.0-rc.4): operator-lines.js has a second recordRefusal({ (persistFrontRefusal, the helper's line for a refusal
// of the front), so the fragments of write() name the line before it (W) and still match exactly once; hook.ts hands the reply
// over (handOver) between the reply and its line. The mutants are applied wherever the module loads: in the worker on Linux
// and macOS, in the one hook process elsewhere (support/f25-mutant-hook.mjs reports per process).
const W = '        const config = context.config, hostSession = config === undefined ? undefined : hostSessionKey(context.hostSessionId);\n        ';

export const MUTANTS = {
  // The base (2c9f14e7) for tests 22, 23, 27, 29 and 30: no hook refusal leaves a line.
  'no-hook-lines': [[OL, W + 'recordRefusal({', W + 'void ({']],
  // Test 22 (writer-before-verdict) and test 27 (writer-throws): the writer's failure reaches the guard; its catch then answers
  // PROTECTION_FAILED instead of the protective denial, so the reply differs when the store is unwritable.
  'writer-throws': [
    [OL, W + 'recordRefusal({', W + 'const __o = recordRefusal({'],
    [OL, '        }, kind);\n    }\n    catch { /* the reply is already final: nothing here may change it */ }', '        }, kind);\n        if (!__o.recorded) throw new Error("STORE_NOT_WRITABLE");\n    }\n    finally { }'],
    // Item 17 step 1 (1.0.0-rc.4): the worker hands the reply over before the line (design L4), so a writer that is to reach the
    // verdict must also be moved before the hand-over: the writer before the verdict, as this contrast names it.
    [HK, 'await handOver(finalize(reply)); // item 17 L4\n                persistDenial(lineContext, { class: "protective", code: guard.code });', 'persistDenial(lineContext, { class: "protective", code: guard.code });\n                await handOver(finalize(reply)); // item 17 L4'],
  ],
  // Test 27 (note-everywhere): a hook reply gains the "could not be recorded" sentence.
  'note-everywhere': [
    [OL, W + 'recordRefusal({', W + 'return recordRefusal({'],
    [OL, '    write(context, { ...facts, effect: "none" }, "refusal");\n}', '    return write(context, { ...facts, effect: "none" }, "refusal");\n}'],
    [HK, 'const reply = protocol.replyTool(event, { verdict: "deny", reason: denyText(guard.reason, guard.code) });\n                await handOver(finalize(reply)); // item 17 L4\n                persistDenial(lineContext, { class: "protective", code: guard.code });',
      'const __o = persistDenial(lineContext, { class: "protective", code: guard.code });\n                const reply = protocol.replyTool(event, { verdict: "deny", reason: denyText(guard.reason, guard.code) + (__o !== undefined && !__o.recorded ? " note: this refusal could not be recorded for the next operator\'s briefing." : "") });\n                await handOver(finalize(reply)); // item 17 L4'],
  ],
  // Test 30 (store-detail): the line keeps the failure's sentence.
  'store-detail': [[OL, 'facts = { code: f.code, ...(f.subreason === undefined ? {} : { errorReason: f.subreason }), effect: f.effect };', 'facts = { code: f.code, errorReason: f.message, effect: f.effect };']],
  // Test 52, the base: no agent paragraph and no briefing-shown line.
  'no-agent-briefing': [[HK, 'const briefing = admission.refused === undefined ? await agentBriefing(owner, config) : undefined;', 'const briefing = undefined;']],
  // Test 52 (agent-base-from-operator): the base is the account's cursor, not this agent's last briefing-shown line.
  'agent-base-from-operator': [[OL, 'me: effectiveAccount(), agentId: config.agentId, deadline:', 'me: effectiveAccount(), deadline:']],
  // Test 54 (agent-briefing-throws): a failed build reaches the SessionStart reply.
  'agent-briefing-throws': [[OL, 'return failed(error === "the briefing took too long to build" ? "TIMEOUT" : "BUILD_FAILED");', 'throw error;']],
  // Test 53 (agent-codes-by-pattern): a well-formed token is printed as a code.
  'agent-codes-by-pattern': [[BRF, 'const code = (c) => c !== undefined && registry.has(c) ? c : "an unknown code";', 'const code = (c) => c !== undefined && /^[A-Za-z0-9_.]+$/.test(c) ? c : "an unknown code";']],
  // Test 53 (agent-gets-comment): an override's comment reaches the agent.
  'agent-gets-comment': [[BRF, '        parts.push("Sessions were fenced since the last session.");', '        parts.push("Sessions were fenced since the last session.");\n    for (const d of b.decisions)\n        if (d.commentText !== undefined)\n            parts.push(d.commentText);']],
};

/** Installs the named mutants; returns the applied entry keys and the expected ones (every entry whose module was loaded). */
export function applyF25Mutants(names) {
  const entries = [];
  for (const name of names) {
    const list = MUTANTS[name];
    assert.ok(list, 'unknown mutant ' + name);
    list.forEach(([suffix, from, to], index) => entries.push({key: name + '#' + index, suffix, from, to}));
  }
  const applied = new Set(), loaded = new Set();
  registerHooks({load(url, context, next) {
    const result = next(url, context);
    const normal = decodeURIComponent(url).replaceAll('\\', '/');
    const mine = entries.filter((e) => normal.endsWith(e.suffix));
    for (const e of mine) loaded.add(e.key);
    if (mine.length === 0) return result;
    let source = Buffer.from(result.source).toString();
    for (const e of mine) {
      const count = source.split(e.from).length - 1;
      assert.equal(count, 1, 'mutant ' + e.key + ' must match exactly once in ' + e.suffix + ' (found ' + count + ')');
      source = source.replace(e.from, () => e.to);
      applied.add(e.key);
    }
    return {...result, source};
  }});
  return {applied, get expected() { return entries.filter((e) => loaded.has(e.key)).map((e) => e.key); }};
}
