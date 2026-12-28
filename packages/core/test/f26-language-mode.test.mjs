// f26 (MR-260 A): the helper and the approval step check PowerShell's language mode before any method call, and a helper
// that finds PowerShell outside full language mode ends with class 20 and an error naming the mode; Core turns that into
// EPERM with the closed field languageMode and a sentence that names the mode and its cause. The real constrained run is
// the Builder part of the f24 founder package on Windows (test 10 asserts exit 2000001 there).
import "../../../scripts/test-runner-only.mjs"; import test from 'node:test';
import assert from 'node:assert/strict';

const wr = await import('../src/windows-rotation.ts');
const platform = await import('../src/platform.ts');

test('f26 A1: class 20 with error 1, 2 or 3 names a language mode; any other class-20 end names none', () => {
  assert.equal(wr.languageModeOf(20, 1), 'ConstrainedLanguage');
  assert.equal(wr.languageModeOf(20, 2), 'RestrictedLanguage');
  assert.equal(wr.languageModeOf(20, 3), 'NoLanguage');
  for (const [k, e] of [[20, 0], [20, 4], [20, undefined], [23, 1], [undefined, 1]]) assert.equal(wr.languageModeOf(k, e), undefined, k + '/' + e);
});

test('f26 A2: the EPERM refusal with a language mode names the mode, its cause and what an administrator allows, at both stages', () => {
  for (const stage of ['preparation', 'publication']) {
    const e = wr.rotationBlocked('EPERM', stage, 'C:\\h\\history.jsonl', {languageMode: 'ConstrainedLanguage'});
    assert.equal(e.code, 'READ_UNAVAILABLE');
    assert.equal(e.detail.token, 'EPERM');
    assert.equal(e.detail.languageMode, 'ConstrainedLanguage');
    const t = wr.rotationBlockedText(e.detail);
    assert.match(t.sentence, /runs in ConstrainedLanguage mode for this account, not in full language mode/, stage);
    assert.match(t.sentence, /AppLocker or application-control script rules put PowerShell in that mode/, stage);
    assert.doesNotMatch(t.sentence, /<mode>|<path>/, stage);
    assert.equal(t.nextStep, wr.ROTATION_LANGUAGE_TEXT.next, stage);
    if (stage === 'publication') assert.match(t.sentence, /C:\\h\\history\.jsonl/);
  }
  // contrast: without the field the old EPERM text stays
  const plain = wr.rotationBlockedText(wr.rotationBlocked('EPERM', 'preparation', 'C:\\h').detail);
  assert.equal(plain.sentence, wr.ROTATION_BLOCKED_TEXT.EPERM.preparation);
});

test('f26 A3: both texts read the language mode before their first method call or type literal', () => {
  const h = platform.WINDOWS_ROTATION_HELPER_TEXT, s = platform.WINDOWS_APPROVAL_STEP_TEXT;
  const lmH = h.indexOf('$ExecutionContext.SessionState.LanguageMode'), lmS = s.indexOf('$ExecutionContext.SessionState.LanguageMode');
  assert.ok(lmH > 0 && lmS > 0, 'both texts check the mode');
  for (const [t, at, name] of [[h, lmH, 'helper'], [s, lmS, 'step']]) {
    const firstCall = t.search(/\[[A-Za-z][A-Za-z.]*\]::|\.[A-Za-z]+\(/);
    assert.ok(firstCall > at, name + ': the first method call (' + firstCall + ') comes after the mode check (' + at + ')');
  }
  assert.match(h, /if\(\$lm -ne 'FullLanguage'\)\{ if\(\$lm -eq 'ConstrainedLanguage'\)\{ Q 20 1 \}; if\(\$lm -eq 'RestrictedLanguage'\)\{ Q 20 2 \}; Q 20 3 \}/);
  assert.match(s, /if\(\[string\]\$ExecutionContext\.SessionState\.LanguageMode -ne 'FullLanguage'\)\{ Q 20 \}/);
});
