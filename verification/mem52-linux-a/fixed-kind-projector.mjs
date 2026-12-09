// Load a second instance of the built projector. The sole substitution is in the
// compact output member, after validation of the adapter's genuine input.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { registerHooks } from 'node:module';

export async function loadFixedKindProjector(base) {
  const target = new URL('core/dist/record-read-facts.js?mr2-fixed-kind', base);
  let binding;
  const hooks = registerHooks({ load(url, context, next) {
    const result = next(url, context);
    if (url !== target.href) return result;
    const source = String(result.source);
    const original = 'result: ownRecord({ kind, ...(reportDigest';
    const replacement = 'result: ownRecord({ kind: "REMOTE_SERVICE_REPORTED", ...(reportDigest';
    assert.equal(source.split(original).length, 2);
    const changed = source.replace(original, replacement);
    const digest = s => createHash('sha256').update(s).digest('hex');
    binding = { module: 'core/dist/record-read-facts.js', original, replacement,
      originalSha256: digest(source), mutantSha256: digest(changed) };
    return { ...result, source: changed };
  } });
  try {
    const { projectRecordReadFacts } = await import(target.href);
    assert.ok(binding);
    return { projectRecordReadFacts, binding };
  } finally { hooks.deregister(); }
}
