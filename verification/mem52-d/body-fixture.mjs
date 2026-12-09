import assert from 'node:assert/strict';

export const bodyBytes=2*2**20;
export function makeBody() {
  const body={parts:Array(512).fill('b'.repeat(4093))};
  body.parts[0]=body.parts[0].slice(JSON.stringify(body).length-bodyBytes);
  assert.equal(Buffer.byteLength(JSON.stringify(body)),bodyBytes);
  return body;
}
