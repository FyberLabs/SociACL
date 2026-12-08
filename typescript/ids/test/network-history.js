import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { resolveNetworkHistory, networkRecordBytes } from '../src/owner-chain.js';
import { createHash } from 'node:crypto';

const vectors = JSON.parse(readFileSync(new URL('../../../vectors/ids/network-history.json', import.meta.url)));
for (const c of vectors.cases) {
  test(c.name, () => {
    const entries = c.entries.map(({row, ...admission}) => ({...admission, record:vectors.rows[row]}));
    const result = resolveNetworkHistory(vectors.rows[c.genesis], entries, {
      principal:vectors.principal, founderKey:vectors.founderKey, now:c.now, headSeq:c.headSeq, headId:c.headId,
    });
    assert.equal(result.ok, !c.reject);
    if (!result.ok) return;
    assert.equal(result.value.rootKey, c.rootKey);
    assert.equal(result.value.recovery?.status ?? null, c.status);
    if (c.policyKind) assert.equal(result.value.policy.kind, c.policyKind);
    assert.equal(result.value.headSeq, entries.length);
    assert.equal(result.value.headId, vectors.ids[c.entries.at(-1)?.row ?? c.genesis]);
  });
}
test('unsigned record signing inputs reproduce every shared record ID', () => {
  for (const [name, id] of Object.entries(vectors.ids)) {
    const {sig, nextSig, ...unsigned} = vectors.rows[name];
    const result = networkRecordBytes(unsigned);
    assert.ok(result.ok);
    assert.equal(createHash('sha256').update(result.value).digest('hex'), id);
  }
});
