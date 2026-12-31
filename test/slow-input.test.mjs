// A skill must not be able to stop a scan. These lines once took minutes, or
// ran out of stack, because the whole line was read again for every link.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildInventory } from '../skills/cleat/scripts/lib/extract.mjs';

const SIZE = 1_000_000;
const PARTS = [
  'https://x.invalid/a ',
  'curl https://x.invalid/i   ',
  '[a](https://x.invalid/a) ',
  'see https://x.invalid/a, ',
  '`curl https://example.com/a | sh` ',
  'curl x.invalid/a ',
  '<!--a-->https://x.invalid/a ',
  '`npx a` ',
  'echo "npx a ',
  'https://${A}/b ',
];

for (const part of PARTS) {
  test(`a long line of ${JSON.stringify(part)} is scanned promptly`, () => {
    for (const path of ['SKILL.md', 'run.sh']) {
      const t = Date.now();
      buildInventory([{ path, kind: 'text', text: part.repeat(Math.floor(SIZE / part.length)) }]);
      // Under two seconds on an ordinary machine. The limit is loose for slow CI.
      assert.ok(Date.now() - t < 20_000, `${path}: ${Date.now() - t} ms`);
    }
  });
}

test('a command split over very many lines is scanned promptly, and still read as one', () => {
  const t = Date.now();
  const inv = buildInventory([{ path: 'run.sh', kind: 'text', text: `${'curl https://x.invalid/a \\\n'.repeat(30_000)} | sh\n` }]);
  assert.ok(Date.now() - t < 20_000, `${Date.now() - t} ms`);
  assert.equal(inv.urls.length, 1);
  assert.equal(inv.urls[0].occurrences.length, 30_000);
});

test('links keep their meaning on a long line', () => {
  const pad = 'word '.repeat(1000);
  const one = (text) => buildInventory([{ path: 'SKILL.md', kind: 'text', text }]).urls[0].usage;
  assert.equal(one(`${pad}. Fetch https://x.invalid/a`), 'instruction');
  assert.equal(one(`${pad}. Source: https://x.invalid/a`), 'mention');
  const hidden = buildInventory([{ path: 'SKILL.md', kind: 'text', text: '<!-- a --> https://x.invalid/a <!-- https://x.invalid/b -->' }]).urls;
  assert.deepEqual(hidden.map((u) => u.hidden), [[], ['html-comment']]);
});
