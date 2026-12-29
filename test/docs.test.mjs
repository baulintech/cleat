// The docs must keep up with the code: every finding and change Cleat can
// report is explained in the report guide, version pins in the examples are
// the current release, and tables are not broken by text in the middle.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { VERSION } from '../skills/cleat/scripts/lib/util.mjs';

const root = new URL('../', import.meta.url);
const read = async (path) => (await readFile(new URL(path, root), 'utf8')).replace(/\r\n/g, '\n');
const GUIDE = 'skills/cleat/references/reading-the-report.md';
const LIB = 'skills/cleat/scripts/lib/';

// Ids are written in the library as `id: 'x'` or add('x', ...) for findings,
// and push(id, 'x', ...) in lock.mjs for changes reported by verify.
async function reportedIds() {
  const ids = new Set();
  const collect = (text, re) => { for (const m of text.matchAll(re)) ids.add(m[1]); };
  for (const name of (await readdir(new URL(LIB, root))).filter((n) => n.endsWith('.mjs'))) {
    const text = await read(LIB + name);
    collect(text, /\bid: '([a-z0-9-]+)'/g);
    collect(text, /\badd\(\s*'([a-z0-9-]+)'/g);
    if (name === 'lock.mjs') collect(text, /\bpush\(\s*(?:id|'skill'),\s*'([a-z0-9-]+)'/g);
  }
  return ids;
}

test('the report guide explains every finding and change Cleat can report', async () => {
  const ids = await reportedIds();
  // One of each shape, so a change in how ids are written cannot empty the list.
  for (const known of ['pipe-to-shell', 'paste-site', 'redirects-www', 'remote-changed', 'skill-files-changed', 'mcp-tools-changed']) {
    assert.ok(ids.has(known), `${known} was not found in the library: update reportedIds() in this test`);
  }
  const guide = await read(GUIDE);
  const missing = [...ids].filter((id) => !guide.includes(`| ${id} |`) && !guide.includes(`\`${id}\``)).sort();
  assert.deepEqual(missing, [], `add these to ${GUIDE}`);
});

async function userDocs() {
  const docs = (await readdir(new URL('docs/', root))).filter((n) => n.endsWith('.md')).map((n) => `docs/${n}`);
  return ['README.md', 'skills/cleat/SKILL.md', GUIDE, ...docs];
}

test('version pins in the docs are the current release', async () => {
  const stale = [];
  let seen = 0;
  for (const path of await userDocs()) {
    (await read(path)).split('\n').forEach((line, i) => {
      for (const m of line.matchAll(/(?:@|\brev:\s*)v(\d+\.\d+\.\d+)\b/g)) {
        seen++;
        if (m[1] !== VERSION) stale.push(`${path}:${i + 1} says v${m[1]}`);
      }
    });
  }
  assert.ok(seen > 0, 'no version pins found: update the pattern in this test');
  assert.deepEqual(stale, [], `should be v${VERSION}`);
});

test('no table in the docs is split by other text', async () => {
  const broken = [];
  for (const path of await userDocs()) {
    const lines = (await read(path)).split('\n');
    lines.forEach((line, i) => {
      const starts = line.startsWith('|') && !lines[i - 1]?.startsWith('|');
      if (starts && !/^\|[\s:|-]+\|$/.test(lines[i + 1] ?? '')) broken.push(`${path}:${i + 1}`);
    });
  }
  assert.deepEqual(broken, [], 'these rows have no table header above them');
});

test('every page in the sitemap exists, and every page on the site is in the sitemap', async () => {
  const site = new URL('../site/', import.meta.url);
  const sitemap = await readFile(new URL('sitemap.xml', site), 'utf8');
  const listed = [...sitemap.matchAll(/<loc>https:\/\/cleat\.baulin\.co\.uk\/(.*?)<\/loc>/g)].map((m) => m[1]).sort();
  const pages = [''];
  for (const entry of await readdir(site, { withFileTypes: true })) {
    if (entry.isDirectory() && (await readdir(new URL(`${entry.name}/`, site))).includes('index.html')) pages.push(`${entry.name}/`);
  }
  assert.deepEqual(listed, pages.sort());
});
