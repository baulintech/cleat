// Regression tests for issues found scanning ComposioHQ/awesome-claude-skills
// (commit be2a406, December 2026). Run with: node --test
import test from 'node:test';
import assert from 'node:assert/strict';

import { buildInventory } from '../skills/cleat/scripts/lib/extract.mjs';

const pkgNames = (text, path = 'SKILL.md') =>
  buildInventory([{ path, kind: 'text', text }]).packages.map((p) => p.id).sort();

// 1. A shell comment after an install command is not a package.
test('a trailing shell comment is not read as a package', () => {
  const md = '```bash\npip install composio # Python\nnpm install @composio/core # TypeScript\n```\n';
  assert.deepEqual(pkgNames(md), ['npm:@composio/core', 'pypi:composio']);
  assert.deepEqual(pkgNames('pip install requests  # pinned later\n', 'setup.sh'), ['pypi:requests']);
  // A git source with a commit fragment keeps its '#'.
  assert.deepEqual(
    pkgNames('npm install github:acme/tool#0123456789abcdef0123456789abcdef01234567\n', 'setup.sh'),
    ['npm:github:acme/tool#0123456789abcdef0123456789abcdef01234567'],
  );
});
