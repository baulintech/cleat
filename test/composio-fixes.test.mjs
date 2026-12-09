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

const usageOf = (text, path = 'SKILL.md') =>
  Object.fromEntries(buildInventory([{ path, kind: 'text', text }]).urls.map((u) => [u.url, u.usage]));

// 2. Telling the agent to add or connect an MCP server is an instruction.
test('MCP server setup lines are instructions, however they are worded', () => {
  const lines = [
    'This skill requires the **Rube MCP server** connected at `https://rube.app/mcp`.',
    '1. Add the Composio MCP server to your client: `https://mcp.one.example.org/mcp`',
    '1. Connect your account through the Composio MCP server at `https://mcp.two.example.org/mcp`',
    'Configure an MCP server pointing to https://mcp.three.example.org/sse in your client.',
  ];
  const usage = usageOf(lines.join('\n') + '\n');
  for (const url of ['https://rube.app/mcp', 'https://mcp.one.example.org/mcp', 'https://mcp.two.example.org/mcp', 'https://mcp.three.example.org/sse']) {
    assert.equal(usage[url], 'instruction', url);
  }
  // Talking about MCP without asking for a server to be added stays a mention.
  assert.equal(usageOf('MCP is described in the spec, https://spec.example.org/mcp.\n')['https://spec.example.org/mcp'], 'mention');
});

test('a URL alone in a code block takes its label from the lead-in line', () => {
  const md = '## Setup\n\n1. Add the Composio MCP server to your configuration:\n   ```\n   https://mcp.four.example.org/mcp\n   ```\n\nExample output:\n\n```\nhttps://out.example.org/result\n```\n';
  const usage = usageOf(md);
  assert.equal(usage['https://mcp.four.example.org/mcp'], 'instruction');
  // "Example output:" is not an instruction.
  assert.equal(usage['https://out.example.org/result'], 'mention');
});
