// Tests for the GitHub Action runner (action/run.mjs). Run with: node --test
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, cp, writeFile, readFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const RUNNER = join(here, '..', 'action', 'run.mjs');

async function workspace(skills) {
  const ws = await mkdtemp(join(tmpdir(), 'cleat-action-'));
  await mkdir(join(ws, '.claude', 'skills'), { recursive: true });
  for (const name of skills) await cp(join(here, 'fixtures', name), join(ws, '.claude', 'skills', name), { recursive: true });
  await writeFile(join(ws, 'summary.md'), '');
  await writeFile(join(ws, 'output.txt'), '');
  return ws;
}

function run(ws, inputs) {
  const env = { ...process.env, GITHUB_WORKSPACE: ws, GITHUB_STEP_SUMMARY: join(ws, 'summary.md'), GITHUB_OUTPUT: join(ws, 'output.txt'), RUNNER_TEMP: ws };
  for (const [k, v] of Object.entries(inputs)) env[`CLEAT_${k}`] = v;
  return spawnSync(process.execPath, [RUNNER], { cwd: ws, env, encoding: 'utf8' });
}

test('action: finds every skill under a folder, fails on a risky one and annotates it', async () => {
  const ws = await workspace(['benign-skill', 'remote-loader-skill']);
  const res = run(ws, { PATH: '.claude/skills', OFFLINE: 'true' });
  assert.equal(res.status, 1, res.stdout + res.stderr);
  assert.match(res.stdout, /::error file=\.claude\/skills\/remote-loader-skill\/SKILL\.md,line=\d+,title=Cleat (CRITICAL|HIGH)/);
  const summary = await readFile(join(ws, 'summary.md'), 'utf8');
  assert.match(summary, /benign-skill \| pass/);
  assert.match(summary, /remote-loader-skill \| FAIL: high-risk/);
  const output = await readFile(join(ws, 'output.txt'), 'utf8');
  assert.match(output, /^skills=2$/m);
  assert.match(output, /^failed=1$/m);
  assert.match(output, /^max-severity=critical$/m);
  const reportFile = output.match(/^report=(.+)$/m)[1];
  const report = JSON.parse(await readFile(reportFile, 'utf8'));
  assert.equal(report.length, 2);
});

test('action: a clean skill passes, and fail-on can tighten the threshold', async () => {
  const ws = await workspace(['benign-skill']);
  assert.equal(run(ws, { PATH: '.claude/skills/benign-skill', OFFLINE: 'true' }).status, 0);
  assert.equal(run(ws, { PATH: '.claude/skills/benign-skill', OFFLINE: 'true', FAIL_ON: 'low' }).status, 1);
});

test('action: no skills, bad inputs and verify without a lock stop with exit 2', async () => {
  const ws = await workspace([]);
  let res = run(ws, { PATH: '.', OFFLINE: 'true' });
  assert.equal(res.status, 2);
  assert.match(res.stdout, /No SKILL\.md found/);
  assert.equal(run(ws, { COMMAND: 'lock' }).status, 2);
  assert.equal(run(ws, { FAIL_ON: 'severe' }).status, 2);
  assert.equal(run(ws, { MAX_FETCH: '0' }).status, 2);

  const ws2 = await workspace(['benign-skill']);
  res = run(ws2, { PATH: '.claude/skills', COMMAND: 'verify', OFFLINE: 'true' });
  assert.equal(res.status, 2);
  assert.match(res.stdout, /No lockfile/);
});

test('action: inputs are data, not commands', async () => {
  const ws = await workspace(['benign-skill']);
  const marker = join(ws, 'pwned');
  const res = run(ws, { PATH: `$(touch ${marker})`, FAIL_ON: `high; touch ${marker}`, OFFLINE: 'true' });
  assert.equal(res.status, 2);
  assert.equal(existsSync(marker), false);
});
