#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, 'cleat.mjs');
const SKIP_DIRS = new Set(['.git', 'node_modules', '.cleat', '.venv', 'venv', '__pycache__']);
const MAX_DEPTH = 8;

function findSkills(root, depth = 0, out = []) {
  if (depth > MAX_DEPTH) return out;
  let entries;
  try {
    entries = readdirSync(root, { withFileTypes: true });
  } catch {
    return out;
  }
  if (entries.some((e) => e.isFile() && /^skill\.md$/i.test(e.name))) {
    out.push(root);
    return out;
  }
  for (const e of entries) {
    if (e.isDirectory() && !SKIP_DIRS.has(e.name)) {
      findSkills(join(root, e.name), depth + 1, out);
    }
  }
  return out;
}

function hasAnyLock(dir) {
  for (let d = resolve(dir); ; d = dirname(d)) {
    const stateDir = join(d, '.cleat');
    if (existsSync(stateDir)) {
      try {
        if (readdirSync(stateDir).some((f) => f.endsWith('.lock.json'))) return true;
      } catch {}
    }
    const parent = dirname(d);
    if (parent === d) return false;
  }
}

function skillRootForFile(filePath) {
  let d = resolve(filePath);
  if (!existsSync(d) || !statSync(d).isDirectory()) d = dirname(d);
  for (; ; d = dirname(d)) {
    if (existsSync(join(d, 'SKILL.md')) || existsSync(join(d, 'skill.md'))) return d;
    const parent = dirname(d);
    if (parent === d) return null;
  }
}

const args = process.argv.slice(2);
let failOn = 'high';
let offline = true;
const files = [];

for (let i = 0; i < args.length; i += 1) {
  const a = args[i];
  if (a === '--online') {
    offline = false;
  } else if (a === '--offline') {
    offline = true;
  } else if (a === '--fail-on' && args[i + 1]) {
    failOn = args[++i];
  } else if (a.startsWith('--fail-on=')) {
    failOn = a.slice('--fail-on='.length);
  } else {
    files.push(a);
  }
}

const targets = new Set();
if (files.length > 0) {
  for (const f of files) {
    const s = skillRootForFile(f);
    if (s) targets.add(s);
  }
} else {
  for (const s of findSkills(process.cwd())) targets.add(s);
}

let exitCode = 0;
for (const skillDir of targets) {
  if (!hasAnyLock(skillDir)) continue;
  const cliArgs = [CLI, 'verify', skillDir, '--fail-on', failOn];
  if (offline) cliArgs.push('--offline');
  const res = spawnSync(process.execPath, cliArgs, { encoding: 'utf8' });
  if (res.status === 0) continue;
  const combined = `${res.stdout ?? ''}\n${res.stderr ?? ''}`;
  // Skip skills that do not have their own lockfile yet.
  if (res.status === 2 && /no lockfile/i.test(combined)) continue;
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  exitCode = 1;
}

process.exit(exitCode);
