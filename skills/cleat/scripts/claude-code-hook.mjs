#!/usr/bin/env node
// Load-time check for Claude Code. Runs "cleat verify --offline" on every
// installed skill that has a lock, so a skill edited after it was approved is
// caught when it is loaded, not only when someone remembers to run verify.
//
// Register it for two hook events (see docs/load-time-checks.md):
//   SessionStart            warns Claude and you about changed skills
//                           (Claude Code does not let this event block)
//   ConfigChange "skills"   blocks a changed skill from taking effect
//                           mid-session (exit code 2), the hot-reload case
//
// Only the skill's own files and the links and packages it references are
// compared. Remote content is not fetched here, to keep sessions fast; run a
// full "cleat verify" in CI for that.
import { spawnSync } from 'node:child_process';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { delimiter, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = join(dirname(fileURLToPath(import.meta.url)), 'cleat.mjs');
const PER_SKILL_MS = 20000;
const MAX_SKILLS = 200;

function readEvent() {
  try {
    const raw = readFileSync(0, 'utf8');
    return raw.trim() ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

const isDir = (p) => { try { return statSync(p).isDirectory(); } catch { return false; } };
const hasSkillFile = (d) => { try { return readdirSync(d).some((n) => /^skill\.md$/i.test(n)); } catch { return false; } };

const projectDir = (event) => process.env.CLAUDE_PROJECT_DIR || event.cwd || process.cwd();

function skillRoots(event) {
  const project = projectDir(event);
  const roots = [join(project, '.claude', 'skills'), join(homedir(), '.claude', 'skills')];
  for (const extra of (process.env.CLEAT_SKILL_DIRS || '').split(delimiter)) if (extra) roots.push(resolve(extra));
  return [...new Set(roots)].filter(isDir);
}

function skillsIn(root) {
  if (hasSkillFile(root)) return [root];
  let entries = [];
  try { entries = readdirSync(root, { withFileTypes: true }); } catch { return []; }
  return entries.filter((e) => e.isDirectory() || e.isSymbolicLink()).map((e) => join(root, e.name)).filter((d) => isDir(d) && hasSkillFile(d));
}

function check(skillDir, cwd) {
  // Lockfiles are found from the skill upwards, then in the project folder, so
  // run from the project as "cleat lock" usually is.
  const run = spawnSync(process.execPath, [CLI, 'verify', skillDir, '--offline', '--json'], {
    cwd, encoding: 'utf8', timeout: PER_SKILL_MS, env: { ...process.env, CLEAT_NO_BANNER: '1' },
  });
  if (run.error) return { dir: skillDir, state: 'error', note: run.error.message };
  if (run.status === 2) {
    const msg = (run.stderr || '').replace(/^cleat:\s*/, '').trim();
    return { dir: skillDir, state: /No lockfile/i.test(msg) ? 'unlocked' : 'error', note: msg };
  }
  let result = null;
  try { result = JSON.parse(run.stdout); } catch { return { dir: skillDir, state: 'error', note: 'unreadable output' }; }
  const serious = (result.changes || []).filter((c) => ['medium', 'high', 'critical'].includes(c.severity));
  return { dir: skillDir, state: serious.length ? 'changed' : 'ok', changes: serious };
}

function main() {
  const event = readEvent();
  const name = event.hook_event_name || process.argv[2] || 'SessionStart';
  const skills = skillRoots(event).flatMap(skillsIn).slice(0, MAX_SKILLS);
  const cwd = isDir(projectDir(event)) ? projectDir(event) : process.cwd();
  const results = skills.map((d) => check(d, cwd));
  const changed = results.filter((r) => r.state === 'changed');
  const unlocked = results.filter((r) => r.state === 'unlocked');

  const lines = changed.map((r) => `- ${r.dir}: ${r.changes.map((c) => c.what).join(' ')}`);
  if (name === 'ConfigChange') {
    if (changed.length) {
      process.stderr.write(`Cleat blocked a skill change: ${changed.length} installed skill(s) no longer match what was approved.\n${lines.join('\n')}\nReview the change, then run "cleat lock" on the skill to accept it.\n`);
      return 2;
    }
    return 0;
  }
  // SessionStart (or any other event): report, never block.
  if (changed.length) {
    process.stdout.write(`Cleat load-time check: ${changed.length} installed skill(s) changed since they were approved, so the reviewed version is not what is installed. Do not use these skills until the person you work for has reviewed the change and re-locked them:\n${lines.join('\n')}\n`);
  }
  if (unlocked.length) {
    process.stderr.write(`Cleat: ${unlocked.length} installed skill(s) have no lock, so changes to them cannot be detected. Run "cleat lock" on each after reviewing it.\n`);
  }
  return 0;
}

process.exitCode = main();
