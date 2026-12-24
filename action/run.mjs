#!/usr/bin/env node
// Runs Cleat for the GitHub Action (see action.yml at the repository root).
// Finds every skill under the given path, runs Cleat on each one, then writes
// a job summary, file annotations and step outputs. Zero dependencies.
//
// Inputs arrive as environment variables set by action.yml, never through
// string interpolation in a shell, so a crafted input cannot run commands.
import { spawnSync } from 'node:child_process';
import { readdirSync, statSync, existsSync, appendFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { join, resolve, relative, dirname, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { toSarif } from '../skills/cleat/scripts/lib/sarif.mjs';
import { aiSummary } from '../skills/cleat/scripts/lib/report.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', 'skills', 'cleat', 'scripts', 'cleat.mjs');
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const rank = (s) => Math.max(0, SEVERITIES.indexOf(s));
const SKIP_DIRS = new Set(['.git', 'node_modules', '.cleat', '.venv', 'venv', '__pycache__']);
const MAX_DEPTH = 8;
const MAX_ANNOTATIONS = 50;

const env = process.env;
const input = (name, fallback = '') => (env[`CLEAT_${name}`] ?? '').trim() || fallback;

const workspace = resolve(env.GITHUB_WORKSPACE || process.cwd());
const command = input('COMMAND', 'scan');
const failOn = input('FAIL_ON');
const offline = input('OFFLINE', 'false') === 'true';
const maxFetch = input('MAX_FETCH');
const stateDir = input('STATE_DIR');
const annotate = input('ANNOTATE', 'true') === 'true';
const strict = input('STRICT', 'false') === 'true';
const registry = input('REGISTRY', 'true') !== 'false';
const sarif = input('SARIF', 'false') === 'true';
const ai = input('AI', 'false') === 'true';
const aiModel = input('AI_MODEL');
const aiUrl = input('AI_URL');
const paths = input('PATH', '.').split(/\r?\n|,/).map((p) => p.trim()).filter(Boolean);

const isSkillFile = (name) => /^skill\.md$/i.test(name);
const USAGE_WHY = {
  execute: 'The skill runs this content as code.',
  download: 'The skill downloads this content.',
  instruction: 'The agent is told to read and follow this page, which can change after review.',
  mention: 'Mentioned in the skill.',
};

function fail(message) {
  process.stdout.write(`::error title=Cleat::${escapeData(message)}\n`);
  process.exitCode = 2;
}

// Workflow commands treat %, CR and LF specially; properties also : and ,.
function escapeData(s) {
  return String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}
function escapeProperty(s) {
  return escapeData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');
}
// Text from a skill is untrusted. Keep it out of the Markdown structure.
function md(s) {
  return String(s ?? '').replace(/[\r\n]+/g, ' ').replace(/[|`<>*_[\]\\]/g, (c) => `\\${c}`).slice(0, 300);
}

// Every folder with a SKILL.md, without descending into a skill once found.
function findSkills(root) {
  const found = [];
  const walk = (dir, depth) => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    if (entries.some((e) => e.isFile() && isSkillFile(e.name))) { found.push(dir); return; }
    if (depth >= MAX_DEPTH) return;
    for (const e of entries) {
      if (e.isDirectory() && !SKIP_DIRS.has(e.name)) walk(join(dir, e.name), depth + 1);
    }
  };
  walk(root, 0);
  return found.sort();
}

function runCleat(dir) {
  const args = [CLI, command, dir, '--json'];
  if (offline) args.push('--offline');
  if (!registry) args.push('--no-registry');
  if (strict && command === 'verify') args.push('--strict');
  if (failOn) args.push('--fail-on', failOn);
  if (maxFetch) args.push('--max-fetch', maxFetch);
  if (ai) args.push('--ai');
  if (ai && aiModel) args.push('--ai-model', aiModel);
  if (ai && aiUrl) args.push('--ai-url', aiUrl);
  if (stateDir) args.push('--state-dir', resolve(workspace, stateDir));
  const res = spawnSync(process.execPath, args, {
    encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, env: { ...env, CLEAT_NO_BANNER: '1' },
  });
  let json = null;
  try { json = JSON.parse(res.stdout); } catch { /* reported below */ }
  const error = res.status === 2 || !json
    ? (res.stderr || res.error?.message || 'Cleat did not produce a report.').trim().replace(/^cleat: /, '')
    : null;
  return { dir, status: res.status ?? 2, json, error };
}

// One list of items per skill: { severity, title, why, file, line }.
// An unmodified copy of Cleat (recognised by content, see lib/self.mjs) matches
// its own rules. It is listed in the summary but not annotated or counted.
const isSelf = (run) => command === 'scan' && Boolean(run.json?.self);

function itemsOf(run) {
  const r = run.json;
  if (!r || isSelf(run)) return [];
  const items = [];
  if (command === 'verify') {
    // verify's JSON lists changes, not where each link sits, so changes are
    // annotated on the skill as a whole; an edited file is named when known.
    for (const c of r.changes ?? []) {
      const file = c.type === 'skill-files-changed' ? c.detail?.edited?.[0] ?? c.detail?.added?.[0] : undefined;
      const why = c.detail?.drift ? `${c.what} ${c.detail.drift.label}` : c.what;
      items.push({ severity: c.severity, title: `${c.type}: ${c.id}`, why, file });
    }
    return items;
  }
  for (const ref of r.references ?? []) {
    const at = ref.occurrences?.[0];
    items.push({
      severity: ref.severity, title: `${ref.usage} ${ref.url}`,
      why: [...(ref.flags ?? []).map((f) => f.why), USAGE_WHY[ref.usage]].filter(Boolean).join(' '), file: at?.file, line: at?.line,
    });
  }
  for (const p of r.packages ?? []) {
    const at = p.occurrences?.[0];
    items.push({
      severity: p.severity, title: `package ${p.ecosystem}:${p.name}`,
      why: (p.flags ?? []).map((f) => f.why).join(' ') || 'Package installed or run.', file: at?.file, line: at?.line,
    });
  }
  for (const f of r.findings ?? []) {
    items.push({ severity: f.severity, title: f.id, why: f.reason ? `${f.why} The model's reason: ${f.reason}` : f.why, file: f.file, line: f.line });
  }
  return items.sort((a, b) => rank(b.severity) - rank(a.severity));
}

// Short coverage text for the summary table.
function scanCoverage(s) {
  const c = s.coverage || {};
  if (s.offline) return 'offline: nothing fetched';
  const links = `links ${c.pagesFetched ?? 0} fetched${c.pagesFailed ? `, ${c.pagesFailed} failed` : ''}${c.pagesNotFetched ? `, ${c.pagesNotFetched} not fetched` : ''}`;
  if (!c.packagesEligible) return links;
  return `${links}; packages ${c.packagesLookedUp}/${c.packagesEligible} looked up${c.packagesLookupFailed ? `, ${c.packagesLookupFailed} failed` : ''}${c.packagesNotLookedUp ? `, ${c.packagesNotLookedUp} not looked up` : ''}`;
}
function verifyCoverage(r) {
  if (r.offline) return 'offline: remote content not compared';
  const c = r.coverage;
  if (!c) return '';
  return `links ${c.links.compared}/${c.links.locked} compared; packages ${c.packages.compared}/${c.packages.locked} compared`;
}

function main() {
  if (!['scan', 'verify'].includes(command)) return fail(`command must be "scan" or "verify", not "${command}".`);
  if (failOn && !SEVERITIES.includes(failOn)) return fail(`fail-on must be one of: ${SEVERITIES.join(', ')}.`);
  if (maxFetch && !/^[1-9]\d*$/.test(maxFetch)) return fail('max-fetch must be a positive whole number.');
  if (strict && command !== 'verify') return fail('strict only applies to command: verify.');
  if (strict && offline) return fail('strict cannot be used with offline: nothing remote would be compared.');
  for (const [name, value] of [['STRICT', 'false'], ['REGISTRY', 'true'], ['SARIF', 'false'], ['AI', 'false']]) {
    if (!['true', 'false'].includes(input(name, value))) return fail(`${name.toLowerCase()} must be "true" or "false".`);
  }

  if (ai && command !== 'scan') return fail('ai only applies to command: scan.');
  if (ai && offline) return fail('ai sends skill text to an AI service, so it cannot be used with offline.');
  if (!ai && (aiModel || aiUrl)) return fail('ai-model and ai-url only apply with ai: true.');

  const skills = [];
  for (const p of paths) {
    const root = resolve(workspace, p);
    if (!existsSync(root) || !statSync(root).isDirectory()) return fail(`"${p}" is not a folder in this repository.`);
    skills.push(...findSkills(root));
  }
  const unique = [...new Set(skills)];
  if (!unique.length) return fail(`No SKILL.md found under ${paths.join(', ')}. Point "path" at a skill folder or a folder of skills.`);

  const runs = unique.map(runCleat);
  const threshold = failOn || (command === 'verify' ? 'medium' : 'high');
  const rel = (p) => relative(workspace, p).split(sep).join('/') || '.';

  // Annotations on the files, worst first, within GitHub's display limits.
  let budget = annotate ? MAX_ANNOTATIONS : 0;
  const all = runs.flatMap((run) => itemsOf(run).map((it) => ({ ...it, run })))
    .filter((it) => rank(it.severity) >= rank('low'))
    .sort((a, b) => rank(b.severity) - rank(a.severity));
  for (const it of all) {
    if (budget-- <= 0) break;
    const level = rank(it.severity) >= rank(threshold) ? 'error' : rank(it.severity) >= rank('medium') ? 'warning' : 'notice';
    const props = [`title=${escapeProperty(`Cleat ${it.severity.toUpperCase()}: ${it.title}`.slice(0, 200))}`];
    if (it.file) props.unshift(`file=${escapeProperty(rel(join(it.run.dir, it.file)))}`, ...(it.line ? [`line=${it.line}`] : []));
    process.stdout.write(`::${level} ${props.join(',')}::${escapeData(it.why)}\n`);
  }

  // Job summary.
  const out = [];
  out.push(`## Cleat ${command}`, '');
  out.push(`Checked ${runs.length} skill(s)${offline ? ' offline (nothing fetched)' : ''}. Fails at **${threshold}** or above.`, '');
  out.push('| Skill | Result | Worst | Items | Coverage |', '|---|---|---|---|---|');
  for (const run of runs) {
    const r = run.json;
    let result;
    let worst = '';
    let count = '';
    let coverage = '';
    if (run.error) {
      result = `could not run: ${md(run.error)}`;
    } else if (command === 'verify') {
      const gaps = r.offline ? 0 : r.unchecked ?? 0;
      result = r.changes?.length ? `${r.changes.length} change(s) since lock` : gaps ? 'no changes in what was checked; NOT FULLY VERIFIED' : 'unchanged since lock';
      if (r.changes?.length && gaps) result += '; NOT FULLY VERIFIED';
      worst = r.changes?.length ? r.maxSeverity : '';
      count = String(r.changes?.length ?? 0);
      coverage = verifyCoverage(r);
    } else if (isSelf(run)) {
      result = `Cleat ${r.self.cleat} itself, unmodified: its own rules match, not counted`;
      coverage = scanCoverage(r.summary);
    } else {
      result = r.summary.verdict;
      worst = r.summary.maxSeverity;
      count = String(itemsOf(run).filter((it) => rank(it.severity) >= rank('low')).length);
      coverage = scanCoverage(r.summary);
    }
    const mark = run.status === 0 ? 'pass' : run.status === 1 ? 'FAIL' : 'ERROR';
    out.push(`| ${md(rel(run.dir))} | ${mark}: ${md(result)} | ${md(worst)} | ${count} | ${md(coverage)} |`);
  }
  // A missing key (as on pull requests from forks) must not look like a clean AI check.
  if (ai) {
    out.push('', '### AI check', '');
    for (const run of runs) if (run.json?.ai) out.push(`- ${md(rel(run.dir))}: ${md(aiSummary(run.json.ai))}`);
    const notRun = runs.filter((run) => run.json?.ai && run.json.ai.status !== 'ran' && !isSelf(run));
    if (notRun.length) process.stdout.write(`::warning title=Cleat AI check not run::${escapeData(`The AI check did not run for ${notRun.length} skill(s): ${notRun[0].json.ai.why}. The rest of the scan did.`)}\n`);
  }
  // What could not be checked, per skill, so "unchanged" is never read as more than it is.
  for (const run of runs) {
    const r = run.json;
    const gaps = command === 'verify' && r && !r.offline ? (r.coverage?.notCompared ?? []).filter((n) => n.usage !== 'mention') : [];
    if (!gaps.length) continue;
    out.push('', `### Not compared: ${md(rel(run.dir))}`, '');
    out.push(`${gaps.length} locked item(s) could not be checked this run, so a change to them would not show above.${r.strict ? ' With strict on, this fails the step.' : ' Set `strict: true` to fail the step when this happens.'}`, '');
    for (const n of gaps.slice(0, 15)) out.push(`- ${n.kind === 'package' ? 'package' : md(n.usage)} ${md(n.id)}: ${md(n.reason)}`);
    if (gaps.length > 15) out.push(`- ...and ${gaps.length - 15} more in the JSON report.`);
  }
  for (const run of runs) {
    const items = itemsOf(run).filter((it) => rank(it.severity) >= rank('medium'));
    if (!items.length) continue;
    out.push('', `### ${md(rel(run.dir))}`, '');
    for (const it of items.slice(0, 25)) {
      const where = it.file ? ` (${md(it.file)}${it.line ? `:${it.line}` : ''})` : '';
      out.push(`- **${it.severity}** ${md(it.title)}${where}: ${md(it.why)}`);
    }
    if (items.length > 25) out.push(`- ...and ${items.length - 25} more in the JSON report.`);
  }
  out.push('', 'A clean result means nothing was found from here, not that a skill is safe. Cleat reads skills; it never runs them.', '');
  if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, out.join('\n') + '\n');
  else process.stdout.write(out.join('\n') + '\n');

  // Full JSON for upload-artifact or later steps.
  const reportDir = mkdtempSync(join(env.RUNNER_TEMP || tmpdir(), 'cleat-'));
  const reportFile = join(reportDir, 'cleat-report.json');
  writeFileSync(reportFile, JSON.stringify(runs.map(({ dir, status, json, error }) => ({ skill: rel(dir), status, error, result: json })), null, 2));

  // SARIF for GitHub code scanning: a view of the same JSON, scan only.
  let sarifFile = '';
  if (sarif && command === 'scan') {
    sarifFile = join(reportDir, 'cleat.sarif');
    const entries = runs.filter((run) => run.json).map((run) => ({ dir: run.dir, report: run.json }));
    writeFileSync(sarifFile, JSON.stringify(toSarif(entries, { baseDir: workspace }), null, 2));
  } else if (sarif) {
    process.stdout.write('::notice title=Cleat::sarif works with command "scan" only, so no SARIF file was written.\n');
  }

  const worstOverall = runs.filter((run) => !isSelf(run)).reduce((w, run) => {
    const s = command === 'verify' ? (run.json?.changes?.length ? run.json.maxSeverity : 'info') : run.json?.summary?.maxSeverity;
    return s && rank(s) > rank(w) ? s : w;
  }, 'info');
  const failed = runs.filter((r) => r.status === 1).length;
  const errored = runs.filter((r) => r.status !== 0 && r.status !== 1).length;
  if (env.GITHUB_OUTPUT) {
    appendFileSync(env.GITHUB_OUTPUT, [
      `skills=${runs.length}`, `failed=${failed}`, `max-severity=${worstOverall}`, `report=${reportFile}`,
      ...(sarifFile ? [`sarif=${sarifFile}`] : []),
    ].join('\n') + '\n');
  }
  for (const run of runs.filter((r) => r.error)) {
    process.stdout.write(`::error title=Cleat could not check ${escapeProperty(rel(run.dir))}::${escapeData(run.error)}\n`);
  }
  process.stdout.write(`Cleat checked ${runs.length} skill(s): ${failed} at or above ${threshold}, ${errored} could not run. Full report: ${reportFile}\n`);
  process.exitCode = errored ? 2 : failed ? 1 : 0;
}

main();
