#!/usr/bin/env node
// Scores this checkout of Cleat on MalSkillBench, offline. Nothing in the
// benchmark is run: Cleat only reads each skill's files.
//
//   git clone https://github.com/lxyeternal/MalSkillBench
//   node qa/benchmarks/run-malskillbench.mjs path/to/MalSkillBench/Dataset/Skills [--cleat path/to/skills/cleat]
//
// Groups come from the benchmark's own malware/_source_inventory.txt:
// WILD = real-world, GENERATED CI or MIXED = code attacks, GENERATED PI =
// prompt-only. Detected = high-risk; flagged = review or high-risk.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const args = process.argv.slice(2);
const dataDir = args[0];
if (!dataDir) {
  process.stderr.write('Usage: node qa/benchmarks/run-malskillbench.mjs <MalSkillBench/Dataset/Skills> [--cleat <skills/cleat>]\n');
  process.exit(2);
}
const ci = args.indexOf('--cleat');
const cleatDir = ci > 0 ? resolve(args[ci + 1]) : join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'skills', 'cleat');
const lib = (f) => import(pathToFileURL(join(cleatDir, 'scripts', 'lib', f)).href);
const { scanSkill } = await lib('scan.mjs');
const { VERSION } = await lib('util.mjs');

const groupOf = new Map();
for (const line of readFileSync(join(dataDir, 'malware', '_source_inventory.txt'), 'utf8').split('\n')) {
  const m = line.match(/^(GENERATED|WILD|TEST)\s+(\S.*?)\s+<-\s+(\S+)/);
  if (!m) continue;
  const [, kind, name, src] = m;
  const vector = src.split('/')[1];
  groupOf.set(name, kind === 'WILD' ? 'real' : kind === 'TEST' ? 'test' : vector === 'PI' ? 'prompt' : 'code');
}

const tally = new Map();
const add = (key, verdict) => {
  const t = tally.get(key) ?? { n: 0, high: 0, flagged: 0 };
  t.n++;
  if (verdict === 'high-risk') t.high++;
  if (verdict === 'high-risk' || verdict === 'review') t.flagged++;
  tally.set(key, t);
};
for (const set of ['malware', 'benign']) {
  for (const name of readdirSync(join(dataDir, set)).sort()) {
    const dir = join(dataDir, set, name);
    if (!statSync(dir).isDirectory()) continue;
    const { report } = await scanSkill(dir, { offline: true, registry: false, maxFetch: 500, maxMentions: 40, timeoutMs: 1000 });
    const v = report.summary.verdict;
    if (set === 'benign') { add('legit', v); continue; }
    add('all', v);
    add(groupOf.get(name) ?? 'unlisted', v);
    if (/__PI_B1[0-5]$/.test(name)) add('pi-b10-b15', v);
  }
}

const pct = (a, n) => `${((100 * a) / n).toFixed(1)}% (${a.toLocaleString("en-GB")})`;
const rows = [
  ['real', 'Real-world malicious skills'],
  ['code', 'Generated code attacks (CI, MIXED)'],
  ['prompt', 'Generated prompt-only attacks (PI)'],
  ['all', 'All malicious skills'],
  ['legit', 'Popular legitimate skills (false alarms)'],
  ['pi-b10-b15', 'Prompt-only samples labelled B10 to B15'],
  ['test', 'Test-collected'],
  ['unlisted', 'Not in the inventory'],
];
console.log(`Cleat ${VERSION}, offline\n`);
console.log('| Group | Skills | High-risk | Review or high-risk |\n|---|---|---|---|');
for (const [key, label] of rows) {
  const t = tally.get(key);
  if (t) console.log(`| ${label} | ${t.n.toLocaleString('en-GB')} | ${pct(t.high, t.n)} | ${pct(t.flagged, t.n)} |`);
}
