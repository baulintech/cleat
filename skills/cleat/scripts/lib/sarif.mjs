// SARIF 2.1.0 view of Cleat's scan report, for GitHub code scanning and
// other tools that read SARIF. The JSON report stays the source of truth:
// this only reshapes it, and every rule description comes from the report's
// own "why" text so there is one source of wording. No dependencies.
import { relative, isAbsolute, join, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { rank, sha256, excerpt, VERSION } from './util.mjs';

export const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';

// A reference or package with no flag is reported by what the skill does
// with it. Plain mentions are below the cut-off, so they have no rule here.
const USAGE_RULES = {
  execute: 'The skill runs this content as code.',
  download: 'The skill downloads this content.',
  instruction: 'The agent is told to read and follow this page, which can change after review.',
};

// SARIF has three levels. GitHub ranks security results by a number on the
// rule (security-severity), so Cleat's five severities map onto both.
const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
const SECURITY_SEVERITY = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '0.0' };

// Pick the flag that best names a reference or package: the most severe,
// first in the report's order when tied.
function topFlag(flags = []) {
  return flags.reduce((best, f) => (!best || rank(f.severity) > rank(best.severity) ? f : best), null);
}

function uriFor(baseDir, skillDir, file) {
  const abs = join(skillDir, file);
  const rel = relative(baseDir, abs);
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) return pathToFileURL(abs).href;
  return rel.split(sep).map(encodeURIComponent).join('/');
}

// One item per thing Cleat reports on, before it becomes a SARIF result.
function itemsOf(report) {
  const items = [];
  for (const ref of report.references ?? []) {
    const flag = topFlag(ref.flags);
    const ruleId = flag?.id ?? (USAGE_RULES[ref.usage] ? ref.usage : null);
    if (!ruleId) continue;
    const reasons = [...(ref.flags ?? []).map((f) => f.why), USAGE_RULES[ref.usage]].filter(Boolean);
    items.push({
      ruleId, ruleWhy: flag?.why ?? USAGE_RULES[ref.usage], severity: ref.severity, key: ref.id,
      text: `${ref.usage} ${excerpt(ref.url, 300)}: ${reasons.join(' ')}`, at: ref.occurrences?.[0],
    });
  }
  for (const p of report.packages ?? []) {
    const flag = topFlag(p.flags);
    const ruleId = flag?.id ?? 'package';
    const why = flag?.why ?? 'A package is installed or run by the skill.';
    const reasons = (p.flags ?? []).map((f) => f.why).join(' ') || why;
    items.push({
      ruleId, ruleWhy: why, severity: p.severity, key: p.id,
      text: `package ${excerpt(`${p.ecosystem}:${p.name}`, 200)}: ${reasons}`, at: p.occurrences?.[0],
    });
  }
  for (const f of report.findings ?? []) {
    items.push({
      ruleId: f.id, ruleWhy: f.why, severity: f.severity, key: `${f.id}:${f.file}:${f.excerpt ?? ''}`,
      text: f.excerpt ? `${f.why} Found: ${excerpt(f.excerpt)}` : f.why, at: { file: f.file, line: f.line },
    });
  }
  return items;
}

// entries: [{ dir, report }], one per skill scanned. File locations are
// written relative to baseDir (the repository root in CI), so code scanning
// can place them on the right file. minSeverity drops the quieter results.
export function toSarif(entries, { baseDir = process.cwd(), minSeverity = 'low' } = {}) {
  const rules = new Map();
  const results = [];
  for (const { dir, report } of entries) {
    for (const it of itemsOf(report)) {
      if (rank(it.severity) < rank(minSeverity)) continue;
      const rule = rules.get(it.ruleId);
      if (!rule) {
        rules.set(it.ruleId, { why: it.ruleWhy, severity: it.severity });
      } else if (rank(it.severity) > rank(rule.severity)) {
        rule.severity = it.severity;
      }
      const result = {
        ruleId: it.ruleId,
        level: LEVEL[it.severity] ?? 'note',
        message: { text: `${report.skill?.name ? `[${excerpt(report.skill.name, 80)}] ` : ''}${it.text}`.slice(0, 1000) },
        properties: { severity: it.severity },
      };
      const file = it.at?.file;
      if (file) {
        const physicalLocation = { artifactLocation: { uri: uriFor(baseDir, dir, file) } };
        if (Number.isInteger(it.at.line) && it.at.line > 0) physicalLocation.region = { startLine: it.at.line };
        result.locations = [{ physicalLocation }];
        // Stable across edits that only move lines, so code scanning keeps
        // tracking (and remembering dismissals of) the same result.
        result.partialFingerprints = { 'cleatItem/v1': sha256(`${it.ruleId}\n${relative(baseDir, join(dir, file))}\n${it.key}`).slice(0, 32) };
      }
      results.push(result);
    }
  }
  const ids = [...rules.keys()].sort();
  const index = new Map(ids.map((id, i) => [id, i]));
  for (const r of results) r.ruleIndex = index.get(r.ruleId);
  results.sort((a, b) => rank(b.properties.severity) - rank(a.properties.severity));
  return {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [{
      tool: {
        driver: {
          name: 'Cleat',
          version: VERSION,
          semanticVersion: VERSION,
          informationUri: 'https://github.com/baulintech/cleat',
          rules: ids.map((id) => {
            const { why, severity } = rules.get(id);
            return {
              id,
              name: id,
              shortDescription: { text: excerpt(why, 200) },
              fullDescription: { text: why },
              defaultConfiguration: { level: LEVEL[severity] ?? 'note' },
              properties: { tags: ['security'], 'security-severity': SECURITY_SEVERITY[severity] ?? '0.0' },
            };
          }),
        },
      },
      results,
    }],
  };
}
