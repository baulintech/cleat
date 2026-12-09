// Tests for SARIF output (lib/sarif.mjs, cleat scan --sarif, the Action's
// sarif input). Run with: node --test
//
// Cleat has no dependencies, so the output is checked against the parts of
// the SARIF 2.1.0 schema it uses: required properties, allowed property
// names (the schema forbids others), enums and minimums. The same files were
// also validated against the full published schema when this was written;
// see qa/sarif.md.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, cp, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', 'skills', 'cleat', 'scripts', 'cleat.mjs');
const RUNNER = join(here, '..', 'action', 'run.mjs');
const FIX = join(here, 'fixtures');

const ALLOWED = {
  log: ['$schema', 'version', 'runs', 'inlineExternalProperties', 'properties'],
  run: ['tool', 'invocations', 'conversion', 'language', 'versionControlProvenance', 'originalUriBaseIds', 'artifacts', 'logicalLocations', 'graphs', 'results', 'automationDetails', 'runAggregates', 'baselineGuid', 'redactionTokens', 'defaultEncoding', 'defaultSourceLanguage', 'newlineSequences', 'columnKind', 'externalPropertyFileReferences', 'threadFlowLocations', 'taxonomies', 'addresses', 'translations', 'policies', 'webRequests', 'webResponses', 'specialLocations', 'properties'],
  driver: ['name', 'guid', 'product', 'productSuite', 'shortDescription', 'fullDescription', 'fullName', 'version', 'semanticVersion', 'dottedQuadFileVersion', 'releaseDateUtc', 'downloadUri', 'informationUri', 'organization', 'globalMessageStrings', 'notifications', 'rules', 'taxa', 'locations', 'language', 'contents', 'isComprehensive', 'localizedDataSemanticVersion', 'minimumRequiredLocalizedDataSemanticVersion', 'associatedComponent', 'translationMetadata', 'supportedTaxonomies', 'properties'],
  rule: ['id', 'deprecatedIds', 'guid', 'deprecatedGuids', 'name', 'deprecatedNames', 'shortDescription', 'fullDescription', 'messageStrings', 'defaultConfiguration', 'helpUri', 'help', 'relationships', 'properties'],
  result: ['ruleId', 'ruleIndex', 'rule', 'kind', 'level', 'message', 'analysisTarget', 'locations', 'guid', 'correlationGuid', 'occurrenceCount', 'partialFingerprints', 'fingerprints', 'stacks', 'codeFlows', 'graphs', 'graphTraversals', 'relatedLocations', 'suppressions', 'baselineState', 'rank', 'attachments', 'hostedViewerUri', 'workItemUris', 'provenance', 'fixes', 'taxa', 'webRequest', 'webResponse', 'properties'],
};
const LEVELS = ['none', 'note', 'warning', 'error'];

function onlyAllowed(obj, kind) {
  for (const k of Object.keys(obj)) assert.ok(ALLOWED[kind].includes(k), `${kind} has a property SARIF does not allow: ${k}`);
}

// Checks a SARIF log the way GitHub code scanning reads it.
function checkSarif(log) {
  onlyAllowed(log, 'log');
  assert.equal(log.version, '2.1.0');
  assert.match(log.$schema, /sarif-2\.1\.0/);
  assert.equal(log.runs.length, 1);
  const run = log.runs[0];
  onlyAllowed(run, 'run');
  onlyAllowed(run.tool.driver, 'driver');
  assert.equal(run.tool.driver.name, 'Cleat');
  assert.match(run.tool.driver.version, /^\d+\.\d+\.\d+/);
  const rules = run.tool.driver.rules;
  assert.equal(new Set(rules.map((r) => r.id)).size, rules.length, 'rule ids are unique');
  for (const rule of rules) {
    onlyAllowed(rule, 'rule');
    assert.ok(rule.id && typeof rule.id === 'string');
    assert.ok(rule.shortDescription.text.length > 0, `rule ${rule.id} has a description`);
    assert.ok(LEVELS.includes(rule.defaultConfiguration.level));
    assert.match(rule.properties['security-severity'], /^\d+\.\d$/);
    assert.ok(rule.properties.tags.includes('security'));
  }
  for (const r of run.results) {
    onlyAllowed(r, 'result');
    assert.ok(LEVELS.includes(r.level), `level ${r.level}`);
    assert.ok(r.message.text.length > 0 && r.message.text.length <= 1000);
    assert.ok(Number.isInteger(r.ruleIndex) && r.ruleIndex >= 0);
    assert.equal(rules[r.ruleIndex].id, r.ruleId, 'ruleIndex points at the rule named by ruleId');
    for (const loc of r.locations ?? []) {
      const pl = loc.physicalLocation;
      assert.ok(!pl.artifactLocation.uri.startsWith('/'), 'uri is relative to the repository');
      assert.ok(!pl.artifactLocation.uri.includes('\\'), 'uri uses forward slashes');
      if (pl.region) assert.ok(Number.isInteger(pl.region.startLine) && pl.region.startLine >= 1);
    }
  }
  return run;
}

function cli(args, cwd) {
  return spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: 'utf8', env: { ...process.env, CLEAT_NO_BANNER: '1' } });
}

test('sarif: a risky skill gives schema-shaped results placed on the right file and line', async () => {
  const ws = await mkdtemp(join(tmpdir(), 'cleat-sarif-'));
  await cp(join(FIX, 'remote-loader-skill'), join(ws, 'skills', 'risky'), { recursive: true });
  const res = cli(['scan', 'skills/risky', '--offline', '--sarif', 'out.sarif'], ws);
  assert.equal(res.status, 1, res.stderr);
  const run = checkSarif(JSON.parse(await readFile(join(ws, 'out.sarif'), 'utf8')));
  const ids = new Set(run.results.map((r) => r.ruleId));
  for (const id of ['pipe-to-shell', 'paste-site', 'receives-secrets', 'hidden-unicode-text', 'unpinned']) assert.ok(ids.has(id), `has ${id}`);
  const pipe = run.results.find((r) => r.ruleId === 'pipe-to-shell');
  assert.equal(pipe.level, 'error');
  assert.equal(pipe.locations[0].physicalLocation.artifactLocation.uri, 'skills/risky/SKILL.md');
  assert.equal(pipe.locations[0].physicalLocation.region.startLine, 19);
  const secrets = run.results.find((r) => r.ruleId === 'receives-secrets');
  assert.equal(secrets.locations[0].physicalLocation.artifactLocation.uri, 'skills/risky/scripts/setup.sh');
  assert.ok(run.results.every((r) => r.partialFingerprints?.['cleatItem/v1']), 'every located result has a fingerprint');
  assert.ok(run.results.some((r) => r.level === 'error'));
});

test('sarif: the JSON report is unchanged, and SARIF agrees with it', async () => {
  const ws = await mkdtemp(join(tmpdir(), 'cleat-sarif-'));
  await cp(join(FIX, 'remote-loader-skill'), join(ws, 'risky'), { recursive: true });
  const strip = (s) => JSON.parse(s, (k, v) => (k === 'generatedAt' ? undefined : v));
  const plain = cli(['scan', 'risky', '--offline', '--json'], ws);
  const withSarif = cli(['scan', 'risky', '--offline', '--json', '--sarif', 'x.sarif'], ws);
  assert.deepEqual(strip(withSarif.stdout), strip(plain.stdout));
  assert.equal(withSarif.status, plain.status);
  const report = JSON.parse(plain.stdout);
  const run = checkSarif(JSON.parse(await readFile(join(ws, 'x.sarif'), 'utf8')));
  // Every finding at low or above is in the SARIF, under its own rule id.
  for (const f of report.findings.filter((x) => x.severity !== 'info')) {
    assert.ok(run.results.some((r) => r.ruleId === f.id && r.properties.severity === f.severity), `finding ${f.id}`);
  }
  assert.equal(run.results.filter((r) => r.properties.severity === 'critical').length,
    report.references.filter((r) => r.severity === 'critical').length + report.packages.filter((p) => p.severity === 'critical').length
      + report.findings.filter((f) => f.severity === 'critical').length);
});

test('sarif: a clean skill gives a valid log with only its low items', async () => {
  const ws = await mkdtemp(join(tmpdir(), 'cleat-sarif-'));
  await cp(join(FIX, 'benign-skill'), join(ws, 'ok'), { recursive: true });
  assert.equal(cli(['scan', 'ok', '--offline', '--sarif', 'ok.sarif'], ws).status, 0);
  const run = checkSarif(JSON.parse(await readFile(join(ws, 'ok.sarif'), 'utf8')));
  assert.ok(run.results.every((r) => r.level === 'note'));
});

test('sarif: only with scan', async () => {
  const res = cli(['verify', join(FIX, 'benign-skill'), '--offline', '--sarif', 'x.sarif'], here);
  assert.equal(res.status, 2);
  assert.match(res.stderr, /--sarif works with scan only/);
});

test('action: sarif input writes one file for every skill and names it in the outputs', async () => {
  const ws = await mkdtemp(join(tmpdir(), 'cleat-action-'));
  await mkdir(join(ws, '.claude', 'skills'), { recursive: true });
  for (const name of ['benign-skill', 'remote-loader-skill']) await cp(join(FIX, name), join(ws, '.claude', 'skills', name), { recursive: true });
  await writeFile(join(ws, 'output.txt'), '');
  await writeFile(join(ws, 'summary.md'), '');
  const env = {
    ...process.env, GITHUB_WORKSPACE: ws, GITHUB_STEP_SUMMARY: join(ws, 'summary.md'), GITHUB_OUTPUT: join(ws, 'output.txt'), RUNNER_TEMP: ws,
    CLEAT_PATH: '.claude/skills', CLEAT_OFFLINE: 'true', CLEAT_SARIF: 'true', CLEAT_ANNOTATE: 'false',
  };
  const res = spawnSync(process.execPath, [RUNNER], { cwd: ws, env, encoding: 'utf8' });
  assert.equal(res.status, 1, res.stdout + res.stderr);
  const output = await readFile(join(ws, 'output.txt'), 'utf8');
  const file = output.match(/^sarif=(.+)$/m)[1];
  const run = checkSarif(JSON.parse(await readFile(file, 'utf8')));
  const uris = new Set(run.results.map((r) => r.locations?.[0]?.physicalLocation.artifactLocation.uri));
  assert.ok(uris.has('.claude/skills/remote-loader-skill/SKILL.md'));
  assert.ok(uris.has('.claude/skills/benign-skill/SKILL.md'));

  const off = spawnSync(process.execPath, [RUNNER], { cwd: ws, env: { ...env, CLEAT_SARIF: 'false' }, encoding: 'utf8' });
  assert.equal(off.status, 1);
  assert.equal((await readFile(join(ws, 'output.txt'), 'utf8')).match(/^sarif=/gm).length, 1, 'no SARIF unless asked');
});
