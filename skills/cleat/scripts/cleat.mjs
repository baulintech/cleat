#!/usr/bin/env node
// Cleat: see what a skill reaches outside itself, and notice when it moves.
// Zero dependencies. Needs Node 18 or newer.
import { resolve, dirname, join, basename } from 'node:path';
import { stat, readdir, realpath, writeFile } from 'node:fs/promises';
import { scanSkill } from './lib/scan.mjs';
import { writeLock, readLock, compare } from './lib/lock.mjs';
import { renderScan, renderVerify } from './lib/report.mjs';
import { toSarif } from './lib/sarif.mjs';
import { SEVERITIES, rank, VERSION } from './lib/util.mjs';
import { shouldShowBanner, renderBanner } from './lib/banner.mjs';
import { recogniseCleat } from './lib/self.mjs';
import { aiSettings, aiReview, applyAiReview, DEFAULT_MODEL } from './ai-review.mjs';

const HELP = `cleat ${VERSION}

Usage:
  node cleat.mjs scan   <skill-folder>   List and check everything the skill reaches outside itself
  node cleat.mjs lock   <skill-folder>   Scan, then record what was found in a lockfile
  node cleat.mjs verify <skill-folder>   Scan again and report what changed since the lock
                                        (with --offline: the skill's own files and references only)

Options:
  --json             Print the full result as JSON instead of text
  --sarif FILE       scan only: also write the findings as SARIF 2.1.0 to FILE, for
                     GitHub code scanning (file paths are relative to this folder)
  --ai               scan only: also send the skill's text files to an AI model for
                     a second opinion, with your own API key. It can add a
                     warning, never remove one. Set the key in CLEAT_AI_KEY (or
                     ANTHROPIC_API_KEY for the default service). Without a key
                     the scan still runs and says the AI check did not
  --ai-model NAME    Model to use (default: ${DEFAULT_MODEL} at api.anthropic.com)
  --ai-url URL       Use another service that speaks the OpenAI chat format, or a
                     model on this computer, for example http://localhost:11434/v1
  --offline          Do not fetch anything (inventory and local checks only)
  --mcp              Also read the tool list of each MCP server the skill tells
                     the agent to add, and fingerprint it (no tool is called)
  --check-owners     Also check that each GitHub user or organisation the skill
                     links to still exists. A missing one may be claimable by
                     anyone. Needs the network, so not with --offline
  --no-registry      Do not look up npm or PyPI package names on the public
                     registries. Without it, each package name the skill installs
                     is sent to registry.npmjs.org or pypi.org
  --strict           verify only: exit 1 if any locked link the agent acts on, or
                     any locked package, could not be compared this time (fetch
                     failed to run, over a limit, or registry lookup failed)
  --state-dir DIR    Where lockfiles and snapshots live (default: the nearest
                     .cleat folder above the skill, otherwise ./.cleat)
  --no-snapshots     Lock without saving copies of remote text (no line-level diff later)
  --max-fetch N      Safety limit on links fetched in one run (default 500). Every link
                     the agent acts on is fetched, riskiest first, up to this limit
  --max-mentions N   Most plain mentions to fetch (default 40)
  --allow-partial    Let lock save a baseline even when the safety limit left links
                     the agent acts on unfetched (they will not be checked by verify)
  --timeout MS       Time limit per link in milliseconds (default 15000)
  --fail-on LEVEL    Exit 1 at or above this severity: ${SEVERITIES.join(', ')}
                     (default: high for scan, medium for verify)
  --version          Print the version and exit

The banner appears only in an interactive terminal. Set CLEAT_NO_BANNER=1 to hide it.

Exit codes: 0 nothing at or above the threshold, 1 something was, 2 the command could not run.

Cleat only reads. It never runs the skill it is checking and never executes
anything it downloads. What leaves your machine: requests to the links the
skill contains, a registry lookup for each npm or PyPI package name (unless
--no-registry), MCP tool-list requests with --mcp, and one github.com request
per linked owner with --check-owners. The skill's files are sent only with
--ai, to the AI service you chose. --offline sends nothing.
`;

function parseArgs(argv) {
  const args = { _: [] };
  const takesValue = new Set(['--state-dir', '--max-fetch', '--max-mentions', '--timeout', '--fail-on', '--sarif', '--ai-model', '--ai-url']);
  const flags = new Set(['--json', '--ai', '--offline', '--mcp', '--check-owners', '--no-snapshots', '--no-registry', '--strict', '--allow-partial', '--help', '--version']);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (takesValue.has(a)) {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      args[a.slice(2)] = argv[++i];
    } else if (flags.has(a)) {
      args[a.slice(2)] = true;
    } else if (a === '-h') {
      args.help = true;
    } else if (a.startsWith('-')) {
      const name = a.split('=')[0];
      if (takesValue.has(name)) throw new Error(`Write ${name} and its value as two words, for example: ${name} 100`);
      throw new Error(`Unknown option "${a}". Run with --help to see the options.`);
    } else {
      args._.push(a);
    }
  }
  return args;
}

function positiveInt(value, name, fallback) {
  if (value === undefined) return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n <= 0) throw new Error(`--${name} must be a positive whole number`);
  return n;
}

// One spelling for every path. Folders above the last part are resolved
// through symlinks, so /var and /private/var on macOS (or a symlinked home
// folder) give the same lock. The last part is kept as written, because skill
// installers often make the skill folder itself a symlink and locks are named
// after the folder the user pointed at.
async function canonical(p) {
  const abs = resolve(p);
  const parent = dirname(abs);
  if (parent === abs) return abs;
  const real = await realpath(parent).catch(() => null);
  return join(real ?? (await canonical(parent)), basename(abs));
}

const isDir = async (p) => (await stat(p).catch(() => null))?.isDirectory() ?? false;

// Without --state-dir: the nearest .cleat folder above the skill, so lock and
// verify agree wherever they are run from. Only if there is none, ./.cleat
// (created by lock if needed). The skill's location decides, not the current
// folder, so a stray .cleat elsewhere cannot hide the project's lock.
async function findStateDir(skillDir) {
  for (let d = skillDir; ; d = dirname(d)) {
    const candidate = join(d, '.cleat');
    if (await isDir(candidate)) return candidate;
    if (dirname(d) === d) break;
  }
  return canonical('.cleat');
}

const isSkillFile = (name) => /^skill\.md$/i.test(name);

// A folder without SKILL.md is not a skill. Scanning it would report "no red
// flags", which reads as a clean result, so refuse and say what to point at.
async function requireSkillFile(dir, target) {
  const entries = await readdir(dir, { withFileTypes: true });
  if (entries.some((e) => e.isFile() && isSkillFile(e.name))) return;
  const skills = [];
  for (const e of entries.filter((x) => x.isDirectory())) {
    const inner = await readdir(join(dir, e.name)).catch(() => []);
    if (inner.some(isSkillFile)) skills.push(e.name);
  }
  if (skills.length) {
    const shown = skills.slice(0, 5).map((n) => join(target, n)).join(', ');
    throw new Error(`"${target}" has no SKILL.md of its own, but ${skills.length} folder(s) inside it do: ${shown}${skills.length > 5 ? ', ...' : ''}. Run Cleat on each skill folder.`);
  }
  throw new Error(`No SKILL.md in "${target}", so this does not look like a skill. Point Cleat at the folder that contains SKILL.md.`);
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const [command, target] = args._;
  if (args.version) {
    process.stdout.write(`cleat ${VERSION}\n`);
    return 0;
  }
  if (shouldShowBanner({ json: Boolean(args.json) })) process.stderr.write(renderBanner(VERSION));
  if (args.help || !command) {
    process.stdout.write(HELP);
    return command || args.help ? 0 : 2;
  }
  if (!['scan', 'lock', 'verify'].includes(command)) throw new Error(`Unknown command "${command}". Use scan, lock or verify.`);
  if (args.sarif !== undefined && command !== 'scan') throw new Error('--sarif works with scan only.');
  if (!target) throw new Error(`Give the skill folder to ${command}, for example: node cleat.mjs ${command} ./skills/my-skill`);
  const dir = await canonical(target);
  const info = await stat(dir).catch(() => null);
  if (!info?.isDirectory()) throw new Error(`"${target}" is not a folder. Point Cleat at the folder that contains SKILL.md.`);
  await requireSkillFile(dir, target);
  if (args['fail-on'] !== undefined && !SEVERITIES.includes(args['fail-on'])) {
    throw new Error(`--fail-on must be one of: ${SEVERITIES.join(', ')}`);
  }

  if (args['check-owners'] && args.offline) throw new Error('--check-owners needs the network, so it cannot be used with --offline.');
  if (args.strict && command !== 'verify') throw new Error('--strict only applies to verify.');
  if (args.strict && args.offline) throw new Error('--strict checks that remote content was compared, so it cannot be used with --offline.');

  if (args.ai && command !== 'scan') throw new Error('--ai works with scan only.');
  if (args.ai && args.offline) throw new Error("--ai sends the skill's text to an AI service, so it cannot be used with --offline.");
  if (!args.ai && (args['ai-model'] !== undefined || args['ai-url'] !== undefined)) throw new Error('--ai-model and --ai-url only apply with --ai.');
  const ai = args.ai ? aiSettings({ url: args['ai-url'], model: args['ai-model'] }) : null;

  const stateDir = args['state-dir'] ? await canonical(args['state-dir']) : await findStateDir(dir);
  const { report, snapshots } = await scanSkill(dir, {
    offline: Boolean(args.offline),
    mcp: Boolean(args.mcp),
    checkOwners: Boolean(args['check-owners']),
    registry: !args['no-registry'],
    maxFetch: positiveInt(args['max-fetch'], 'max-fetch', 500),
    maxMentions: positiveInt(args['max-mentions'], 'max-mentions', 40),
    timeoutMs: positiveInt(args.timeout, 'timeout', 15000),
  });

  if (command === 'scan') {
    // An unmodified copy of Cleat matches its own rules. Its findings are
    // still listed, but it does not fail the run. Recognised by content only.
    const self = await recogniseCleat(dir);
    if (self) report.self = { cleat: self.version, match: self.match };
    if (ai) applyAiReview(report, self ? { status: 'not-run', why: 'this is Cleat itself, unmodified' } : await aiReview(dir, ai));
    if (args.sarif) {
      const sarif = toSarif([{ dir, report }], { baseDir: await canonical('.') });
      await writeFile(resolve(args.sarif), JSON.stringify(sarif, null, 2) + '\n');
    }
    process.stdout.write(args.json ? JSON.stringify(report, null, 2) + '\n' : renderScan(report));
    if (self) return 0;
    return rank(report.summary.maxSeverity) >= rank(args['fail-on'] || 'high') ? 1 : 0;
  }

  if (command === 'lock') {
    if (report.summary.offline) throw new Error('Cannot lock in offline mode: there would be no remote fingerprints to compare against later.');
    const partial = report.summary.skippedByLimit.actedOn;
    if (partial && !args['allow-partial']) {
      throw new Error(`Not locked: ${partial} link(s) the agent acts on were not fetched because this skill is over the ${positiveInt(args['max-fetch'], 'max-fetch', 500)}-fetch safety limit, so the baseline would be incomplete. Raise the limit with --max-fetch, or pass --allow-partial to lock anyway (those links will not be checked by verify).`);
    }
    const cov = report.summary.coverage;
    const unlooked = cov.packagesNotLookedUp + cov.packagesLookupFailed;
    const written = await writeLock(stateDir, report, snapshots, { saveSnapshots: !args['no-snapshots'] });
    if (args.json) {
      process.stdout.write(JSON.stringify({ lockfile: written.file, snapshots: written.snapshots, sameNameElsewhere: written.sameNameElsewhere, partial, packagesNotLookedUp: unlooked, report }, null, 2) + '\n');
    } else {
      process.stdout.write(renderScan(report, { minSeverity: 'medium' }));
      process.stdout.write(`\nLocked ${report.references.length} link(s) and ${report.packages.length} package(s) in ${written.file}\n`);
      if (written.sameNameElsewhere.length) {
        process.stdout.write(`Note: another skill called "${report.skill.name}" is also locked, from ${written.sameNameElsewhere.join(', ')}. Each folder keeps its own lock, so check you meant this one.\n`);
      }
      if (partial) {
        process.stdout.write(`Warning: partial lock. ${partial} link(s) the agent acts on were not fetched and will not be checked by verify.\n`);
      }
      if (unlooked) {
        process.stdout.write(`Warning: ${unlooked} npm or PyPI package(s) were not looked up on the registry (${cov.packagesLookupFailed} failed, ${cov.packagesNotLookedUp} skipped), so verify cannot tell if they change. verify --strict will fail until they are locked with a lookup.\n`);
      }
      if (report.summary.verdict === 'high-risk') {
        process.stdout.write('Note: a lock records what was there when you looked. It does not make a risky skill safe.\n');
      }
    }
    return 0;
  }

  const { lock, elsewhere } = await readLock(stateDir, report);
  if (!lock) {
    const hint = elsewhere.length
      ? ` A skill with the same name is locked from ${elsewhere.join(', ')}. If this skill moved or is a different skill using that name, review it and run "lock" for this folder.`
      : ' Run "lock" first.';
    throw new Error(`No lockfile for "${report.skill.name}" in this folder, under ${stateDir}.${hint}`);
  }
  // Offline verify compares the skill's own files and what it references,
  // without fetching anything. It is fast enough to run each time an agent
  // loads skills (see docs/load-time-checks.md); remote content is not checked.
  const result = await compare(lock, report, snapshots, stateDir);
  if (report.summary.offline) { result.offline = true; result.unchecked = 0; }
  // --strict: incomplete coverage is a failure, not a footnote.
  result.strict = Boolean(args.strict);
  result.strictFailed = result.strict && result.unchecked > 0;
  if (args.json) {
    process.stdout.write(JSON.stringify({ lockedAt: lock.lockedAt, checkedAt: report.generatedAt, ...result, summary: report.summary }, null, 2) + '\n');
  } else {
    process.stdout.write(renderVerify(report, result, lock));
  }
  if (result.strictFailed) return 1;
  return rank(result.maxSeverity) >= rank(args['fail-on'] || 'medium') && result.changes.length ? 1 : 0;
}

main().then(
  (code) => { process.exitCode = code; },
  (err) => {
    process.stderr.write(`cleat: ${err.message}\n`);
    process.exitCode = 2;
  },
);
