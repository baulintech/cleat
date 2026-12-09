// Lockfile: a record of what a skill pointed to, and what was there, on the
// day it was reviewed. `compare` reports what has moved since.
import { mkdir, readFile, writeFile, readdir } from 'node:fs/promises';
import { join, relative, resolve, dirname, sep } from 'node:path';
import { maxSeverity, rank, sha256, excerpt } from './util.mjs';

const SNAPSHOT_CAP = 256 * 1024;
const snapshotName = (id) => `${sha256(id).slice(0, 16)}.txt`;

// A lock belongs to one skill folder, not just one skill name. Two skills can
// share a name (or names that clean up to the same thing), and a hostile skill
// can copy a trusted skill's name on purpose. The folder is recorded relative
// to the project (the folder that holds the state directory), so the same
// lock works on another machine or in CI.
export function skillFolder(stateDir, skillDir) {
  const rel = relative(dirname(resolve(stateDir)), resolve(skillDir)).split(sep).join('/');
  return rel || '.';
}
const lockKey = (stateDir, report) =>
  `${report.skill.name}-${sha256(skillFolder(stateDir, report.skill.dir)).slice(0, 8)}`;
const lockPath = (stateDir, key) => join(stateDir, `${key}.lock.json`);
const snapshotDir = (stateDir, key) => join(stateDir, 'snapshots', key);

// Other locks for a skill with this name but from a different folder.
async function sameNameElsewhere(stateDir, report) {
  const folder = skillFolder(stateDir, report.skill.dir);
  let entries = [];
  try { entries = await readdir(stateDir); } catch { return []; }
  const out = [];
  for (const f of entries.filter((e) => e.startsWith(`${report.skill.name}-`) && e.endsWith('.lock.json'))) {
    try {
      const lock = JSON.parse(await readFile(join(stateDir, f), 'utf8'));
      if (lock.skill?.name === report.skill.name && lock.skill?.folder !== folder) out.push(lock.skill.folder);
    } catch { /* not a lock this version reads */ }
  }
  return out;
}

export function buildLock(report, stateDir) {
  return {
    cleat: 1,
    tool: report.tool,
    lockedAt: report.generatedAt,
    skill: {
      name: report.skill.name,
      folder: skillFolder(stateDir, report.skill.dir),
      treeSha256: report.skill.treeSha256,
      files: Object.fromEntries(report.skill.files.map((f) => [f.path, f.sha256])),
    },
    references: [
      ...report.references.map((r) => ({
        id: r.id,
        kind: 'url',
        url: r.url,
        usage: r.usage,
        severity: r.severity,
        immutable: r.immutable,
        ...(r.mcp ? { mcp: r.mcpTools ?? { skipped: 'not checked' } } : {}),
        fetch: r.fetch.skipped
          ? { skipped: r.fetch.skipped }
          : {
              ok: r.fetch.ok, status: r.fetch.status, finalUrl: r.fetch.finalUrl,
              contentType: r.fetch.contentType, bytes: r.fetch.bytes, truncated: r.fetch.truncated,
              sha256: r.fetch.sha256, normSha256: r.fetch.normSha256, error: r.fetch.error,
              flags: r.fetch.flags.map((f) => f.id).sort(), onwardHosts: r.fetch.onwardHosts,
            },
      })),
      ...report.packages.map((p) => ({
        id: p.id,
        kind: 'package',
        ecosystem: p.ecosystem,
        name: p.name,
        specs: p.specs,
        pinned: p.pinned,
        exec: p.exec,
        severity: p.severity,
        registry: p.registry,
      })),
    ],
  };
}

export async function writeLock(stateDir, report, snapshots, { saveSnapshots = true } = {}) {
  const key = lockKey(stateDir, report);
  await mkdir(stateDir, { recursive: true });
  const file = lockPath(stateDir, key);
  const others = await sameNameElsewhere(stateDir, report);
  await writeFile(file, JSON.stringify(buildLock(report, stateDir), null, 2) + '\n');
  let saved = 0;
  if (saveSnapshots && snapshots.size) {
    const dir = snapshotDir(stateDir, key);
    await mkdir(dir, { recursive: true });
    for (const [id, text] of snapshots) {
      await writeFile(join(dir, snapshotName(id)), text.slice(0, SNAPSHOT_CAP));
      saved++;
    }
  }
  return { file, snapshots: saved, sameNameElsewhere: others };
}

// Returns the lock for this skill folder, or null with `elsewhere` listing
// folders that hold a lock for a skill of the same name.
export async function readLock(stateDir, report) {
  const file = lockPath(stateDir, lockKey(stateDir, report));
  let raw;
  try {
    raw = await readFile(file, 'utf8');
  } catch {
    return { lock: null, elsewhere: await sameNameElsewhere(stateDir, report) };
  }
  const lock = JSON.parse(raw);
  if (lock.cleat !== 1 || !Array.isArray(lock.references)) throw new Error(`${file} is not a Cleat lockfile this version understands.`);
  const folder = skillFolder(stateDir, report.skill.dir);
  if (lock.skill?.name !== report.skill.name || lock.skill?.folder !== folder) {
    throw new Error(`${file} was written for "${lock.skill?.name}" in ${lock.skill?.folder}, not "${report.skill.name}" in ${folder}. Refusing to compare.`);
  }
  return { lock, elsewhere: [] };
}

async function diffAgainstSnapshot(stateDir, key, id, current) {
  let previous;
  try {
    previous = await readFile(join(snapshotDir(stateDir, key), snapshotName(id)), 'utf8');
  } catch {
    return null;
  }
  const before = new Set(previous.split('\n'));
  const now = current.slice(0, SNAPSHOT_CAP).split('\n');
  const after = new Set(now);
  const added = now.filter((line) => !before.has(line));
  const removed = [...before].filter((line) => !after.has(line));
  return {
    added: added.length,
    removed: removed.length,
    addedSample: added.slice(0, 8).map((l) => excerpt(l, 200)),
    removedSample: removed.slice(0, 8).map((l) => excerpt(l, 200)),
    // Kept out of the report; used only to label the change.
    _lines: { added: added.slice(0, DRIFT_LINE_CAP), removed: removed.slice(0, DRIFT_LINE_CAP), capped: added.length > DRIFT_LINE_CAP || removed.length > DRIFT_LINE_CAP },
  };
}

// ---------------------------------------------------------------- drift labels
//
// A label says what kind of change this looks like, to make review quicker.
// It never lowers the severity and never hides a change: a page that only
// moved a date is still reported, just marked as such. When unsure, the
// label is "unclassified".

const DRIFT_LINE_CAP = 400;
const MONTHS = /\b(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\b/g;
const MONTH_ONE = new RegExp(MONTHS.source);
const DAYS = /\b(?:mon|tue|wed|thu|fri|sat|sun)(?:day|sday|nesday|rsday|urday)?\b/g;
const AGO = /\b(?:\d+|an?|one)\s+(?:second|minute|hour|day|week|month|year)s?\s+ago\b/g;
// Lines that run or install something. Checked on both sides of the change.
const COMMAND = /(?:^|[\s`$(;|&])(?:curl|wget|bash|sh|zsh|python3?|node|npx|npm|pnpm|yarn|pip3?|uv|go|cargo|brew|apt(?:-get)?|chmod|sudo|eval|iex|powershell|pwsh|invoke-expression|irm|iwr)\b|\|\s*(?:ba|z)?sh\b|^#!/;

// Red flags that mean something now runs.
const RUN_FLAGS = new Set(['pipe-to-shell', 'download-into-shell', 'decode-and-run', 'powershell-download-run', 'reverse-shell', 'persistence']);

const metaMask = (line) => line.toLowerCase().replace(AGO, 'T').replace(MONTHS, 'M').replace(DAYS, 'D').replace(/\d+/g, '#');
const cosmeticMask = (line) => line.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, '');

function sameMultiset(a, b) {
  if (a.length !== b.length) return false;
  const count = new Map();
  for (const x of a) count.set(x, (count.get(x) || 0) + 1);
  for (const x of b) {
    const n = count.get(x);
    if (!n) return false;
    count.set(x, n - 1);
  }
  return true;
}

export const DRIFT_LABELS = {
  executable: 'Executable content change: something the agent runs or installs is different.',
  instruction: 'Wording change: the text the agent reads now says something different.',
  metadata: 'Looks like a date, counter or version number only. Check it, then re-lock.',
  cosmetic: 'Looks cosmetic: only case or punctuation changed. Check it, then re-lock.',
  unclassified: 'Unclassified change: Cleat could not tell what kind of change this is. Review it.',
};

// Exported for tests.
export function classifyDrift({ usage, newFlags = [], newHosts = [], diff }) {
  const lines = diff?._lines;
  const changed = lines ? [...lines.added, ...lines.removed] : [];
  if (usage === 'execute' || newFlags.some((f) => RUN_FLAGS.has(f.id)) || changed.some((l) => COMMAND.test(l))) return 'executable';
  // Any other new red flag or new onward link is a change in meaning, whatever the diff looks like.
  if (newFlags.length || newHosts.length) return usage === 'download' ? 'executable' : 'instruction';
  if (!lines || lines.capped) return 'unclassified';
  if (!lines.added.length && !lines.removed.length) return 'unclassified'; // reordered or repeated lines
  if (lines.added.length && changed.every((l) => /\d/.test(l) || MONTH_ONE.test(l.toLowerCase()))
      && sameMultiset(lines.added.map(metaMask), lines.removed.map(metaMask))) return 'metadata';
  if (sameMultiset(lines.added.map(cosmeticMask), lines.removed.map(cosmeticMask))) return 'cosmetic';
  return usage === 'download' ? 'executable' : 'instruction';
}

const BY_USAGE = { execute: 'high', download: 'high', instruction: 'medium', mention: 'low' };

// An MCP server's tool list: what the agent is offered, and how each tool is
// described to it. A new or reworded tool is how a server changes what the
// agent does without the skill changing, so either counts as high.
async function compareMcp(id, was, now, push, diffFn) {
  const checked = (x) => x && !x.skipped;
  if (!checked(now)) {
    if (was?.ok) push(id, 'mcp-not-checked', 'info', 'This MCP server\'s tool list is in the lock but was not checked this time. Run verify with --mcp.');
    return;
  }
  if (!checked(was)) {
    if (now.ok) push(id, 'mcp-not-locked', 'info', `This MCP server offers ${now.count} tool(s) that the lock does not record. Re-lock with --mcp to track them.`);
    return;
  }
  if (was.ok && !now.ok) { push(id, 'mcp-unreachable', 'medium', `Its tool list was readable when locked, now fails (${excerpt(now.error || 'no response', 80)}).`); return; }
  if (!was.ok && now.ok) { push(id, 'mcp-appeared', 'medium', `Its tool list was not readable when locked and now offers ${now.count} tool(s). They have not been reviewed.`); return; }
  if (!was.ok || was.fingerprint === now.fingerprint) return;
  const before = was.toolHashes || {};
  const after = now.toolHashes || {};
  const added = Object.keys(after).filter((n) => !(n in before));
  const removed = Object.keys(before).filter((n) => !(n in after));
  const changed = Object.keys(after).filter((n) => n in before && before[n] !== after[n]);
  const parts = ['The tools this MCP server offers have changed since the skill was locked.'];
  if (added.length) parts.push(`Added: ${added.slice(0, 10).join(', ')}.`);
  if (changed.length) parts.push(`Description or inputs changed: ${changed.slice(0, 10).join(', ')}.`);
  if (removed.length) parts.push(`Removed: ${removed.slice(0, 10).join(', ')}.`);
  const diff = await diffFn();
  if (diff) delete diff._lines;
  push(id, 'mcp-tools-changed', added.length || changed.length ? 'high' : 'medium', parts.join(' '), { tools: { added, changed, removed }, diff });
}

// Returns { changes: [{ id, type, severity, what, detail? }], maxSeverity }.
export async function compare(lock, report, snapshots, stateDir) {
  const changes = [];
  const push = (id, type, severity, what, detail) => changes.push({ id, type, severity, what, ...(detail ? { detail } : {}) });
  const key = lockKey(stateDir, report);

  // The skill's own files
  const before = lock.skill.files;
  const after = Object.fromEntries(report.skill.files.map((f) => [f.path, f.sha256]));
  const edited = Object.keys(after).filter((p) => p in before && before[p] !== after[p]);
  const created = Object.keys(after).filter((p) => !(p in before));
  const deleted = Object.keys(before).filter((p) => !(p in after));
  if (edited.length || created.length || deleted.length) {
    push('skill', 'skill-files-changed', 'medium',
      `The skill's own files changed since it was locked (${edited.length} edited, ${created.length} added, ${deleted.length} removed). Review the skill again, then re-lock.`,
      { edited, added: created, removed: deleted });
  }

  const locked = new Map(lock.references.map((r) => [r.id, r]));
  const current = new Map([...report.references, ...report.packages].map((r) => [r.id, r]));

  for (const [id, ref] of current) {
    if (locked.has(id)) continue;
    const severity = maxSeverity(ref.severity, ref.usage === 'mention' ? 'low' : 'medium');
    push(id, 'new-reference', severity, `New ${ref.kind === 'package' ? 'package' : 'link'} that was not there when the skill was locked (${ref.usage}).`);
  }
  for (const id of locked.keys()) {
    if (!current.has(id)) push(id, 'reference-removed', 'info', 'No longer referenced by the skill.');
  }

  for (const [id, old] of locked) {
    const ref = current.get(id);
    if (!ref) continue;

    if (old.kind === 'package') {
      const was = old.registry;
      const now = ref.registry;
      if (!was || !now || was.error || now.error) continue;
      if (was.found && now.found === false) {
        push(id, 'package-disappeared', 'high', 'This package existed when locked and is now gone from the registry. Whoever re-registers the name controls it.');
      } else if (was.found === false && now.found) {
        push(id, 'package-appeared', 'high', `This package did not exist when locked and now does (version ${excerpt(now.latest, 40)}). Someone has registered the name.`);
      } else if (was.found && now.found && old.pinned === false && was.latest !== now.latest) {
        push(id, 'package-updated', ref.exec ? 'medium' : 'low',
          `Unpinned package moved from ${excerpt(was.latest, 40)} to ${excerpt(now.latest, 40)}. The skill will now install the new version.`);
      } else if (was.found && now.found && was.latest === now.latest && was.integrity && now.integrity && was.integrity !== now.integrity) {
        push(id, 'package-content-changed', 'high', `Version ${excerpt(now.latest, 40)} has different contents from when it was locked, under the same version number.`);
      }
      continue;
    }

    if (old.mcp || ref.mcp) await compareMcp(id, old.mcp, ref.mcpTools, push, () => (snapshots.has(`mcp:${id}`) ? diffAgainstSnapshot(stateDir, key, `mcp:${id}`, snapshots.get(`mcp:${id}`)) : null));

    const was = old.fetch || {};
    const now = ref.fetch || {};
    if (was.skipped || now.skipped) continue;
    const base = BY_USAGE[ref.usage] || 'low';

    if (was.ok && !now.ok) {
      push(id, 'remote-unreachable', ref.usage === 'mention' ? 'info' : 'medium', `Was reachable when locked, now fails (${excerpt(now.error || 'no response', 80)}).`);
      continue;
    }
    if (!was.ok && now.ok) {
      push(id, 'remote-appeared', maxSeverity(base, 'medium'), 'Was unreachable when locked and now serves content. Content that turns up after review has not been reviewed.');
      continue;
    }
    if (!was.ok && !now.ok) continue;

    if (was.finalUrl !== now.finalUrl) {
      push(id, 'redirect-changed', maxSeverity(base, 'medium'), `Now leads to ${excerpt(now.finalUrl, 120)} instead of ${excerpt(was.finalUrl, 120)}.`);
    }
    if (was.normSha256 !== now.normSha256) {
      const newFlags = now.flags.filter((f) => !(was.flags || []).includes(f.id));
      const newHosts = (now.onwardHosts || []).filter((h) => !(was.onwardHosts || []).includes(h));
      let severity = base;
      if (old.immutable) severity = maxSeverity(severity, 'high');
      if (newFlags.length) severity = ref.usage === 'execute' ? 'critical' : maxSeverity(severity, 'high');
      else if (newHosts.length && ref.usage !== 'mention') severity = maxSeverity(severity, 'medium');
      const diff = snapshots.has(id) ? await diffAgainstSnapshot(stateDir, key, id, snapshots.get(id)) : null;
      const parts = ['The content behind this link has changed since it was locked.'];
      if (old.immutable) parts.push('The link is pinned to a commit, so it should never change.');
      if (newFlags.length) parts.push(`New red flags: ${newFlags.map((f) => f.id).join(', ')}.`);
      if (newHosts.length) parts.push(`Now links onward to: ${newHosts.slice(0, 5).map((h) => excerpt(h, 60)).join(', ')}.`);
      if (diff) parts.push(`${diff.added} line(s) added, ${diff.removed} removed.`);
      const kind = classifyDrift({ usage: ref.usage, newFlags, newHosts, diff });
      if (diff) delete diff._lines;
      push(id, 'remote-changed', severity, parts.join(' '), {
        drift: { kind, label: DRIFT_LABELS[kind] },
        newFlags: newFlags.map((f) => ({ id: f.id, severity: f.severity, why: f.why, excerpt: f.excerpt })),
        newOnwardHosts: newHosts,
        diff,
      });
    }
  }

  changes.sort((a, b) => rank(b.severity) - rank(a.severity) || a.id.localeCompare(b.id));
  // Links that could not be fetched this time were not compared with anything.
  const unchecked = report.references.filter((r) => !r.fetch || r.fetch.skipped || !r.fetch.ok).length;
  return { changes, maxSeverity: maxSeverity(changes.map((c) => c.severity)), unchecked };
}
