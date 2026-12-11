// Opt-in, online only (--check-owners): does each GitHub user or
// organisation the skill points at still exist?
//
// When an account is deleted or renamed, its name can often be registered
// again by anyone. Whoever takes it then serves whatever they like at every
// link the skill still has to that name. The Trail of Bits skills review
// (11 Dec 2026) found a security skill citing three links under an
// organisation that GitHub reports as missing.
//
// One request per owner, to the public profile page, through safeFetch.
// Nothing is logged in to and nothing else is fetched.
import { rank } from './util.mjs';

const USAGE_RANK = (u) => ['mention', 'instruction', 'download', 'execute'].indexOf(u);

// First path parts on github.com that are GitHub's own pages, not accounts.
const GITHUB_PAGES = new Set([
  'about', 'account', 'advisories', 'apps', 'blog', 'codespaces', 'collections', 'contact', 'copilot',
  'customer-stories', 'dashboard', 'downloads', 'education', 'enterprise', 'events', 'explore', 'features',
  'git-guides', 'github-copilot', 'home', 'issues', 'join', 'login', 'logout', 'marketplace', 'mobile',
  'new', 'nonprofit', 'notifications', 'open-source', 'orgs', 'organizations', 'password_reset', 'pricing',
  'pulls', 'readme', 'resources', 'search', 'security', 'sessions', 'settings', 'signup', 'site',
  'solutions', 'sponsors', 'stars', 'team', 'topics', 'trending', 'users', 'watching',
]);
const OWNER_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;

// The owner a URL belongs to, or null if it is not a GitHub account link.
export function githubOwner(url) {
  let u;
  try { u = new URL(url); } catch { return null; }
  const host = u.hostname.toLowerCase();
  const seg = u.pathname.split('/').filter(Boolean);
  let owner = null;
  if (host === 'github.com' || host === 'www.github.com' || host === 'gist.github.com' || host === 'raw.githubusercontent.com' || host === 'codeload.github.com') {
    owner = seg[0] || null;
    if (host.endsWith('github.com') && owner && GITHUB_PAGES.has(owner.toLowerCase())) owner = null;
  } else if (host === 'api.github.com' && ['repos', 'users', 'orgs'].includes(seg[0])) {
    owner = seg[1] || null;
  } else if (host.endsWith('.github.io')) {
    owner = host.slice(0, -'.github.io'.length);
  }
  if (!owner || !OWNER_NAME.test(owner)) return null;
  return owner.toLowerCase();
}

const SEVERITY_BY_USAGE = { execute: 'high', download: 'high', instruction: 'medium', mention: 'low' };

// references: the scan's URL references (with usage and occurrences).
// Returns { findings, summary, notes }.
export async function checkOwners(references, fetcher, { timeoutMs = 15000, maxOwners = 50 } = {}) {
  const byOwner = new Map();
  for (const ref of references) {
    if (ref.templated || ref.reserved) continue;
    const owner = githubOwner(ref.url);
    if (!owner) continue;
    if (!byOwner.has(owner)) byOwner.set(owner, []);
    byOwner.get(owner).push(ref);
  }
  const owners = [...byOwner.keys()].sort();
  const notes = [];
  const checked = owners.slice(0, maxOwners);
  if (owners.length > maxOwners) notes.push(`${owners.length - maxOwners} GitHub owner(s) were not checked (limit ${maxOwners}).`);

  const results = new Map();
  for (const owner of checked) {
    const res = await fetcher(`https://github.com/${owner}`, { timeoutMs, maxBytes: 64 * 1024 });
    if (res.status === 404) results.set(owner, 'missing');
    else if (res.ok) results.set(owner, 'exists');
    else {
      results.set(owner, 'unknown');
      // Rate limited: stop rather than report a run of failures.
      if (res.status === 429) { notes.push('GitHub rate-limited the owner check, so some owners were not checked.'); break; }
    }
  }

  const findings = [];
  for (const [owner, state] of results) {
    if (state !== 'missing') continue;
    const refs = byOwner.get(owner);
    const usage = refs.map((r) => r.usage).reduce((a, b) => (USAGE_RANK(b) > USAGE_RANK(a) ? b : a), 'mention');
    const first = refs.flatMap((r) => r.occurrences)[0] || {};
    findings.push({
      id: 'github-owner-missing',
      severity: SEVERITY_BY_USAGE[usage] || 'low',
      file: first.file, line: first.line, excerpt: first.excerpt,
      owner, links: refs.map((r) => r.url), usage,
      why: `GitHub has no user or organisation called "${owner}" (its page returns 404), yet the skill links to it ${refs.length} time(s). If the name is free to register, whoever takes it controls what these links serve. GitHub keeps some old names blocked, so this is possibly claimable, not certainly.`,
    });
  }
  findings.sort((a, b) => rank(b.severity) - rank(a.severity) || a.owner.localeCompare(b.owner));
  const count = (s) => [...results.values()].filter((x) => x === s).length;
  return {
    findings,
    notes,
    summary: { owners: owners.length, checked: results.size, missing: count('missing'), unknown: count('unknown') },
  };
}
