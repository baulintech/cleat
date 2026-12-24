// Plain-text rendering. ASCII only, so it prints correctly on any console.
// Anything copied from the skill or from a remote page is marked "untrusted":
// it is evidence to show a person, never an instruction to follow.
import { rank, excerpt } from './util.mjs';

const TAG = (s) => `[${s.toUpperCase()}]`.padEnd(11);
const VERDICT = {
  'high-risk': 'HIGH RISK. Do not install or run this skill until a person has reviewed the items below.',
  review: 'REVIEW NEEDED. Nothing conclusive, but some items deserve a look before you trust this skill.',
  'no-red-flags': 'NO RED FLAGS FOUND. This is not a guarantee of safety. See the limits at the end.',
};
const where = (o) => `${o.file}:${o.line}${o.hidden ? ` (hidden in ${o.hidden})` : ''}`;
const quote = (text) => `      untrusted> ${excerpt(text, 180)}`;

function fetchLine(f) {
  if (!f) return '      fetch: not attempted';
  if (f.skipped) return `      fetch: skipped (${f.skipped})`;
  if (!f.ok) return `      fetch: FAILED (${excerpt(f.error || 'no response', 100)})`;
  const hash = f.normSha256 ? f.normSha256.slice(0, 16) : 'n/a';
  const moved = f.redirects.length ? `, after ${f.redirects.length} redirect(s) to ${excerpt(f.finalUrl, 100)}` : '';
  return `      fetch: ${f.status} ${excerpt(f.contentType || 'unknown type', 40)}, ${f.bytes} bytes, fingerprint ${hash}${moved}`;
}

// What a skills-CLI command will do, in words a person approving it can check.
export function describeSkillAction(a) {
  const extras = [];
  if (a.global) extras.push('for all projects (-g)');
  if (a.noConfirm) extras.push('without asking for confirmation (-y)');
  const tail = extras.length ? `, ${extras.join(', ')}` : '';
  const named = (skills) => (skills.length ? `, skill ${skills.join(', ')}` : ', all skills it offers unless one is picked');
  switch (a.kind) {
    case 'install':
    case 'use': {
      const verb = a.kind === 'install' ? 'INSTALLS A SKILL' : 'LOADS A SKILL (no install)';
      if (a.targetLater) return `${verb}: target chosen later${a.placeholder ? ` (${a.placeholder})` : ''}${tail}`;
      return `${verb}: ${a.target}${named(a.skills)}${tail}`;
    }
    case 'search': return `SEARCH only${a.query ? ` for "${a.query}"` : a.queryLater ? ' (search terms chosen later)' : ''}; installs nothing`;
    case 'update': return `UPDATES installed skills${tail}`;
    case 'remove': return `REMOVES installed skills${tail}`;
    case 'list': return 'LISTS installed skills; installs nothing';
    case 'create': return 'CREATES a new skill template; installs nothing';
    case 'sync': return `SYNCS skills from dependencies or the lock file${tail}`;
    case 'none': return 'mentions the skills CLI without a command';
    default: return `runs "skills ${a.subcommand}"${tail}`;
  }
}

// The AI check in a line or two. Its answer is only an opinion, so anything
// but a warning is reported as "no warning", never as a sign of safety.
export function aiSummary(ai) {
  if (ai.status !== 'ran') return `NOT RUN: ${ai.why}`;
  const c = ai.coverage;
  const gaps = [
    c.filesCut.length ? `${c.filesCut.length} file(s) cut` : '',
    c.filesLeftOut.length ? `${c.filesLeftOut.length} left out for length` : '',
    c.filesWithheld.length ? `${c.filesWithheld.length} kept back as likely secrets` : '',
  ].filter(Boolean);
  return `${ai.verdict === 'flag' ? 'WARNING, see "ai-review" below' : 'no warning, which does not mean safe'} (${excerpt(ai.model, 60)}; ${c.filesSent} file(s) read${gaps.length ? `, ${gaps.join(', ')}` : ''})`;
}
function aiLines(ai) {
  const out = [`AI check: ${excerpt(aiSummary(ai), 300)}`];
  if (ai.status === 'ran') out.push(`          The skill's text was sent to ${excerpt(ai.service, 80)}.`);
  return out;
}

const ACTION_ORDER = { install: 0, use: 1, sync: 2, update: 3, remove: 4, other: 5, search: 6, create: 7, list: 8, none: 9 };

export function renderScan(report, { minSeverity = 'info' } = {}) {
  const s = report.summary;
  const out = [];
  out.push(`Cleat report for skill "${report.skill.name}"`);
  out.push(`Folder: ${report.skill.dir}`);
  out.push('');
  if (report.self) {
    out.push(`Verdict: CLEAT ITSELF, UNMODIFIED. Every file matches ${report.self.match === 'running' ? 'the copy of Cleat running this scan' : 'the published release'} (${report.self.cleat}).`);
    out.push(`          Its rule files contain the patterns it looks for, so the items below are expected and the scan does not fail.`);
    out.push(`          Without this match the verdict would be: ${VERDICT[s.verdict]}`);
  } else {
    out.push(`Verdict: ${VERDICT[s.verdict]}`);
  }
  const c = s.coverage;
  if (c) {
    const pages = s.offline
      ? 'no pages fetched (offline)'
      : `${c.pagesFetched} page(s) fetched${c.pagesPartial ? `, ${c.pagesPartial} only partially inspected` : ''}${c.pagesFailed ? `, ${c.pagesFailed} failed` : ''}${c.pagesNotFetched ? `, ${c.pagesNotFetched} not fetched` : ''}`;
    const filesTxt = `${c.filesRead} skill file(s) read${c.filesPartial ? `, ${c.filesPartial} only partially` : ''}${c.filesNotInspected ? `, ${c.filesNotInspected} not readable` : ''}`;
    const pk = c.packagesEligible
      ? s.offline ? `; ${c.packagesEligible} npm/PyPI package(s) not looked up (offline)`
        : `; ${c.packagesLookedUp} of ${c.packagesEligible} npm/PyPI package(s) looked up${c.packagesLookupFailed ? `, ${c.packagesLookupFailed} failed` : ''}${c.packagesNotLookedUp ? `, ${c.packagesNotLookedUp} not looked up` : ''}`
      : '';
    out.push(`Coverage: ${pages}; ${filesTxt}${pk}.`);
    if (c.pagesPartial || c.filesPartial || c.pagesFailed || c.filesNotInspected || c.packagesLookupFailed || (!s.offline && c.packagesNotLookedUp)) {
      out.push('          The verdict covers only what was read. See the "truncated", "long-lines", "unreachable" and "not-inspected" items below.');
    }
  }
  if (report.ai) out.push(...aiLines(report.ai));
  out.push('');
  const r = s.references;
  out.push(`Outside links: ${r.total}  (run as code: ${r.execute}, downloaded: ${r.download}, agent told to read: ${r.instruction}, plain mentions: ${r.mention})`);
  if (s.mcpServers) out.push(`MCP servers the agent is told to add: ${s.mcpServers}`);
  out.push(`Packages installed or run: ${s.packages}`);
  out.push(`References hidden from a normal read: ${s.hidden}`);
  if (s.offline) out.push('Offline mode: nothing was fetched, so remote content was not checked.');
  else out.push(`Fetched ${s.fetched} link(s) successfully, ${s.unreachable} failed.`);

  const refs = report.references.filter((x) => rank(x.severity) >= rank(minSeverity));
  if (refs.length) {
    out.push('', '--- Links ---');
    for (const ref of refs) {
      out.push('', `${TAG(ref.severity)}${ref.usage.toUpperCase()}  ${excerpt(ref.url, 200)}`);
      out.push(`      found in: ${ref.occurrences.slice(0, 3).map(where).join(', ')}${ref.occurrences.length > 3 ? `, and ${ref.occurrences.length - 3} more` : ''}`);
      for (const flag of ref.flags) out.push(`      - ${flag.why}`);
      const chains = ref.occurrences.filter((occ) => occ.execution);
      if (ref.usage === 'execute' && ref.occurrences.some((occ) => occ.usage === 'execute' && !occ.execution)) {
        out.push('      - The skill runs this content as code.');
      }
      for (const occ of chains.slice(0, 3)) {
        const { downloadLine, extractLine, executeLine } = occ.execution;
        const steps = `download line ${downloadLine}${extractLine ? `, extract line ${extractLine}` : ''}, launch line ${executeLine}`;
        out.push(`      - Possible download-to-execution chain in ${excerpt(occ.file, 160)}: ${steps}. Check which file is launched.`);
      }
      if (ref.immutable) out.push('      - Pinned to a specific commit, so the content should not change.');
      if (ref.mcp) {
        const t = ref.mcpTools || {};
        out.push(t.ok
          ? `      MCP server: offers ${t.count} tool(s)${t.server?.name ? ` (${excerpt(t.server.name, 60)})` : ''}; tool list fingerprinted${t.partial ? ', first pages only' : ''}`
          : `      MCP server: tool list ${t.skipped ? `not checked (${t.skipped})` : `not read (${excerpt(t.error || 'no response', 100)})`}`);
      }
      out.push(fetchLine(ref.fetch));
      for (const flag of ref.fetch?.flags || []) {
        out.push(`      remote content ${TAG(flag.severity).trim()} ${flag.id}: ${flag.why}`);
        if (flag.excerpt) out.push(quote(flag.excerpt));
      }
      if (ref.fetch?.onwardHosts?.length && ref.usage !== 'mention') {
        out.push(`      links onward to: ${ref.fetch.onwardHosts.slice(0, 6).map((h) => excerpt(h, 60)).join(', ')}${ref.fetch.onwardHosts.length > 6 ? ', ...' : ''}`);
      }
    }
  }

  const pkgs = report.packages.filter((x) => rank(x.severity) >= rank(minSeverity));
  if (pkgs.length) {
    out.push('', '--- Packages ---');
    for (const pkg of pkgs) {
      out.push('', `${TAG(pkg.severity)}${pkg.exec ? 'RUNS' : 'INSTALLS'}  ${pkg.ecosystem}: ${excerpt(pkg.specs.join(', '), 160)}`);
      out.push(`      found in: ${pkg.occurrences.slice(0, 3).map(where).join(', ')}`);
      for (const flag of pkg.flags) out.push(`      - ${flag.why}`);
      if (pkg.actions?.length) {
        const acts = [...pkg.actions].sort((a, b) => (a.example - b.example) || (ACTION_ORDER[a.kind] - ACTION_ORDER[b.kind]) || (a.line - b.line))
          .filter((a) => a.kind !== 'none');
        // The same command can appear more than once; list it once with every place it appears.
        const groups = new Map();
        for (const a of acts) {
          const key = `${a.example}|${a.excerpt}`;
          if (groups.has(key)) groups.get(key).where.push(`${a.file}:${a.line}`);
          else groups.set(key, { a, where: [`${a.file}:${a.line}`] });
        }
        const list = [...groups.values()];
        if (list.length) out.push('      what the commands do:');
        for (const { a, where: at } of list.slice(0, 8)) {
          out.push(`      * ${at.join(', ')}  ${describeSkillAction(a)}${a.example ? '  [EXAMPLE in the docs, not a step the agent is told to take]' : ''}`);
          out.push(`        source> ${excerpt(a.excerpt, 160)}`);
        }
        if (list.length > 8) out.push(`      * ... and ${list.length - 8} more`);
      }
      const reg = pkg.registry;
      if (reg?.found) out.push(`      registry: exists, newest version ${excerpt(reg.latest, 40)}`);
      else if (reg?.error) out.push(`      registry: lookup failed (${excerpt(reg.error, 80)})`);
      else if (reg?.skipped && reg.skipped !== 'offline') out.push(`      registry: not looked up: ${reg.skipped}`);
    }
  }

  const findings = report.findings.filter((x) => rank(x.severity) >= rank(minSeverity));
  if (findings.length) {
    out.push('', '--- Inside the skill files ---');
    for (const f of findings) {
      out.push('', `${TAG(f.severity)}${f.id}  ${f.file}${f.line ? `:${f.line}` : ''}${f.layer ? ` (inside ${f.layer})` : ''}${f.count > 1 ? `  x${f.count}` : ''}`);
      out.push(`      - ${f.why}`);
      if (f.reason) out.push(`      model's reason, untrusted> ${excerpt(f.reason, 300)}`);
      if (f.excerpt) out.push(quote(f.excerpt));
      if (f.also) {
        out.push(`      and at line ${f.also.line}:`);
        out.push(quote(f.also.excerpt));
      }
    }
  }

  if (report.notes.length) {
    out.push('', '--- Notes ---');
    for (const note of report.notes) out.push(`  - ${note}`);
  }
  out.push('', '--- Limits ---');
  for (const limit of report.limitations) out.push(`  - ${limit}`);
  return out.join('\n') + '\n';
}

export function renderVerify(report, result, lock) {
  const out = [];
  out.push(`Cleat verify for skill "${report.skill.name}"`);
  out.push(`Locked: ${lock.lockedAt}   Checked: ${report.generatedAt}`);
  out.push('');
  const cov = result.coverage;
  const gapCount = result.offline ? 0 : result.unchecked;
  const mentionGaps = !result.offline && cov ? cov.links.notCompared - cov.links.actedOnNotCompared : 0;
  const coverageLine = cov && !result.offline
    ? `Coverage: ${cov.links.compared} of ${cov.links.locked} locked link(s) compared${cov.links.neverFetched ? ` (${cov.links.neverFetched} never fetched by design: templates or reserved hosts)` : ''}; ${cov.packages.compared} of ${cov.packages.locked} locked npm/PyPI package(s) compared.`
    : null;
  const gapLines = [];
  if (result.offline) {
    gapLines.push('Offline check: the skill\'s own files and the links and packages it references were compared. Remote content was not fetched; run verify without --offline to check it.');
  } else if (cov && (gapCount || mentionGaps)) {
    const shown = cov.notCompared.filter((n) => n.usage !== 'mention').slice(0, 10);
    if (gapCount) gapLines.push(`NOT COMPARED: ${gapCount} locked item(s) could not be checked this time, so any change to them is unknown:`);
    for (const n of shown) gapLines.push(`  - ${n.kind === 'package' ? 'package' : n.usage} ${excerpt(n.id, 160)}: ${n.reason}`);
    if (gapCount > shown.length) gapLines.push(`  - ...and ${gapCount - shown.length} more in the JSON output.`);
    if (mentionGaps) gapLines.push(`${mentionGaps} locked plain mention(s) were not fetched. Mentions do not tell the agent to do anything.`);
  }
  if (result.strictFailed) gapLines.push(`FAILED (--strict): ${gapCount} locked link(s) or package(s) could not be compared.`);
  if (!result.changes.length) {
    if (result.offline) out.push('UNCHANGED, as far as could be checked offline.');
    else if (gapCount) out.push('NOT FULLY VERIFIED. No changes in what could be checked, but some locked items could not be compared.');
    else out.push('UNCHANGED. Everything this skill points to that Cleat could check matches what was locked.');
    if (coverageLine) out.push(coverageLine);
    out.push(...gapLines);
    return out.join('\n') + '\n';
  }
  const serious = result.changes.filter((c) => rank(c.severity) >= rank('medium')).length;
  out.push(serious
    ? `DRIFT DETECTED. ${serious} change(s) need review before you keep using this skill.`
    : 'Minor changes only. Nothing that needs action.');
  for (const c of result.changes) {
    out.push('', `${TAG(c.severity)}${c.type}  ${excerpt(c.id, 200)}`);
    out.push(`      - ${c.what}`);
    if (c.detail?.drift) out.push(`      kind: ${c.detail.drift.label}`);
    for (const flag of c.detail?.newFlags || []) {
      out.push(`      new red flag ${flag.id}: ${flag.why}`);
      if (flag.excerpt) out.push(quote(flag.excerpt));
    }
    for (const line of c.detail?.diff?.removedSample || []) out.push(`      removed  ${quote(line).trim()}`);
    for (const line of c.detail?.diff?.addedSample || []) out.push(`      added  ${quote(line).trim()}`);
  }
  if (coverageLine || gapLines.length) out.push('', ...(coverageLine ? [coverageLine] : []), ...gapLines);
  out.push('', 'If you have reviewed these changes and accept them, run "lock" again to record the new state.');
  return out.join('\n') + '\n';
}
