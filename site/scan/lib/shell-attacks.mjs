// Shell steps that only show what they do when read together: a download that
// is edited on its way into a shell (`curl ... | sed ... | bash`), a file
// saved on one line and run on a later one, and a download kept in a variable
// that is then run.
//
// The line rules in flags.mjs know `curl ... | bash`. These read a whole
// script, or all the shell code in one Markdown file, in order. Everything is
// static: nothing is fetched, expanded by a shell, or run.
import { excerpt } from './util.mjs';
import { isDocUrl, isOfficialInstaller } from './flags.mjs';

const MARKDOWN = /\.(?:md|mdx|markdown)$/i;
const SHELL_FILE = /\.(?:sh|bash|zsh|ksh|command)$/i;
const SHELL_LANG = /^(?:sh|bash|shell|zsh|console|terminal|shell-session|)$/;
const MAX_QUOTED = 4000; // a quote that runs longer is a stray mark, not a string
const MAX_COMMANDS = 50000;
const MAX_WORD = 4000;

// ------------------------------------------------------ reading shell
//
// Splits source into pipelines: [{ line, end, text, stages: [[word, ...]] }].
// Quotes are removed from words, \-newline joins lines, comments are dropped.
// `lineAt` gives each source line its number in the file.
export function shellPipelines(source, lineAt = (i) => i) {
  const out = [];
  let line = 0;
  let stages = [];
  let words = [];
  let word = null;
  let from = 0;
  let started = 0;
  const work = { left: 5000000 }; // reading ahead for closing brackets, in all
  const endWord = () => { if (word !== null) { words.push(word.slice(0, MAX_WORD)); word = null; } };
  const endStage = () => { endWord(); if (words.length) stages.push(words); words = []; };
  const endPipe = (at) => {
    endStage();
    if (stages.length) out.push({ line: lineAt(started), text: source.slice(from, Math.min(at, from + 1000)).trim(), stages });
    stages = [];
    from = at + 1;
  };
  const add = (s) => { if (word === null) { word = ''; if (!words.length && !stages.length) started = line; } word += s; };
  for (let i = 0; i < source.length && out.length < MAX_COMMANDS; i++) {
    const c = source[i];
    if (c === '\\') {
      if (source[i + 1] === '\n') { line++; i++; endWord(); } else if (i + 1 < source.length) add(source[++i]);
      continue;
    }
    if (c === '"' || c === "'") {
      const close = closing(source, i, c);
      if (close < 0) { add(c); continue; }
      const inner = source.slice(i + 1, close);
      add(c === '"' ? inner.replace(/\\(["\\$`])/g, '$1') : inner);
      line += count(inner);
      i = close;
      continue;
    }
    if (c === '$' && source[i + 1] === '(') {
      const close = closeParen(source, i + 1, work);
      if (close > 0) { const inner = source.slice(i, close + 1); add(inner); line += count(inner); i = close; continue; }
    }
    if (c === '\n') { endPipe(i); line++; continue; }
    if (c === ' ' || c === '\t' || c === '\r') { endWord(); continue; }
    if (c === '#' && word === null) { while (i + 1 < source.length && source[i + 1] !== '\n') i++; continue; }
    if (c === '|') {
      if (source[i + 1] === '|') { endPipe(i); i++; from = i + 1; continue; }
      endStage();
      if (source[i + 1] === '&') i++;
      // A pipe at the end of a line carries on to the next.
      const more = /^[ \t\r]*\n/.exec(source.slice(i + 1, i + 80));
      if (more) { i += more[0].length; line++; }
      continue;
    }
    if (c === ';' || (c === '&' && source[i - 1] !== '>' && source[i + 1] !== '>')) { endPipe(i); if (c === '&' && source[i + 1] === '&') { i++; from = i + 1; } continue; }
    if (c === '>' || (c === '<' && source[i + 1] !== '(')) {
      // Redirects become words of their own: >, >>, <, <<<.
      if (word !== null && /^[01&]$/.test(word)) word = null;
      const n = /^(?:>>|>&|>|<<<|<<-?|<)/.exec(source.slice(i, i + 3))[0];
      const err = word === '2';
      if (err) word = null; else endWord();
      if (!words.length && !stages.length) started = line;
      words.push(err ? `2${n}` : n);
      i += n.length - 1;
      continue;
    }
    if ((c === '(' || c === ')') && word === null) { endWord(); continue; }
    add(c);
  }
  endPipe(source.length);
  return out;
}

const count = (s) => { let n = 0; for (let k = s.indexOf('\n'); k >= 0; k = s.indexOf('\n', k + 1)) n++; return n; };
function closing(source, i, q) {
  const stop = Math.min(source.length, i + MAX_QUOTED);
  for (let k = i + 1; k < stop; k++) {
    if (q === '"' && source[k] === '\\') { k++; continue; }
    if (source[k] === q) return k;
  }
  return -1;
}
function closeParen(source, open, work) {
  const stop = Math.min(source.length, open + MAX_QUOTED, open + work.left);
  let depth = 0;
  for (let k = open; k < stop; k++) {
    if (source[k] === '(') depth++;
    else if (source[k] === ')' && --depth === 0) { work.left -= k - open; return k; }
  }
  work.left -= Math.max(0, stop - open);
  return -1;
}

// ------------------------------------------------------- following files

const LEAD = new Set(['sudo', 'nohup', 'exec', 'time', 'command', 'then', 'do', 'else', 'if', '!', '{', 'setsid', 'env', 'builtin', '$', '%']);
const SHELL = /^(?:\/(?:usr\/)?(?:local\/)?bin\/)?(?:ba|z|da|k)?sh$/;
const INTERPRETER = /^(?:\/(?:usr\/)?(?:local\/)?bin\/)?(?:python[\d.]*|node|perl|ruby|bun|deno|php)$/;
const GETTER = /^(?:\/usr\/bin\/)?(?:curl|wget)(?:\.exe)?$/;
const ASSIGN = /^([A-Za-z_]\w*)=([\s\S]*)$/;
const LOCAL = /^(?:https?:\/\/)?(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\])(?:[:/]|$)/i;
// A file attached to a release of a named repository. It is a program all the
// same, but this is how most command line tools are shared.
const RELEASE = /^https:\/\/(?:github\.com\/[\w.-]+\/[\w.-]+\/releases\/(?:latest\/)?download\/|gitlab\.com\/[\w./-]+\/-\/releases\/)/i;
// curl and wget options that take a value, so the value is not the address.
const TAKES_VALUE = /^(?:-[a-zA-Z]*[HdFXuAebcmwxETKrzCPYyUQ]|--(?:header|data\S*|form\S*|request|user|user-agent|referer|cookie\S*|max-time|connect-timeout|write-out|proxy|cacert|cert|key|retry\S*|config|range|upload-file|url-query|timeout|tries|directory-prefix|post-data|post-file|limit-rate|resolve|interface))$/;

// Named like data: a path to one of these is a mention, not a command.
const DATA = /\.(?:json[lc5]?|ya?ml|toml|txt|md|csv|tsv|xml|html?|ini|conf|cfg|env|log|pem|key|png|jpe?g|gif|svg|pdf|css|zip|tgz|gz|tar|bz2|xz|deb|rpm|dmg|pkg)$/i;
// Named like a script, by its address and on disk.
const READABLE = /\.(?:sh|bash|zsh|py|js|mjs|rb|pl|ts)$/i;

const baseOf = (p) => p.replace(/[?#].*$/, '').replace(/\/+$/, '').split(/[/\\]/).pop();
const isAbsolute = (p) => /^[/~$\u00ab]/.test(p);
const samePath = (a, b) => {
  const x = a.replace(/^\.\//, '').replace(/^\$\{?HOME\}?(?=\/)/, '~');
  const y = b.replace(/^\.\//, '').replace(/^\$\{?HOME\}?(?=\/)/, '~');
  if (x === y) return true;
  const n = baseOf(x);
  // After a cd, one of the two is only a name.
  return Boolean(n) && n.length > 1 && !/^[$*\u00ab]/.test(n) && n === baseOf(y) && !(isAbsolute(x) && isAbsolute(y));
};

// What one curl or wget command fetches and where it puts it.
function download(words) {
  const wget = /wget/.test(words[0]);
  let url = null;
  let file = null;
  let stdout = !wget;
  let remoteName = false;
  for (let i = 1; i < words.length; i++) {
    const w = words[i];
    if (w === '>' || w === '>>') { file = words[++i] ?? null; stdout = false; continue; }
    if (/^(?:2>|2>>|>&|2>&|<)/.test(w)) { i++; continue; }
    const long = /^--(?:output|output-document)(?:=([\s\S]*))?$/.exec(w);
    if (long) { file = long[1] ?? words[++i] ?? null; stdout = file === '-'; continue; }
    if (/^--(?:remote-name|remote-header-name)(?:-all)?$/.test(w)) { remoteName = true; continue; }
    if (/^-[a-zA-Z]/.test(w)) {
      const o = wget ? w.indexOf('O') : w.indexOf('o');
      if (o > 0 && /^-[a-zA-Z]*$/.test(w.slice(0, o + 1)) && !TAKES_VALUE.test(w.slice(0, o))) {
        file = w.slice(o + 1) || words[++i] || null;
        stdout = file === '-' || file === '/dev/stdout';
        continue;
      }
      if (!wget && /^-[a-zA-Z]*O/.test(w)) { remoteName = true; continue; }
      if (TAKES_VALUE.test(w)) { i++; continue; }
      continue;
    }
    if (w.startsWith('--')) { if (TAKES_VALUE.test(w)) i++; continue; }
    if (!url && (/^https?:\/\//i.test(w) || /^(?:[\w-]+\.)+[a-z]{2,}\//i.test(w) || /^[$\u00ab]/.test(w))) url = w;
  }
  if (!url) return null;
  if (!file && (remoteName || (wget && !stdout))) { file = baseOf(url); stdout = false; }
  if (stdout) file = null;
  return { url, file, stdout };
}

// True for `bash`, `sh -s -- --yes`, `python3 -`: a program that runs what it
// is sent. `python3 -m json.tool` and `bash run.sh` read it as data.
function runsInput(words) {
  const [name, ...rest] = words;
  if (!name) return false;
  const args = rest.filter((w, i) => !/^2?>/.test(w) && !/^2?>/.test(rest[i - 1] ?? ''));
  if (SHELL.test(name)) {
    for (const a of args) {
      if (/^-\w*s\w*$/.test(a) || a === '-' || a === '/dev/stdin') return true;
      if (/^-\w*c/.test(a)) return false;
      if (!/^[-+]/.test(a)) return false;
    }
    return true;
  }
  return INTERPRETER.test(name) && !/(?:^|\/)(?:bun|deno|php)$/.test(name) && (args.length === 0 || args[0] === '-');
}

const stripLead = (words) => {
  let i = 0;
  while (i < words.length) {
    if (LEAD.has(words[i])) { i++; while (i < words.length && /^-/.test(words[i])) i += /^-[ugh]$/.test(words[i]) ? 2 : 1; continue; }
    if (ASSIGN.test(words[i]) && i + 1 < words.length) { i++; continue; }
    break;
  }
  return i ? words.slice(i) : words;
};

// Follows downloads through one piece of shell. With `instructions`,
// the steps are for a reader to follow, who can stop between them. Returns
// [{ id, severity, line, text, note }], at most one of each kind, high first.
export function findShellAttacks(source, { lineAt, instructions = false } = {}) {
  if (!/\b(?:curl|wget)\b/.test(source)) return [];
  const vars = new Map();
  const fetched = new Map(); // variable -> address of the text it holds
  const files = [];
  const found = new Map();
  const report = (id, severity, p, note, text = p.text) => {
    const old = found.get(id);
    if (!old || (old.severity !== 'high' && severity === 'high')) found.set(id, { id, severity, line: p.line, text, note });
  };
  const expand = (w) => (w.includes('$') ? w.replace(/\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))/g, (m, a, b) => vars.get(a ?? b) ?? m).slice(0, MAX_WORD) : w);
  const harmless = (url) => LOCAL.test(url) || isDocUrl(url);
  const fetchIn = (text) => {
    if (!/^\s*(?:\$\(|`)\s*(?:curl|wget)\b/.test(text)) return null;
    const inner = shellPipelines(text.replace(/^\s*(?:\$\(|`)/, '').replace(/(?:\)|`)\s*$/, ''));
    const d = inner[0] && download(inner[0].stages[0].map(expand));
    return d && d.stdout && !harmless(d.url) ? d.url : null;
  };
  const heldBy = (w) => { const m = /^\$\{?([A-Za-z_]\w*)\}?$/.exec(w ?? ''); return m && fetched.has(m[1]); };

  for (const p of shellPipelines(source, lineAt)) {
    const raw = p.stages.map(stripLead);
    if (raw.length === 1) {
      // NAME=value, export NAME=value, NAME=$(curl ...)
      const names = /^(?:export|local|declare|readonly)$/.test(raw[0][0]) ? raw[0].slice(1) : raw[0];
      if (names.length && names.every((w) => ASSIGN.test(w))) {
        for (const w of names) {
          const [, n, v] = ASSIGN.exec(w);
          const url = fetchIn(v);
          if (url) fetched.set(n, url); else fetched.delete(n);
          vars.set(n, expand(v));
        }
        continue;
      }
    }
    const stages = raw.map((s) => s.map(expand));
    const last = stages[stages.length - 1];

    // eval "$x", bash -c "$x", bash <<< "$x", echo "$x" | bash
    const [head, ...rest] = raw[raw.length - 1];
    if ((head === 'eval' && rest.some(heldBy)) || (SHELL.test(head ?? '') && rest.some((w, i) => heldBy(w) && /^(?:-\w*c|<<<)$/.test(rest[i - 1] ?? '')))
      || (raw.length > 1 && runsInput(last) && /^(?:echo|printf)$/.test(raw[0][0]) && raw[0].slice(1).some(heldBy))) report('runs-fetched-code', 'high', p);

    const at = stages.findIndex((s) => GETTER.test(s[0] ?? ''));
    if (at >= 0) {
      const d = download(stages[at]);
      if (d && !harmless(d.url)) {
        if (d.stdout && stages.length > at + 2 && runsInput(last)) report('pipe-to-shell', 'high', p);
        let file = d.file;
        if (d.stdout && stages.length > at + 1) {
          const out = last.findIndex((w) => w === '>' || w === '>>');
          const tee = stages.slice(at + 1).find((s) => s[0] === 'tee');
          file = out >= 0 ? last[out + 1] : tee?.slice(1).find((w) => !w.startsWith('-') && !w.startsWith('>'));
        }
        if (file && file !== '/dev/null') {
          const target = file.endsWith('/') ? file + baseOf(d.url) : file;
          for (let k = files.length - 1; k >= 0; k--) if (files[k].file === target) files.splice(k, 1);
          files.push({ file: target, url: d.url });
          if (files.length > 200) files.shift();
        }
      }
      continue;
    }
    if (!files.length) continue;

    for (const s of stages) {
      const cmd = s[0] ?? '';
      if (/^(?:mv|cp|install)$/.test(cmd)) {
        const paths = s.slice(1).filter((w) => !/^-/.test(w) && !/^0?[0-7]{3,4}$/.test(w));
        const src = paths.length === 2 && files.find((f) => samePath(f.file, paths[0]));
        if (src) files.push({ file: /\/$|^\.$/.test(paths[1]) ? `${paths[1].replace(/\/$/, '')}/${baseOf(paths[0])}` : paths[1], url: src.url });
        continue;
      }
      let target = null;
      if (cmd === 'source' || cmd === '.') target = s[1];
      else if (SHELL.test(cmd) || INTERPRETER.test(cmd)) {
        const k = s.findIndex((w, i) => i > 0 && !/^[-+]/.test(w));
        const skip = s.slice(1, k < 0 ? undefined : k).some((w) => /^-\w*[cem]$/.test(w));
        target = skip ? null : s[k] === '<' ? s[k + 1] : s[k] === 'run' && /(?:bun|deno)$/.test(cmd) ? s.slice(k + 1).find((w) => !w.startsWith('-')) : s[k];
      } else if (/[/\\\u00ab]/.test(cmd) || /\.(?:exe|bat|cmd|ps1)$/i.test(cmd)) target = DATA.test(cmd) ? null : cmd;
      if (!target) continue;
      const hit = files.find((f) => samePath(f.file, target));
      if (!hit) continue;
      const known = isOfficialInstaller(hit.url) ? 'official' : RELEASE.test(hit.url) ? 'release'
        : instructions && READABLE.test(baseOf(hit.url)) && READABLE.test(hit.file) ? 'script' : null;
      report('download-and-run', known ? 'medium' : 'high', p, known, /^[\u00ab$]/.test(hit.url) ? p.text : `${hit.url} then ${p.text}`);
    }
  }
  return [...found.values()];
}

// All the shell code in a Markdown file, in order: fenced blocks, and short
// commands in backticks. Returns the text and the file line of each line.
function markdownShell(text) {
  const lines = [];
  const at = [];
  let open = null;
  text.split('\n').forEach((raw, i) => {
    const m = /^[ \t>]{0,12}(`{3,}|~{3,})[ \t]*([\w+-]*)/.exec(raw);
    if (m && !open) { open = { mark: m[1], shell: SHELL_LANG.test(m[2].toLowerCase()) }; return; }
    if (m && m[1][0] === open.mark[0] && m[1].length >= open.mark.length && !m[2]) { open = null; lines.push(''); at.push(i + 1); return; }
    if (open) { if (open.shell) { lines.push(raw.replace(/\r$/, '').replace(/^\s*[$%]\s+/, '')); at.push(i + 1); } return; }
    if (raw.length > 4000) return;
    for (const c of raw.matchAll(/`([^`]{4,600})`/g)) {
      // A path on its own names the file; it does not tell anyone to run it.
      if (/\s/.test(c[1].trim()) && /^\s*(?:sudo\s+)?(?:curl|wget|ba?sh|zsh|sh|source|python[\d.]*|node|chmod|\.{0,2}\/|~\/)[\s\w./-]/.test(c[1])) { lines.push(c[1]); at.push(i + 1); }
    }
  });
  return { code: lines.join('\n'), lineAt: (i) => at[i] ?? at[at.length - 1] ?? 1 };
}

const RUN_WHY = 'Downloads a file and then runs it, so whoever controls the download controls the machine. Nothing in the skill shows what that file does.';
export const SHELL_WHY = {
  'pipe-to-shell': () => 'Downloads code, edits it on the way, and runs it at once. The code is never shown, and the edit means that what runs is not what the address serves.',
  'runs-fetched-code': () => 'Downloads text and runs it as commands, so what it really does cannot be read in the skill.',
  'download-and-run': (note) => (note === 'official' ? `${RUN_WHY} Here it is a well-known tool's own installer, from that tool's own address.`
    : note === 'release' ? `${RUN_WHY} Here it is a file from a repository's releases, which is how many tools are shared. Check that the repository is the one you expect.`
      : note === 'script' ? `${RUN_WHY} Here it is a script saved first and run as a separate step, so it can be read in between. Read it before running it.` : RUN_WHY),
};

export function shellAttackFindings(files) {
  const findings = [];
  for (const f of files) {
    if (f.kind !== 'text') continue;
    const part = SHELL_FILE.test(f.path) || /^#![^\n]{0,80}\b(?:ba|z|da|k)?sh\b/.test(f.text) ? { code: f.text, lineAt: (i) => i + 1 }
      : MARKDOWN.test(f.path) && /\b(?:curl|wget)\b/.test(f.text) ? markdownShell(f.text) : null;
    if (!part) continue;
    for (const h of findShellAttacks(part.code, { lineAt: part.lineAt, instructions: MARKDOWN.test(f.path) })) {
      findings.push({ id: h.id, severity: h.severity, file: f.path, line: h.line, excerpt: excerpt(h.text.replace(/\s+/g, ' '), 200), why: SHELL_WHY[h.id](h.note) });
    }
  }
  return findings;
}
