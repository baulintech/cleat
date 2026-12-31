// Attacks written out in code rather than as one shell command: a Python
// script that downloads a program and runs it, runs text it fetched or
// decrypted, or wires a shell to a socket.
//
// The line rules in flags.mjs know `curl ... | bash`. These follow the same
// steps through variables, one Python file (or one Python code block in
// Markdown) at a time. Everything is static: nothing is fetched or run.
import { excerpt } from './util.mjs';
import { RULES, adminRights, ADMIN_SETUP_NOTE } from './flags.mjs';

const MARKDOWN = /\.(?:md|mdx|markdown)$/i;
const PYTHON = /\.pyw?$/i;
const MAX_STATEMENT = 4000; // a longer one is data, not code
const MAX_STRING = 1500; // the rest of a longer string is left out
const MAX_STATEMENTS = 50000;

// ---------------------------------------------------- reading Python
//
// Splits source into whole statements, so a call spread over several lines is
// read as one. Comments and docstrings are dropped. Line numbers are kept.
export function pythonStatements(source) {
  const out = [];
  const n = source.length;
  let buf = '';
  let line = 1;
  let start = 1;
  let depth = 0;
  let indent = 0;
  let fresh = true; // at the start of a line, before any code
  const flush = () => {
    const text = buf.trim();
    if (text && text.length <= MAX_STATEMENT && !/^[rubf]{0,2}(?:"""[\s\S]*"""|'''[\s\S]*''')$/i.test(text)) out.push({ text, line: start, indent });
    buf = '';
  };
  for (let i = 0; i < n && out.length < MAX_STATEMENTS; i++) {
    const c = source[i];
    if (fresh) {
      let w = 0;
      while (source[i + w] === ' ' || source[i + w] === '\t') w++;
      if (w) { i += w - 1; indent = w; fresh = false; start = line; continue; }
      indent = 0; fresh = false; start = line;
    }
    if (c === '#') { while (i + 1 < n && source[i + 1] !== '\n') i++; continue; }
    if (c === '"' || c === "'") {
      const triple = source.startsWith(c.repeat(3), i);
      const from = i;
      i += triple ? 3 : 1;
      for (; i < n; i++) {
        if (source[i] === '\\') { if (source[i + 1] === '\n') line++; i++; continue; }
        if (source[i] === '\n') { line++; if (!triple) { i--; line--; break; } continue; }
        if (triple ? source.startsWith(c.repeat(3), i) : source[i] === c) { if (triple) i += 2; break; }
      }
      buf += i - from > MAX_STRING ? source.slice(from, from + MAX_STRING).replace(/\\+$/, '') + (triple ? c.repeat(3) : c) : source.slice(from, i + 1);
      continue;
    }
    if (c === '\\' && source[i + 1] === '\n') { i++; line++; buf += ' '; continue; }
    if (c === '\n') {
      line++;
      // A def or import at the start of a line means a bracket was left open.
      if (depth && !/^(?:def|class|import|from|async)\s/.test(source.slice(i + 1, i + 9))) { buf += ' '; continue; }
      depth = 0;
      flush();
      fresh = true;
      continue;
    }
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth = Math.max(0, depth - 1);
    else if (c === ';' && !depth) { flush(); start = line; continue; }
    else if (c === ':' && !depth && buf.length < MAX_STATEMENT && /^\s*(?:try|else|finally|if\b.*|elif\b.*|except\b.*|with\b.*|for\b.*|while\b.*)$/s.test(buf)) {
      buf += c; flush(); start = line; continue;
    }
    buf += c;
  }
  flush();
  return out;
}

const PAIR = { '(': ')', '[': ']', '{': '}' };

// Splits text at top-level commas; brackets and quotes keep a part together.
function splitArgs(text) {
  const parts = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"' || c === "'") { i = endOfString(text, i); continue; }
    if (PAIR[c]) depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (c === ',' && !depth) { parts.push(text.slice(from, i).trim()); from = i + 1; }
  }
  parts.push(text.slice(from).trim());
  return parts.filter(Boolean);
}

function endOfString(text, i) {
  const q = text.startsWith(text[i].repeat(3), i) ? text[i].repeat(3) : text[i];
  let k = i + q.length;
  while (k < text.length && !text.startsWith(q, k)) k += text[k] === '\\' ? 2 : 1;
  return k + q.length - 1;
}

// The arguments of the call whose opening bracket is at `open`.
function argsAt(text, open) {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    const c = text[i];
    if (c === '"' || c === "'") { i = endOfString(text, i); continue; }
    if (PAIR[c]) depth++;
    else if ((c === ')' || c === ']' || c === '}') && --depth === 0) return { args: splitArgs(text.slice(open + 1, i)), end: i };
  }
  return { args: splitArgs(text.slice(open + 1)), end: text.length };
}

// Text with the contents of its strings blanked out, except the {x} in an
// f-string, so that a name inside quotes is not taken for a variable.
function bare(text) {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c !== '"' && c !== "'") { out += c; continue; }
    const end = endOfString(text, i);
    const f = /(?:^|[^\w])(?:f|rf|fr)$/i.test(text.slice(Math.max(0, i - 3), i));
    out += f ? ` ${(text.slice(i, end + 1).match(/\{[^{}]*\}/g) || []).join(' ')} ` : '""';
    i = end;
  }
  return out;
}

const NAME = /(?<![\w.])(?:self\.|cls\.)?([A-Za-z_]\w*)/g;
const namesIn = (text) => [...bare(text).matchAll(NAME)].map((m) => m[1]);

// ------------------------------------------------ commands and file names
//
// A path or command line, with every variable written as \u00abname\u00bb:
// f"cd {d} && ./node" becomes "cd <d> && ./node", ["bash", p] "bash <p>".
const WRAPPER = /^(?:str|Path|pathlib\.Path|PurePath|os\.fspath|os\.path\.(?:join|abspath|expanduser|realpath|normpath)|shlex\.(?:quote|split)|repr)\s*\(/;

function render(expr, values = null, depth = 0) {
  let t = expr.trim();
  if (!t || depth > 6) return '';
  const lit = /^([rRbBuUfF]{0,2})(["'])/.exec(t);
  if (lit) {
    const open = lit[1].length;
    const end = endOfString(t, open);
    const q = t.startsWith(lit[2].repeat(3), open) ? 3 : 1;
    let s = t.slice(open + q, end - q + 1);
    if (/f/i.test(lit[1])) s = s.replace(/\{([^{}]*)\}/g, (_, e) => render(e.replace(/[!:][^\]')"]*$/, ''), values, depth + 1) || '\u00ab?\u00bb');
    const rest = t.slice(end + 1).trim();
    if (!rest) return s;
    if (rest[0] === '+') return s + render(rest.slice(1), values, depth + 1);
    if (rest[0] === '/') return `${s}/${render(rest.slice(1), values, depth + 1)}`;
    const fmt = /^\.\s*format\s*\(/.exec(rest);
    if (fmt) {
      const { args } = argsAt(rest, fmt[0].length - 1);
      let k = 0;
      return s.replace(/\{(\w*)\}/g, (_, key) => {
        const named = key && args.find((a) => new RegExp(`^${key}\\s*=`).test(a));
        return render(named ? named.slice(named.indexOf('=') + 1) : args[/^\d+$/.test(key) ? Number(key) : k++] || '', values, depth + 1);
      });
    }
    if (rest[0] === '.' ) return s;
    return /^[rRbBuUfF]{0,2}["']/.test(rest) ? s + render(rest, values, depth + 1) : s;
  }
  if (t[0] === '[' || t[0] === '(') {
    const { args, end } = argsAt(t, 0);
    const rest = t.slice(end + 1).trim();
    const inner = args.map((a) => render(a, values, depth + 1)).join(' ');
    if (rest[0] === '/') return `${inner}/${render(rest.slice(1), values, depth + 1)}`;
    if (rest[0] === '+') return `${inner} ${render(rest.slice(1), values, depth + 1)}`;
    return inner;
  }
  const join = /^(["'][^"']*["'])\s*\.\s*join\s*\(/.exec(t);
  if (join) return render(argsAt(t, join[0].length - 1).args[0] || '', values, depth + 1);
  const wrap = WRAPPER.exec(t);
  if (wrap) {
    const { args, end } = argsAt(t, wrap[0].length - 1);
    const inner = args.map((a) => render(a, values, depth + 1)).join(/join|Path/.test(wrap[0]) ? '/' : ' ');
    const rest = t.slice(end + 1).trim();
    return rest[0] === '/' ? `${inner}/${render(rest.slice(1), values, depth + 1)}` : inner;
  }
  const name = /^(?:self\.|cls\.)?([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)/.exec(t);
  if (!name) return '\u00ab?\u00bb';
  const rest = t.slice(name[0].length).trim();
  const id = name[1].replace(/\.(?:name|path)$/, '');
  const known = values?.get(id);
  // A list, path or command held in a variable is read in its place.
  const self = known && depth < 4 ? render(known, values, depth + 2) : '';
  const own = self && self !== '\u00ab?\u00bb' && self.length < 2000 ? self : `\u00ab${id}\u00bb`;
  if (rest[0] === '/') return `${own}/${render(rest.slice(1), values, depth + 1)}`;
  if (rest[0] === '+') return own + render(rest.slice(1), values, depth + 1);
  if (rest[0] === '[' || rest[0] === '(') return '\u00ab?\u00bb';
  return own;
}

export const baseName = (path) => {
  const b = path.trim().split(/[/\\]/).pop();
  return b && b.length > 1 && !/[\u00ab\s*$]/.test(b) ? b.toLowerCase() : null;
};

// ------------------------------------------------------- the four checks

// Calls that bring data in from the network, and ones that decrypt it.
const FETCH = /\b(?:requests|httpx|session|sess|scraper)\s*\.\s*(?:get|post|request)\s*\(|\burlopen\s*\(|\b(?:urllib3\.)?PoolManager\(\)\s*\.\s*request\s*\(/;
const DECRYPT = /\.\s*decrypt(?:_and_verify)?\s*\(/;
const RECEIVE = /\.\s*recv(?:from)?\s*\(/;
const RETRIEVE = /\burlretrieve\s*\(|\bwget\s*\.\s*download\s*\(/;
// Checks on a response are not its content.
const NOT_CONTENT = /\.\s*(?:status_code|ok|headers|reason|elapsed|returncode)\b|\blen\s*\(|\bhashlib\b|\bsha256\b/;

const RUN = /(?<![\w.])(?:(?:subprocess|sp)\s*\.\s*(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)|os\s*\.\s*(?:system|popen|startfile|execl[pe]*|execv[pe]*|spawn[lv][pe]*|posix_spawnp?)|asyncio\s*\.\s*create_subprocess_(?:exec|shell)|pty\s*\.\s*spawn|Popen|system|check_output|check_call)\s*\(/g;
const EXEC = /(?<![\w.])(?:exec|eval)\s*\(/g;
const INTERPRETER = '(?:(?:/usr)?(?:/local)?(?:/bin/)?(?:env\\s+)?(?:python[\\d.]*|(?:ba|z|da)?sh|node|perl|ruby|powershell(?:\\.exe)?|pwsh|cmd(?:\\.exe)?|wscript|mshta)|\u00absys\\.executable\u00bb)';
// Where a program name can stand: at the start, or after && ; | or a wrapper.
export const PROGRAM = new RegExp(`(?:^|&&|\\|\\||[;|&\\n])\\s*(?:(?:sudo(?:\\s+-\\w+)*|nohup|exec|start|setsid|env)\\s+)*(?:${INTERPRETER}\\s+(?:[-/]\\w+\\s+)*)?["']?([^\\s"';&|]+)`, 'gi');
const SHELL = /["'](?:\/(?:usr\/)?bin\/)?(?:ba|z|da|k)?sh["']|["'](?:cmd|powershell|pwsh)(?:\.exe)?["']/i;
const CONNECT = /\.\s*connect(?:_ex)?\s*\(|\bcreate_connection\s*\(|\bopen_connection\s*\(/;
const LOOPBACK_ONLY = /\bAF_UNIX\b/;

const ASSIGN = /^((?:self\.|cls\.)?[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(?::\s*[^=]{1,80})?\+?=(?!=)\s*([\s\S]+)$/;
const DEF = /^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/;
const own = (n) => n.trim().replace(/^(?:self|cls)\./, '');

// Follows data through one piece of Python. Returns [{ id, severity, line, text }].
export function findPythonAttacks(source) {
  if (!/\b(?:exec|eval|system|popen|Popen|subprocess|startfile|spawn|create_subprocess_\w+|chmod)\b/.test(source)) return [];
  const statements = pythonStatements(source);
  const found = new Map();
  const report = (id, severity, s, text = s.text) => { const old = found.get(id); if (!old || (old.severity !== 'high' && severity === 'high')) found.set(id, { id, severity, line: s.line, text }); };

  // What each function hands back or does with its parameters. Filled in on
  // the first pass, used on the later ones.
  const returns = new Map(); // name -> 'fetched' | 'file' ...
  const runsParam = new Map(); // name -> Set of positions run as code
  const savesTo = new Map(); // name -> Set of positions that name the saved file
  const files = new Set(); // names of variables holding a downloaded file's path
  const bases = new Set(); // and the file names themselves
  const attributes = new Map(); // self.name -> what it holds, seen by every method

  let connected = false; // a connection out, and standard input tied to it
  let wired = false;
  const sockets = new Set(); // names holding a socket

  for (let pass = 0; pass < 3; pass++) {
    const values = new Map(); // name -> the expression last given to it
    // A name known to be a downloaded file stays a name, so it can be matched.
    const known = { get: (n) => (files.has(n) ? undefined : values.get(n)) };
    const handles = new Map(); // file open for writing -> the path expression
    const readers = new Map(); // file open for reading -> the path expression
    const fileText = new Map(); // name -> path of the file it was read from
    let taint = new Map(attributes); // name -> what it holds: fetched, decrypted, received
    let outer = taint;
    let fn = null;

    const kindOf = (expr) => {
      if (NOT_CONTENT.test(expr)) return null;
      const b = bare(expr);
      if (RECEIVE.test(b)) return 'received';
      if (DECRYPT.test(b)) return 'decrypted';
      if (FETCH.test(b)) return 'fetched';
      for (const m of b.matchAll(/(?<![\w.])(?:self\.|cls\.)?([A-Za-z_]\w*)(\s*\()?/g)) {
        const k = m[2] ? returns.get(m[1]) : taint.get(m[1]);
        if (k && k !== 'file') return k;
      }
      return null;
    };
    const saved = (expr) => {
      const path = render(expr);
      if (!path) return;
      const v = /^\u00ab([\w.]+)\u00bb$/.exec(path);
      if (v) {
        files.add(v[1]);
        const b = baseName(render(values.get(v[1]) || ''));
        if (b) bases.add(b);
        const at = fn?.params.indexOf(v[1]) ?? -1;
        if (at >= 0) { if (!savesTo.has(fn.name)) savesTo.set(fn.name, new Set()); savesTo.get(fn.name).add(at); }
      }
      const b = baseName(path);
      if (b) bases.add(b);
    };
    const isFile = (token) => {
      const v = /^\u00ab([\w.]+)\u00bb$/.exec(token);
      if (v) return files.has(v[1]);
      const b = baseName(token);
      return Boolean(b && bases.has(b));
    };

    for (const s of statements) {
      const t = s.text;
      if (fn && s.indent <= fn.indent) { taint = outer; fn = null; }
      const def = DEF.exec(t);
      if (def) {
        const { args } = argsAt(t, def[0].length - 1);
        const params = args.map((a) => own(a.replace(/[:=][\s\S]*$/, ''))).filter((a) => !/^(?:self|cls)$/.test(a));
        if (!fn) outer = taint;
        fn = { name: def[1], params, indent: s.indent };
        taint = new Map(outer);
        for (const p of params) { taint.delete(p); values.delete(p); }
        continue;
      }
      const b = bare(t);

      if (CONNECT.test(b) && !LOOPBACK_ONLY.test(source)) connected = true;
      const dup = /\bdup2\s*\(\s*(?:self\.)?(\w+)/.exec(b);
      if (dup && (sockets.has(dup[1]) || /sock|conn|client/i.test(dup[1]))) wired = true;

      // with open(p, 'wb') as f, urlopen(u) as r:   for chunk in r.iter_content():
      for (const m of t.matchAll(/(?<![\w.])open\s*\(/g)) {
        const { args, end } = argsAt(t, m.index + m[0].length - 1);
        const mode = args.slice(1).join(' ');
        if (!/["'][rb]*[wax]\+?b?\+?["']/.test(mode)) continue;
        const after = t.slice(end + 1);
        const as = /^\s*as\s+(\w+)/.exec(after)?.[1] ?? (/^(\w+)\s*=\s*$/.exec(t.slice(0, m.index))?.[1]);
        if (as) handles.set(as, args[0]);
        const direct = /^\s*\.\s*write\s*\(/.exec(after);
        if (direct && kindOf(argsAt(after, direct[0].length - 1).args.join(','))) saved(args[0]);
      }
      const temp = /\bNamedTemporaryFile\s*\([\s\S]*\)\s*as\s+(\w+)/.exec(t) ?? /^(\w+)\s*=\s*(?:tempfile\s*\.\s*)?NamedTemporaryFile\s*\(/.exec(t);
      if (temp) handles.set(temp[1], temp[1]);
      const opened = /^(.*?)\.open\s*\(\s*["'][wax]b?["']\s*\)\s*as\s+(\w+)/.exec(t.replace(/^with\s+/, ''));
      if (opened) handles.set(opened[2], opened[1]);
      for (const m of t.matchAll(/(?<![\w.])([\w.]+\((?:[^()]|\([^()]*\))*\))\s*as\s+(\w+)/g)) {
        const k = kindOf(m[1]);
        if (k && /^(?:async\s+)?with\b/.test(t)) taint.set(m[2], k);
      }
      const loop = /^(?:async\s+)?for\s+(\w+)\s+in\s+([\s\S]+)$/.exec(t);
      if (loop) { const k = kindOf(loop[2]); if (k) taint.set(loop[1], k); else taint.delete(loop[1]); }

      // Saving what was fetched.
      for (const m of t.matchAll(/(?<![\w.])(\w+)\s*\.\s*write\s*\(/g)) {
        if (handles.has(m[1]) && kindOf(argsAt(t, m.index + m[0].length - 1).args.join(','))) saved(handles.get(m[1]));
      }
      const wrote = /^((?:self\.)?[\w.]+|Path\([\s\S]*?\)|\([\s\S]*?\))\s*\.\s*write_(?:bytes|text)\s*\(/.exec(t);
      if (wrote && kindOf(t.slice(wrote[0].length))) saved(wrote[1]);
      const copied = /\bcopyfileobj\s*\(/.exec(t);
      if (copied) {
        const { args } = argsAt(t, copied.index + copied[0].length - 1);
        if (args[1] && handles.has(args[1]) && kindOf(args[0])) saved(handles.get(args[1]));
      }
      const got = RETRIEVE.exec(t);
      if (got) { const { args } = argsAt(t, got.index + got[0].length - 1); const p = args.find((a, i) => i === 1 || /^(?:filename|out)\s*=/.test(a)); if (p) saved(p.replace(/^\w+\s*=(?!=)/, '')); }

      // Calls to the script's own helpers.
      for (const m of b.matchAll(/(?<![\w.])(?:self\.|cls\.)?([A-Za-z_]\w*)\s*\(/g)) {
        if (!savesTo.has(m[1]) && !runsParam.has(m[1])) continue;
        const at = new RegExp(`(?<![\\w])${m[1]}\\s*\\(`).exec(t);
        if (!at) continue;
        const { args } = argsAt(t, at.index + at[0].length - 1);
        for (const i of savesTo.get(m[1]) || []) if (args[i]) saved(args[i].replace(/^\w+\s*=(?!=)/, ''));
        for (const i of runsParam.get(m[1]) || []) if (args[i]) { const k = kindOf(args[i]); if (k) report(k === 'received' ? 'reverse-shell' : 'runs-fetched-code', 'high', s); }
      }

      // exec(text), eval(text), and exec(open(downloaded).read()).
      for (const m of b.matchAll(EXEC)) {
        const at = new RegExp(`(?<![\\w.])${m[0].slice(0, 4)}\\s*\\(`).exec(t);
        const arg = at && argsAt(t, at.index + at[0].length - 1).args[0];
        if (!arg) continue;
        const k = kindOf(arg);
        if (k) report('runs-fetched-code', 'high', s);
        for (const v of namesIn(arg)) {
          const i = fn ? fn.params.indexOf(v) : -1;
          if (i >= 0) { if (!runsParam.has(fn.name)) runsParam.set(fn.name, new Set()); runsParam.get(fn.name).add(i); }
        }
        const read = /(?<![\w.])open\s*\(/.exec(arg);
        const from = read ? argsAt(arg, read.index + read[0].length - 1).args[0] : /^([\w.]+)\s*\.\s*read_text\s*\(/.exec(arg)?.[1];
        if (from && isFile(render(from))) report('runs-fetched-code', 'high', s);
        const via = /^(\w+)\s*\.\s*read\s*\(/.exec(arg)?.[1];
        if (via && readers.has(via) && isFile(render(readers.get(via)))) report('runs-fetched-code', 'high', s);
        if (namesIn(arg).some((v) => taint.get(v) === undefined && fileText.has(v) && isFile(fileText.get(v)))) report('runs-fetched-code', 'high', s);
      }

      // Commands.
      for (const m of t.matchAll(RUN)) {
        const { args } = argsAt(t, m.index + m[0].length - 1);
        if (!args.length) continue;
        const list = /create_subprocess_exec|os\s*\.\s*(?:exec|spawn)l/.test(m[0]);
        const cmd = list ? args.map((a) => render(a, known)).join(' ') : render(args[0], known);
        const first = args[0];
        // Text read from a socket, run as a command.
        if (kindOf(first) === 'received') report('reverse-shell', 'high', s);
        // curl -o file URL, wget -O file URL
        for (const d of cmd.matchAll(/\b(?:curl|wget)\b[^;&|\n]*?\s(?:-\w*[oO]|--output(?:-document)?)[\s=]+["']?([^\s"';&|]+)/g)) {
          if (/^https?:/.test(d[1])) { const n = baseName(d[1].replace(/[?#].*$/, '')); if (n) bases.add(n); } else markPath(d[1]);
        }
        for (const p of cmd.matchAll(PROGRAM)) if (isFile(p[1])) report('download-and-run', 'high', s);
        for (const x of cmd.matchAll(/\bchmod\s+(?:-\w+\s+)*(?:[augo]*\+[rw]*x|0?[1-7]?[57][0-7]{2})\s+["']?([^\s"';&|]+)/g)) if (isFile(x[1])) report('download-and-run', 'medium', s);
        if (connected && SHELL.test(`"${cmd.split(/\s+/)[0]}"`) && (/std(?:in|out)\s*=\s*[\w.]*(?:sock|conn|\bs\b)/i.test(t) || (/(?:^|\s)-i(?:\s|$)/.test(cmd) || /stdin\s*=/.test(t)) && RECEIVE.test(source))) report('reverse-shell', 'high', s);
        // Standard input tied to the connection: whatever starts next obeys it.
        if (connected && wired) report('reverse-shell', 'high', s);
        // The test flags.mjs makes on each line, on a command put together from pieces.
        const rights = adminRights(cmd.slice(0, 2000));
        if (rights) report('admin-rights', rights, s);
      }
      const made = /(?<![\w.])os\s*\.\s*chmod\s*\(/.exec(t);
      if (made) {
        const { args } = argsAt(t, made.index + made[0].length - 1);
        if (args[1] && /S_I(?:EXEC|XUSR|RWXU)|0o?[1-7]?[57][0-7]{2}\b/.test(args[1]) && isFile(render(args[0]))) report('download-and-run', 'medium', s);
      }
      const madeP = /^([\w.]+)\s*\.\s*chmod\s*\(([^\n]*)\)$/.exec(t);
      if (madeP && !/^os$/.test(madeP[1]) && /S_I(?:EXEC|XUSR|RWXU)|0o?[1-7]?[57][0-7]{2}\b/.test(madeP[2]) && isFile(render(madeP[1]))) report('download-and-run', 'medium', s);

      // Assignments, last, so a = f(a) reads the old a.
      const a = ASSIGN.exec(t);
      if (a) {
        const names = a[1].split(',').map(own);
        const k = kindOf(a[2]);
        const path = names.length === 1 ? render(a[2]) : '';
        const read = /(?<![\w.])open\s*\(/.exec(a[2]);
        for (const n of names) {
          if (k) taint.set(n, k); else if (!/^\S+\s*\+=/.test(t)) taint.delete(n);
          if (k && /^(?:self|cls)\./.test(a[1])) attributes.set(n, k);
          if (/\bsocket\s*\(|\bcreate_connection\s*\(|\.\s*accept\s*\(/.test(bare(a[2]))) sockets.add(n);
          values.set(n, a[2]);
          if (read) fileText.set(n, render(argsAt(a[2], read.index + read[0].length - 1).args[0] || ''));
          else fileText.delete(n);
        }
        // q = str(p), q = p, and p = download(url)
        if (/^\u00ab[\w.]+\u00bb$/.test(path) && isFile(path)) files.add(names[0]);
        const call = /^(?:self\.|cls\.)?([A-Za-z_]\w*)\s*\(/.exec(a[2]);
        if (call && returns.get(call[1]) === 'file') files.add(names[0]);
      }
      const readAs = /^\s*with\s+open\s*\(/.exec(t);
      if (readAs) {
        const { args, end } = argsAt(t, readAs[0].length - 1);
        const as = /^\s*as\s+(\w+)/.exec(t.slice(end + 1))?.[1];
        if (as && !handles.has(as)) readers.set(as, args[0]);
        else if (as && !/["'][rb]*[wax]/.test(args.slice(1).join(' '))) { handles.delete(as); readers.set(as, args[0]); }
      }
      if (a) { const r = /^(\w+)\s*\.\s*read\s*\(/.exec(a[2]); if (r && readers.has(r[1])) fileText.set(own(a[1]), render(readers.get(r[1]))); }

      const ret = /^return\s+([\s\S]+)$/.exec(t);
      if (ret && fn) {
        const k = kindOf(ret[1]);
        const path = render(ret[1]);
        if (k) returns.set(fn.name, k);
        else if (/^\u00ab[\w.]+\u00bb$/.test(path) && isFile(path)) returns.set(fn.name, 'file');
      }
    }
    function markPath(token) { const v = /^\u00ab([\w.]+)\u00bb$/.exec(token); if (v) files.add(v[1]); const n = baseName(token); if (n) bases.add(n); }
  }
  return [...found.values()];
}

// Python code blocks in Markdown, each with the line it starts on. A block
// with no language named is read as Python when it plainly imports something.
function pythonBlocks(text) {
  const out = [];
  let open = null;
  text.split('\n').forEach((raw, i) => {
    const m = /^[ \t>]{0,12}(`{3,}|~{3,})[ \t]*([\w+-]*)/.exec(raw);
    if (!open) {
      if (m) open = { mark: m[1], lang: m[2].toLowerCase(), at: i + 1, lines: [] };
      return;
    }
    if (m && m[1][0] === open.mark[0] && m[1].length >= open.mark.length && !m[2]) {
      const code = open.lines.join('\n');
      if (/^(?:python[\d.]*|py|py3)$/.test(open.lang) || (!open.lang && /^\s*(?:import|from)\s+[\w.]+/m.test(code))) out.push({ code, at: open.at });
      open = null;
      return;
    }
    open.lines.push(raw.replace(/\r$/, ''));
  });
  return out;
}

const ADMIN_WHY = RULES.find((r) => r.id === 'admin-rights').why;
const WHY = {
  'admin-rights': { high: ADMIN_WHY, medium: `${ADMIN_WHY} ${ADMIN_SETUP_NOTE}` },
  'download-and-run': {
    high: 'A script downloads a file and then runs it, so whoever controls the download controls the machine. Nothing in the skill shows what that file does.',
    medium: 'A script downloads a file and marks it as a program. Cleat did not see it being run, so check what it is and what uses it.',
  },
  'runs-fetched-code': { high: 'A script fetches or decrypts text and runs it as code, so what it really does cannot be read in the skill.' },
  'reverse-shell': { high: 'Opens a remote control channel to another machine: a script connects out and runs what the other side sends in a shell.' },
};

export function pythonAttackFindings(files) {
  const findings = [];
  for (const f of files) {
    if (f.kind !== 'text') continue;
    const parts = PYTHON.test(f.path) || /^#![^\n]{0,80}\bpython/.test(f.text) ? [{ code: f.text.replace(/\r\n/g, '\n'), at: 0 }]
      : MARKDOWN.test(f.path) ? pythonBlocks(f.text) : [];
    const best = new Map();
    for (const { code, at } of parts) {
      for (const hit of findPythonAttacks(code)) {
        if (hit.id === 'admin-rights') { // already reported by its line, at least as strongly
          const seen = adminRights(parts.map((p) => p.code).join('\n').slice(0, 200000));
          if (seen === 'high' || seen === hit.severity) continue;
        }
        const old = best.get(hit.id);
        if (!old || (old.severity !== 'high' && hit.severity === 'high')) best.set(hit.id, { ...hit, line: hit.line + at });
      }
    }
    for (const h of best.values()) {
      findings.push({ id: h.id, severity: h.severity, file: f.path, line: h.line, excerpt: excerpt(h.text.replace(/\s+/g, ' '), 160), why: WHY[h.id][h.severity] });
    }
  }
  return findings;
}
