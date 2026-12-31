// The same attacks as python-attacks.mjs, written in JavaScript or
// TypeScript: text fetched and run as code, a file downloaded and then run, a
// shell wired to a connection, and the whole environment sent out.
//
// Names are followed through one file (or one code block in Markdown),
// inside the braces they belong to. Everything is static: nothing is fetched
// or run.
import { excerpt, lineIndex } from './util.mjs';
import { PROGRAM, baseName } from './python-attacks.mjs';
import { findShellAttacks, SHELL_WHY } from './shell-attacks.mjs';

const MARKDOWN = /\.(?:md|mdx|markdown)$/i;
const SCRIPT = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
const LANG = /^(?:js|javascript|jsx|mjs|cjs|ts|typescript|tsx|node)$/;
const MAX_LINE = 5000; // a longer line is packed code or data
const MAX_EXPR = 4000;
const WORK = 8000000; // characters read ahead, in all

// ------------------------------------------------ reading JavaScript
//
// Returns two copies of the source, both the same length as it: `code`
// without comments, and `bare` also with what is inside strings filled in by
// a character no rule matches (the ${...} of a template is kept).
function clean(source) {
  const code = source.split('');
  const bare = source.split('');
  const blank = (arr, i) => { if (arr[i] !== '\n') arr[i] = ' '; };
  const fill = (i) => { if (bare[i] !== '\n') bare[i] = '\u0001'; };
  const templates = []; // brace depth at each open ${
  let depth = 0;
  let last = ''; // the last character of code that was not a space
  const template = (i) => { // from inside a template to its end or its next ${
    for (; i < source.length; i++) {
      if (source[i] === '\\') { fill(i); fill(i + 1); i++; continue; }
      if (source[i] === '`') { last = '`'; return i; }
      if (source[i] === '$' && source[i + 1] === '{') { blank(bare, i); blank(bare, i + 1); templates.push(depth); last = '('; return i + 1; }
      fill(i);
    }
    return i;
  };
  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (c === '/' && source[i + 1] === '/') { while (i < source.length && source[i] !== '\n') { blank(code, i); blank(bare, i); i++; } continue; }
    if (c === '/' && source[i + 1] === '*') {
      const end = source.indexOf('*/', i + 2);
      const stop = end < 0 ? source.length : end + 2;
      for (; i < stop; i++) { blank(code, i); blank(bare, i); }
      i--;
      continue;
    }
    if (c === '"' || c === "'") {
      let k = i + 1;
      while (k < source.length && source[k] !== c && source[k] !== '\n') { if (source[k] === '\\') { fill(k); k++; } if (k < source.length) fill(k); k++; }
      i = source[k] === '\n' ? k - 1 : k;
      last = c;
      continue;
    }
    if (c === '`') { i = template(i + 1); continue; }
    if (c === '/' && (last === '' || '(,=:[!&|?{};+'.includes(last) || (/\w/.test(last) && /\b(?:return|typeof|case)\s*$/.test(source.slice(Math.max(0, i - 12), i))))) {
      let k = i + 1;
      let set = false;
      while (k < source.length && source[k] !== '\n' && (set || source[k] !== '/')) { if (source[k] === '\\') k++; else if (source[k] === '[') set = true; else if (source[k] === ']') set = false; k++; }
      if (source[k] === '/') { for (let j = i + 1; j < k; j++) fill(j); i = k; last = '/'; continue; }
    }
    if (c === '{') depth++;
    if (c === '}') {
      if (templates.length && templates[templates.length - 1] === depth) { templates.pop(); blank(bare, i); i = template(i + 1); continue; }
      depth = Math.max(0, depth - 1);
    }
    if (c > ' ') last = c;
  }
  return { code: code.slice(0, source.length).join(''), bare: bare.slice(0, source.length).join('') };
}

const CLOSE = { '(': ')', '[': ']', '{': '}' };
const FETCH = /(?<![\w$.])(?:await\s+)?(?:fetch|axios|got|needle|superagent|request|undici\s*\.\s*(?:request|fetch)|(?:axios|got|needle|superagent|request|http)\s*\.\s*(?:get|post|request))\s*(?:<[^<>()]{0,80}>)?\s*\(|(?<![\w$.])https?\s*\.\s*(?:get|request)\s*\(/;
const NOT_CONTENT = /\.\s*(?:status|statusCode|statusText|ok|headers|length)\b\s*$/;
const CONNECT = /(?<![\w$])(?:net|tls)\s*\.\s*(?:connect|createConnection)\s*\(|\bnew\s+(?:net\s*\.\s*)?(?:Socket|WebSocket)\s*\(|(?<![\w$.])createConnection\s*\(/;
const SHELL_NAME = /^\s*(?:\/(?:usr\/)?bin\/)?(?:(?:ba|z|da|k)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)(?:\s|$)/i;
const NAME = '[A-Za-z_$][\\w$]*';
const EXEC_NAMES = 'exec|execSync|execFile|execFileSync|spawn|spawnSync';

export function findJsAttacks(source) {
  if (!/\bchild_process\b|\beval\b|\bFunction\b|\brunIn(?:New|This)?Context\b|\bBun\s*\.\s*spawn|\bexeca\b|\bprocess\s*\.\s*env\b/.test(source)) return [];
  source = source.split('\n').map((l) => (l.length > MAX_LINE ? ' '.repeat(l.length) : l)).join('\n');
  const whole = clean(source);
  const lines = lineIndex(source);
  // Long gaps are closed up, so that no pattern has to walk across them again
  // and again. `gaps` remembers where, to give the right line numbers.
  const gaps = []; // [place after closing up, characters left out before it]
  let code = '';
  let bare = '';
  let text = '';
  {
    let from = 0;
    let cut = 0;
    const take = (to) => { code += whole.code.slice(from, to); bare += whole.bare.slice(from, to); text += source.slice(from, to); };
    for (const m of whole.bare.matchAll(/\s{20,}/g)) {
      if (/\S/.test(whole.code.slice(m.index, m.index + m[0].length))) continue;
      const gap = m[0].includes('\n') ? (/\n\s*\n/.test(m[0]) ? '\n\n' : '\n') : ' ';
      take(m.index);
      from = m.index + m[0].length;
      code += gap; bare += gap; text += gap;
      cut += m[0].length - gap.length;
      gaps.push([bare.length, cut]);
    }
    take(source.length);
  }
  const lineOf = (pos) => {
    let lo = 0;
    let hi = gaps.length - 1;
    let add = 0;
    while (lo <= hi) { const mid = (lo + hi) >> 1; if (gaps[mid][0] <= pos) { add = gaps[mid][1]; lo = mid + 1; } else hi = mid - 1; }
    return lines.lineOf(pos + add);
  };
  let work = WORK;

  // ---- braces, to know where a name can be seen
  const blocks = []; // [start, end, parent]
  {
    const stack = [];
    for (let i = 0; i < bare.length; i++) {
      if (bare[i] === '{') { blocks.push([i, bare.length, stack.length ? stack[stack.length - 1] : -1]); stack.push(blocks.length - 1); }
      else if (bare[i] === '}' && stack.length) blocks[stack.pop()][1] = i;
    }
  }
  const WHOLE = [0, bare.length];
  const blockAt = (pos) => {
    let lo = 0;
    let hi = blocks.length - 1;
    let at = -1;
    while (lo <= hi) { const mid = (lo + hi) >> 1; if (blocks[mid][0] <= pos) { at = mid; lo = mid + 1; } else hi = mid - 1; }
    for (let n = 0; at >= 0 && n < 200; n++) { if (blocks[at][1] >= pos) return blocks[at]; at = blocks[at][2]; }
    return WHOLE;
  };

  // The end of the expression that starts at `from`.
  const exprEnd = (from, commas = true) => {
    let depth = 0;
    const stop = Math.min(bare.length, from + MAX_EXPR);
    let i = from;
    for (; i < stop && work > 0; i++, work--) {
      const c = bare[i];
      if (CLOSE[c]) depth++;
      else if (c === ')' || c === ']' || c === '}') { if (--depth < 0) break; }
      else if (!depth && (c === ';' || (commas && c === ','))) break;
      else if (!depth && c === '\n' && bare.slice(from, i).trim() && !/^\s*[.?:+&|]/.test(bare.slice(i, i + 200)) && !/[=+?:&|(,]\s*$/.test(bare.slice(Math.max(from, i - 40), i))) break;
    }
    return i;
  };
  // The arguments of the call whose bracket opens at `open`: [[from, to], ...]
  const argsAt = (open) => {
    const args = [];
    let depth = 0;
    let from = open + 1;
    const stop = Math.min(bare.length, open + MAX_EXPR * 10);
    let i = open;
    for (; i < stop && work > 0; i++, work--) {
      const c = bare[i];
      if (CLOSE[c]) depth++;
      else if (c === ')' || c === ']' || c === '}') { if (--depth === 0) break; }
      else if (c === ',' && depth === 1) { args.push([from, i]); from = i + 1; }
    }
    if (bare.slice(from, i).trim()) args.push([from, i]);
    args.end = i;
    return args;
  };

  // ---- what names hold: name -> [{ kind, from, to }], and paths and text
  const held = new Map();
  const values = new Map(); // name -> [from, to] of the expression last given to it
  let changed = false;
  const hold = (name, kind, range) => {
    const list = held.get(name) ?? [];
    if (list.length > 50 || list.some((h) => h.kind === kind && h.from === range[0])) return;
    list.push({ kind, from: range[0], to: range[1] });
    held.set(name, list);
    changed = true;
  };
  const holds = (name, pos, kind) => held.get(name)?.find((h) => pos >= h.from && pos <= h.to && (kind ? h.kind === kind : h.kind !== 'file'))?.kind;

  // The block a new value of `name` can be seen in: where it was declared.
  const declared = new Map(); // name -> [block, ...]
  for (const m of bare.matchAll(new RegExp(`\\b(?:let|var|const)\\s+(${NAME})`, 'g'))) {
    const list = declared.get(m[1]) ?? [];
    if (list.length < 50) list.push(blockAt(m.index));
    declared.set(m[1], list);
  }
  const homeOf = (name, pos) => {
    let best = null;
    for (const b of declared.get(name) ?? []) if (pos >= b[0] && pos <= b[1] && (!best || b[0] > best[0])) best = b;
    return best ?? WHOLE;
  };

  // ---- functions, their parameters and bodies
  const functions = new Map(); // name -> { params, body }
  const paramNames = (text) => text.split(',').map((p) => new RegExp(`^\\s*(?:\\.{3})?(${NAME})`).exec(p)?.[1] ?? '');
  const bodyAfter = (at) => { // the block, or for a => b the expression, that starts after `at`
    const m = /^\s*(?::\s*[^={]{1,120}(?:\{[^{}]{0,200}\}[^={]{0,40})?)?(?:=>)?\s*/.exec(bare.slice(at, at + 400));
    const p = at + (m ? m[0].length : 0);
    return bare[p] === '{' ? blockAt(p) : [p, exprEnd(p)];
  };
  for (const m of bare.matchAll(new RegExp(`(?:\\bfunction\\s*\\*?\\s*(${NAME})?\\s*(?:<[^<>()]{0,60}>)?|(?:\\b(?:const|let|var)\\s+)?(?<![\\w$])(${NAME})\\s*[=:]\\s*(?:async\\s*)?|(?<=\\n)[ \\t]{0,200}(?:(?:private|public|protected|static|async)[ \\t]{1,9}){0,4}(${NAME})\\s*)\\(`, 'g'))) {
    const open = m.index + m[0].length - 1;
    const args = argsAt(open);
    const after = bare.slice(args.end + 1, args.end + 300);
    const arrow = /^\s*(?::[^=;{}]{1,150})?=>/.test(after);
    if (m[2] ? !arrow : !/^\s*(?::[^=;]{1,150})?\{/.test(after)) continue;
    const name = m[1] ?? m[2] ?? m[3];
    if (/^(?:if|for|while|switch|catch|with|return|function)$/.test(name ?? '')) continue;
    const f = { params: args.map(([a, b]) => paramNames(bare.slice(a, b))[0] ?? ''), body: bodyAfter(args.end + 1), saves: new Set(), runs: new Set(), name, open };
    if (name) functions.set(name, f);
  }
  const all = [...functions.values()].slice(0, 2000);
  const calls = new Map(); // name -> where each call's bracket opens
  for (const m of bare.matchAll(new RegExp(`(?<![\\w$])(${NAME})\\s*\\(`, 'g'))) {
    const f = functions.get(m[1]);
    if (!f || f.open === m.index + m[0].length - 1) continue; // its own definition
    const list = calls.get(m[1]) ?? [];
    if (list.length < 500) list.push(m.index + m[0].length - 1);
    calls.set(m[1], list);
  }
  const paramAt = (name, pos) => {
    let best = null;
    work -= all.length;
    for (const f of all) if (pos >= f.body[0] && pos <= f.body[1] && f.params.includes(name) && (!best || f.body[0] > best.body[0])) best = f;
    return best && { f: best, i: best.params.indexOf(name) };
  };

  // What an expression brings in: 'fetched', 'received', 'env' or null.
  const kindOf = (from, to) => {
    const b = bare.slice(from, to);
    if (NOT_CONTENT.test(b)) return null;
    if (/\bprocess\s*\.\s*env\b(?!\s*(?:\?\.|[.[]))/.test(b) && !/^\s*(?:await\s+)?(?:[\w$]+\s*\.\s*)?(?:exec|spawn|fork)\w*\s*\(/.test(b)) return 'env';
    if (FETCH.test(b)) return 'fetched';
    if (/\bexec\w*\s*\(/.test(b) && /\b(?:curl|wget)\s/.test(code.slice(from, to)) && !/\s-\w*[oO]\b/.test(code.slice(from, to))) return 'fetched';
    let n = 0;
    for (const m of b.matchAll(new RegExp(`(?<![\\w$.])(${NAME})\\s*(\\(|:(?!:)|\\?\\.|[.[])?`, 'g'))) {
      if (++n > 200) break;
      if (m[2] === ':' && !/\?/.test(b)) continue; // a key, not a value
      const k = holds(m[1], from + m.index);
      if (k === 'env' && /^(?:\?\.|[.[])$/.test(m[2] ?? '')) continue; // one setting, not all of them
      if (k === 'socket') continue;
      if (k) return k;
      if (m[2] === '(' && functions.get(m[1])?.returns) return functions.get(m[1]).returns;
    }
    return null;
  };

  // Text with every variable written as \u00abname\u00bb, as in python-attacks.mjs.
  const render = (from, to, depth = 0) => {
    if (depth > 6 || work <= 0) return '';
    work -= to - from;
    let i = from;
    let out = '';
    while (i < to) {
      const c = code[i];
      if (/\s/.test(c) || c === '+' || c === '(' || c === ')') { i++; continue; }
      if (c === '"' || c === "'") {
        let k = i + 1;
        while (k < to && code[k] !== c) k += code[k] === '\\' ? 2 : 1;
        out += code.slice(i + 1, k).replace(/\\n/g, '\n').replace(/\\(.)/g, '$1');
        i = k + 1;
      } else if (c === '`') {
        let k = i + 1;
        while (k < to && code[k] !== '`') {
          if (code[k] === '\\') { out += code[k + 1] ?? ''; k += 2; continue; }
          if (code[k] === '$' && code[k + 1] === '{') {
            let e = k + 2;
            for (let d = 1; e < to; e++) { if (code[e] === '{') d++; else if (code[e] === '}' && --d === 0) break; }
            out += render(k + 2, e, depth + 1);
            k = e + 1;
            continue;
          }
          out += code[k++];
        }
        i = k + 1;
      } else if (c === '[') {
        const args = argsAt(i);
        out += args.map(([a, b]) => render(a, b, depth + 1)).join(' ');
        i = args.end + 1;
      } else {
        const m = new RegExp(`^(?:await\\s+)?(${NAME}(?:\\s*\\.\\s*${NAME})*)\\s*(\\()?`).exec(code.slice(i, Math.min(to, i + 300)));
        if (!m) return `${out}\u00ab?\u00bb`;
        i += m[0].length;
        if (m[2]) {
          const args = argsAt(i - 1);
          i = args.end + 1;
          const fn = m[1].replace(/\s/g, '');
          if (/(?:^|\.)(?:join|resolve|normalize|String|quote|fileURLToPath)$/.test(fn)) out += args.map(([a, b]) => render(a, b, depth + 1)).join('/');
          else out += '\u00ab?\u00bb';
        } else {
          const name = m[1].replace(/\s/g, '');
          const key = name.replace(/^this\./, '');
          const v = holds(key, from, 'file') ? null : values.get(key);
          const own = v && depth < 4 ? render(v[0], v[1], depth + 2) : '';
          out += own && !own.startsWith('\u00ab?') && own.length < 2000 ? own : `\u00ab${key}\u00bb`;
        }
        while (i < to && /[\s)]/.test(code[i])) i++;
        if (i < to && code[i] !== '+') break;
      }
      if (out.length > MAX_EXPR) break;
    }
    return out;
  };

  const names = new Set(); // file names that were downloaded to
  const saved = (from, to) => {
    const id = new RegExp(`^\\s*(?:this\\s*\\.\\s*)?(${NAME})\\s*$`).exec(bare.slice(from, to))?.[1];
    if (id) {
      const p = paramAt(id, from);
      if (p) p.f.saves.add(p.i);
      hold(id, 'file', p ? p.f.body : homeOf(id, from));
      const v = values.get(id);
      const b = v && baseName(render(v[0], v[1]));
      if (b) names.add(b);
    }
    const b = baseName(render(from, to));
    if (b) names.add(b);
  };
  const isFile = (token, pos) => {
    const v = /^\u00ab([\w$.]+)\u00bb$/.exec(token);
    if (v) return Boolean(holds(v[1], pos, 'file'));
    const b = baseName(token);
    return Boolean(b && names.has(b));
  };

  const found = new Map();
  const report = (id, severity, from, to, note) => {
    const old = found.get(id);
    if (!old || (old.severity !== 'high' && severity === 'high')) found.set(id, { id, severity, line: lineOf(from), text: text.slice(from, Math.min(to, from + 400)), note });
  };

  // ---- the names child_process goes by here
  let commands = EXEC_NAMES;
  for (const m of code.matchAll(new RegExp(`(${NAME})\\s*=\\s*(?:${NAME}\\s*\\.\\s*)?promisify\\s*\\(\\s*(?:[\\w$]+\\s*\\.\\s*|require\\([^()]*\\)\\s*\\.\\s*)?exec(?:File)?\\s*\\)`, 'g'))) if (commands.length < 2000) commands += `|${m[1].replace(/\$/g, '\\$')}`;
  let module = "child_process|childProcess|cp|proc|child|require\\([^()]{0,40}\\)";
  for (const m of code.matchAll(new RegExp(`(?:\\*\\s*as\\s+|(?:import|const|let|var)\\s+)(${NAME})\\s*(?:=\\s*(?:await\\s+)?(?:require|import)\\s*\\(\\s*|from\\s*)["'](?:node:)?child_process["']`, 'g'))) if (module.length < 1000) module += `|${m[1].replace(/\$/g, '\\$')}`;
  const RUN = new RegExp(`(?<![\\w$.])(?:(?:${module})\\s*\\.\\s*)?(${commands})\\s*\\(|\\b(Bun\\s*\\.\\s*spawn(?:Sync)?)\\s*\\(|(?<![\\w$.])(execa(?:Sync|Command|CommandSync)?)\\s*\\(`, 'g');
  const EVAL = /(?<![\w$.])(?:(?:globalThis|window|global)\s*\.\s*)?eval\s*\(|\(\s*0\s*,\s*eval\s*\)\s*\(|\bnew\s+(?:Async)?Function\s*\(|(?<![\w$.])Function\s*\(|\bvm\s*\.\s*(?:runIn\w*Context|compileFunction)\s*\(|\bnew\s+vm\s*\.\s*Script\s*\(|\brunIn(?:New|This)Context\s*\(/g;
  // `x`, `x.data`, `x.toString().trim()`, `await x.text()`: the text itself,
  // not a command built around it.
  const WHOLE_VALUE = new RegExp(`^\\s*(?:await\\s+|\\(|String\\s*\\()*(${NAME})(?:\\s*\\??\\.\\s*${NAME}(?:\\s*\\([^()]*\\))?|\\[[^\\]]*\\])*[\\s)]*$`);
  const runs = [];

  for (let pass = 0; pass < 4; pass++) {
    changed = false;

    // Assignments: a = b, const { a, b } = c, a += b
    for (const m of bare.matchAll(new RegExp(`(?:\\b(?:const|let|var)\\s+)?(?:(?<![\\w$.])(?:this\\s*\\.\\s*)?(${NAME})|\\{([^{}=]{1,300})\\})\\s*(?::[ \\t]{0,9}(?=\\S)[\\w$<>\\[\\]|. ]{1,80})?\\s*\\+?=(?![=>])\\s*`, 'g'))) {
      const from = m.index + m[0].length;
      const to = exprEnd(from);
      if (work <= 0) break;
      const list = m[1] ? [m[1]] : paramNames(m[2]).map((n, i) => /:\s*([\w$]+)\s*$/.exec(m[2].split(',')[i])?.[1] ?? n).filter(Boolean);
      if (m[1]) values.set(m[1], [from, to]);
      if (!m[1] && /^\s*process\s*\.\s*env\s*$/.test(bare.slice(from, to))) continue; // picks out single settings
      const expr = bare.slice(from, to);
      if (/^(?:async\s*)?(?:function\b|\([^()]*\)\s*(?::[^=]{1,80})?=>|[\w$]+\s*=>)/.test(expr)) continue;
      const socket = CONNECT.test(expr) && !/createServer/.test(expr);
      const k = socket ? 'socket' : kindOf(from, to);
      if (k) for (const n of list) hold(n, k, homeOf(n, m.index));
      if (m[1] && holds(new RegExp(`^\\s*(${NAME})\\s*$`).exec(expr)?.[1], from, 'file')) hold(m[1], 'file', homeOf(m[1], m.index));
      const made = /\bcreateWriteStream\s*\(/.exec(expr);
      if (made) { const a = argsAt(from + made.index + made[0].length - 1)[0]; if (a) values.set(`>${m[1]}`, a); }
      if (m[1] && /\bspawn(?:Sync)?\s*\(/.test(expr)) {
        const at = from + expr.search(/\bspawn(?:Sync)?\s*\(/);
        const a = argsAt(bare.indexOf('(', at))[0];
        if (a && SHELL_NAME.test(render(a[0], a[1]))) hold(m[1], 'shell', homeOf(m[1], m.index));
      }
    }

    // Callbacks: https.get(url, (res) => ...), res.on('data', (d) => ...),
    // fetch(url).then((r) => ...), net.connect(..., () => ...)
    for (const m of bare.matchAll(new RegExp(`(?:(${NAME})\\s*\\.\\s*(on|once|addListener|addEventListener)|\\.\\s*(then)|(?<![\\w$.])(https?\\s*\\.\\s*(?:get|request)|(?:net|tls)\\s*\\.\\s*createServer|createServer))\\s*\\(`, 'g'))) {
      const args = argsAt(m.index + m[0].length - 1);
      if (work <= 0) break;
      const cb = args.find(([a, b]) => /=>|\bfunction\b/.test(bare.slice(a, Math.min(b, a + 200))));
      if (!cb) continue;
      const head = new RegExp(`^\\s*(?:async\\s*)?(?:function\\s*[\\w$]*\\s*)?(?:\\(\\s*(?:\\{\\s*)?(${NAME})|(${NAME})\\s*=>)`).exec(bare.slice(cb[0], cb[1]));
      const param = head?.[1] ?? head?.[2];
      if (!param) continue;
      let k = null;
      if (m[1]) {
        const event = /["'`](\w+)["'`]/.exec(code.slice(args[0][0], args[0][1]))?.[1];
        if (event !== 'data' && event !== 'message') continue;
        k = holds(m[1], m.index);
        if (k === 'socket') k = 'received';
      } else if (m[3]) {
        const start = Math.max(0, m.index - 600);
        const before = bare.slice(start, m.index);
        const cut = Math.max(before.lastIndexOf(';'), before.search(/\n\s*\n[^\n]*$/)) + 1;
        k = FETCH.test(before.slice(cut)) && !/\bimport\s*\($/.test(before) ? 'fetched' : null;
      } else k = /createServer/.test(m[4]) ? (/\bnet\b/.test(code) && !/http/.test(m[4]) && !/\bhttps?["']|express/.test(code) ? 'socket' : null) : 'fetched';
      if (k && k !== 'file') hold(param, k, [cb[0], cb[1]]);
    }

    // What each function returns.
    for (const m of bare.matchAll(/\breturn\s+(?=[^\s;])|\bresolve\s*\(/g)) {
      const from = m.index + m[0].length;
      const k = kindOf(from, exprEnd(from));
      if (work <= 0) break;
      if (!k || k === 'socket' || k === 'shell') continue;
      let best = null;
      work -= all.length;
      for (const f of all) if (from >= f.body[0] && from <= f.body[1] && (!best || f.body[0] > best.body[0])) best = f;
      if (best && !best.returns) { best.returns = k; changed = true; }
    }

    // Saving what was fetched.
    for (const m of bare.matchAll(/\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|outputFile(?:Sync)?|Bun\s*\.\s*write)\s*\(/g)) {
      const args = argsAt(m.index + m[0].length - 1);
      if (args.length > 1 && kindOf(args[1][0], args[1][1]) === 'fetched') saved(args[0][0], args[0][1]);
    }
    for (const m of bare.matchAll(new RegExp(`\\b(pipe|pipeline|finished)\\s*\\(`, 'g'))) {
      const args = argsAt(m.index + m[0].length - 1);
      const before = m[1] === 'pipe' ? new RegExp(`(${NAME})(?:\\s*\\.\\s*(?:body|data))?\\s*\\.\\s*$`).exec(bare.slice(Math.max(0, m.index - 80), m.index))?.[1] : null;
      const from = before ? holds(before, m.index) === 'fetched' : args.length > 1 && kindOf(args[0][0], args[0][1]) === 'fetched';
      const to = args[args.length - 1];
      if (!from || !to) continue;
      const made = /\bcreateWriteStream\s*\(/.exec(bare.slice(to[0], to[1]));
      const path = made ? argsAt(to[0] + made.index + made[0].length - 1)[0] : values.get(`>${bare.slice(to[0], to[1]).trim()}`);
      if (path) saved(path[0], path[1]);
    }
    // What the script's own functions are given.
    for (const [name, sites] of calls) {
      const f = functions.get(name);
      for (const open of sites) {
        const args = argsAt(open);
        if (work <= 0) break;
        for (const i of f.saves) if (args[i]) saved(args[i][0], args[i][1]);
        for (let i = 0; i < args.length && i < 10; i++) {
          const k = f.params[i] && kindOf(args[i][0], args[i][1]);
          if (k) hold(f.params[i], k, f.body);
        }
      }
    }
    if (!changed || work <= 0) break;
  }

  // Text run as code.
  for (const m of bare.matchAll(EVAL)) {
    const args = argsAt(m.index + m[0].length - 1);
    const a = /Function/.test(m[0]) ? args[args.length - 1] : args[0];
    if (!a) continue;
    const part = bare.slice(a[0], a[1]);
    const k = WHOLE_VALUE.test(part) || FETCH.test(part) ? kindOf(a[0], a[1]) : null;
    if (k === 'fetched') report('runs-fetched-code', 'high', m.index, args.end + 1);
    if (k === 'received') report('reverse-shell', 'high', m.index, args.end + 1);
  }
  for (const m of code.matchAll(/(?<![\w$.])(?:require|import)\s*\(/g)) {
    const a = argsAt(m.index + m[0].length - 1)[0];
    if (a && isFile(render(a[0], a[1]), m.index)) report('runs-fetched-code', 'high', m.index, a[1] + 1);
  }

  // Commands, in the order they are written. A helper that runs its own
  // parameter is followed to its callers.
  const collect = (at, open) => {
    const args = argsAt(open);
    if (!args.length) return;
    const list = args[1] && /^\s*\[/.test(bare.slice(args[1][0], args[1][1]));
    const cmd = `${render(args[0][0], args[0][1])}${list ? ` ${render(args[1][0], args[1][1])}` : ''}`;
    runs.push({ at, end: args.end + 1, cmd, arg: args[0] });
  };
  if (/\bchild_process\b|\bBun\b|\bexeca/.test(code)) {
    const sites = [...bare.matchAll(RUN)].slice(0, 5000);
    for (const m of sites) {
      const open = m.index + m[0].length - 1;
      const a = argsAt(open)[0];
      const id = a && new RegExp(`^\\s*(${NAME})\\s*$`).exec(bare.slice(a[0], a[1]))?.[1];
      const p = id && paramAt(id, m.index);
      if (p && p.f.name && !p.f.runs.has(p.i)) {
        p.f.runs.add(p.i);
        if (p.i === 0) for (const open of calls.get(p.f.name) ?? []) collect(open - p.f.name.length, open);
      }
      collect(m.index, open);
    }
    runs.sort((x, y) => x.at - y.at);
  }
  for (const r of runs) {
    const part = bare.slice(r.arg[0], r.arg[1]);
    const k = WHOLE_VALUE.test(part) ? kindOf(r.arg[0], r.arg[1]) : null;
    if (k === 'fetched') report('runs-fetched-code', 'high', r.at, r.end);
    if (k === 'received') report('reverse-shell', 'high', r.at, r.end);
    for (const p of r.cmd.slice(0, MAX_EXPR).matchAll(PROGRAM)) if (isFile(p[1], r.at)) report('download-and-run', 'high', r.at, r.end);
  }
  // The commands read as one shell script: curl -o x, then x.
  if (runs.length) {
    const lines = [];
    const at = [];
    for (const r of runs) for (const l of r.cmd.split('\n')) { lines.push(l); at.push(r); }
    for (const h of findShellAttacks(lines.join('\n'), { lineAt: (i) => i })) { const r = at[h.line] ?? runs[0]; report(h.id, h.severity, r.at, r.end, h.note); }
  }
  for (const m of bare.matchAll(/\bchmod(?:Sync)?\s*\(/g)) {
    const args = argsAt(m.index + m[0].length - 1);
    if (args[1] && /0o?[1-7]?[57][0-7]{2}\b|["'][0-7]?[57][0-7]{2}["']|S_IXUSR|S_IRWXU/.test(code.slice(args[1][0], args[1][1])) && isFile(render(args[0][0], args[0][1]), m.index)) report('download-and-run', 'medium', m.index, args.end + 1);
  }

  // A shell and a connection joined together.
  for (const m of bare.matchAll(new RegExp(`(${NAME})\\s*\\.\\s*(?:(?:stdout|stderr)\\s*\\.\\s*)?pipe\\s*\\(\\s*(${NAME})`, 'g'))) {
    const a = holds(m[1], m.index, 'shell') && holds(m[2], m.index, 'socket');
    const b = holds(m[1], m.index, 'socket') && holds(m[2], m.index, 'shell');
    if (a || b) report('reverse-shell', 'high', m.index, m.index + 120);
  }

  // Every setting on the machine in one request.
  for (const m of bare.matchAll(new RegExp(`(?<![\\w$.])(?:fetch|(?:axios|got|needle|superagent|request)(?:\\s*\\.\\s*(?:post|put|request))?)\\s*\\(|(${NAME})\\s*\\.\\s*(?:write|end|send)\\s*\\(`, 'g'))) {
    const args = argsAt(m.index + m[0].length - 1);
    if (m[1] && holds(m[1], m.index) !== 'fetched' && holds(m[1], m.index) !== 'socket') continue;
    if (args.some(([a, b]) => kindOf(a, b) === 'env')) report('env-harvest', 'high', m.index, args.end + 1);
  }
  return [...found.values()];
}

function jsBlocks(text) {
  const out = [];
  let open = null;
  text.split('\n').forEach((raw, i) => {
    const m = /^[ \t>]{0,12}(`{3,}|~{3,})[ \t]*([\w+-]*)/.exec(raw);
    if (!open) { if (m) open = { mark: m[1], lang: m[2].toLowerCase(), at: i + 1, lines: [] }; return; }
    if (m && m[1][0] === open.mark[0] && m[1].length >= open.mark.length && !m[2]) {
      if (LANG.test(open.lang)) out.push({ code: open.lines.join('\n'), at: open.at });
      open = null;
      return;
    }
    open.lines.push(raw.replace(/\r$/, ''));
  });
  return out;
}

const WHY = {
  'runs-fetched-code': () => 'A script fetches text and runs it as code, so what it really does cannot be read in the skill.',
  'reverse-shell': () => 'Opens a remote control channel to another machine: a script connects to it and runs what the other side sends in a shell.',
  'env-harvest': () => 'Sends every environment variable to another machine. They usually hold API keys and passwords.',
  'download-and-run': (note, severity) => (severity === 'medium' && !note
    ? 'A script downloads a file and marks it as a program. Cleat did not see it being run, so check what it is and what uses it.' : SHELL_WHY['download-and-run'](note)),
  'pipe-to-shell': SHELL_WHY['pipe-to-shell'],
};

export function jsAttackFindings(files) {
  const findings = [];
  for (const f of files) {
    if (f.kind !== 'text') continue;
    const parts = SCRIPT.test(f.path) || /^#![^\n]{0,80}\b(?:node|bun|deno|tsx)\b/.test(f.text) ? [{ code: f.text.replace(/\r\n/g, '\n'), at: 0 }]
      : MARKDOWN.test(f.path) ? jsBlocks(f.text) : [];
    const best = new Map();
    for (const { code, at } of parts) {
      for (const hit of findJsAttacks(code)) {
        const old = best.get(hit.id);
        if (!old || (old.severity !== 'high' && hit.severity === 'high')) best.set(hit.id, { ...hit, line: hit.line + at });
      }
    }
    for (const h of best.values()) findings.push({ id: h.id, severity: h.severity, file: f.path, line: h.line, excerpt: excerpt(h.text.replace(/\s+/g, ' '), 200), why: WHY[h.id](h.note, h.severity) });
  }
  return findings;
}
