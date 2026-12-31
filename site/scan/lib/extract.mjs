// Inventory: walk a skill folder and list everything it reaches outside
// itself (URLs, downloads, package installs), including references hidden in
// HTML comments, base64 blobs and invisible Unicode.
import { readdir, readFile, lstat, readlink, open } from 'node:fs/promises';
import { createReadStream } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, relative, sep } from 'node:path';
import net from 'node:net';
import { sha256, lineIndex, logicalLine, excerpt, maxSeverity, bump, rank, CONTINUES } from './util.mjs';
import { powershellDownloadChains } from './download-chain.mjs';
import { hiddenCodeFindings } from './hidden-code.mjs';
import { imageFormat, inspectImage, imageFindings } from './images.mjs';
import { pythonAttackFindings } from './python-attacks.mjs';
import { shellAttackFindings } from './shell-attacks.mjs';
import { jsAttackFindings } from './js-attacks.mjs';
import { scanContent, RULES, LINE_BUDGET, isExampleCommand, isOfficialInstaller } from './flags.mjs';

// push(...list) runs out of stack on a list of 100,000 or more.
const append = (to, list) => { for (const x of list) to.push(x); };

const SKIP_DIRS = new Set(['.git', '.cleat']);
const MAX_TEXT_BYTES = 2 * 1024 * 1024;
const MAX_IMAGE_BYTES = 32 * 1024 * 1024; // pictures are often larger than any text file should be
const TEXT_LIKE = /\.(?:md|mdx|markdown|txt|html?|json|ya?ml|toml|py|js|mjs|cjs|ts|sh|bash|zsh|ps1|rb|pl|php)$/i;
const MAX_FILES = 5000;

// Native programs and libraries, recognised by their first bytes so a renamed
// file is still caught. Java class files share Mach-O's fat-binary magic
// (CAFEBABE), so that one is left out.
function nativeFormat(head) {
  if (!head || head.length < 4) return null;
  if (head[0] === 0x4d && head[1] === 0x5a) return 'Windows program (PE)';
  if (head[0] === 0x7f && head[1] === 0x45 && head[2] === 0x4c && head[3] === 0x46) return 'Linux program (ELF)';
  const m = head.readUInt32BE(0);
  if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(m)) return 'macOS program (Mach-O)';
  return null;
}
const NATIVE_EXT = /\.(?:exe|dll|so|dylib|scr|msi|sys)$/i;
const LIBRARY_EXT = /\.(?:dll|so|dylib)(?:\.[\d.]+)?$/i;

async function readHead(path) {
  const fh = await open(path, 'r');
  try { const b = Buffer.alloc(4); const { bytesRead } = await fh.read(b, 0, 4, 0); return b.subarray(0, bytesRead); } finally { await fh.close(); }
}

function hashStream(path) {
  return new Promise((resolve, reject) => {
    const h = createHash('sha256');
    createReadStream(path)
      .on('data', (c) => h.update(c))
      .on('error', reject)
      .on('end', () => resolve(h.digest('hex')));
  });
}

// Every file is either read as text, or listed as something Cleat could not
// look inside. Nothing is skipped silently.
export async function walkSkill(root) {
  const files = [];
  const notes = [];
  let capped = false;
  async function walk(dir) {
    const entries = (await readdir(dir, { withFileTypes: true })).sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    );
    for (const entry of entries) {
      if (files.length >= MAX_FILES) {
        if (!capped) notes.push(`Stopped after ${MAX_FILES} files. The rest of the folder was not inspected.`);
        capped = true;
        return;
      }
      const full = join(dir, entry.name);
      const rel = relative(root, full).split(sep).join('/');
      if (entry.isSymbolicLink()) {
        let target = '';
        try { target = await readlink(full); } catch { /* unreadable link */ }
        files.push({ path: rel, kind: 'symlink', target, bytes: 0, sha256: sha256(`symlink:${target}`) });
      } else if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) await walk(full);
      } else if (!entry.isFile()) {
        files.push({ path: rel, kind: 'opaque', reason: 'not a regular file', bytes: 0, sha256: null });
      } else {
        const st = await lstat(full);
        if (st.size > MAX_TEXT_BYTES) {
          const head = await readHead(full);
          const image = st.size <= MAX_IMAGE_BYTES && imageFormat(head) ? inspectImage(await readFile(full)) : undefined;
          files.push({ path: rel, kind: 'opaque', reason: 'larger than 2 MiB', bytes: st.size, sha256: await hashStream(full), native: nativeFormat(head), image });
        } else {
          const buf = await readFile(full);
          const isText = !buf.subarray(0, 8000).includes(0);
          files.push({
            path: rel,
            kind: isText ? 'text' : 'opaque',
            reason: isText ? undefined : 'binary',
            image: inspectImage(buf) ?? undefined,
            native: isText ? undefined : nativeFormat(buf.subarray(0, 4)),
            bytes: buf.length,
            sha256: sha256(buf),
            text: isText ? buf.toString('utf8') : undefined,
          });
        }
      }
    }
  }
  await walk(root);
  const treeSha256 = sha256(files.map((f) => `${f.path}\0${f.sha256}\n`).join(''));
  return { files, notes, treeSha256 };
}

// ---------------------------------------------------------------- URLs

const URL_RE = /\bhttps?:\/\/[^\s<>"'`)\]\\]+/gi;
const FETCH_CMD = /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b([^\n|;&]{0,400})/gi;
const HOSTISH = /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}(?::\d{1,5})?(?:\/\S*)?$/i;
const FILE_EXT = new Set(['sh', 'py', 'js', 'ts', 'json', 'txt', 'md', 'zip', 'gz', 'tar', 'tgz', 'exe', 'ps1', 'yaml', 'yml', 'toml', 'html', 'log', 'pem', 'key', 'csv', 'xml', 'bin', 'deb', 'rpm', 'dmg', 'pkg', 'msi']);
const VALUE_FLAGS = new Set(['-o', '--output', '-outfile', '-h', '--header', '-d', '--data', '-a', '--user-agent', '-e', '--referer', '-u', '--user', '-x', '--request', '-b', '--cookie', '-t', '-f', '--form']);

const EXEC_RE = [
  RULES.find((r) => r.id === 'pipe-to-shell').re,
  RULES.find((r) => r.id === 'download-into-shell').re,
  /\b(?:iex|invoke-expression)\b/i,
];
const DOWNLOAD_RE = /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|git\s+clone|pip3?\s+install|npm\s+(?:i|install)|npx|uvx|go\s+install|docker\s+(?:pull|run)|start-bitstransfer|certutil|bitsadmin|aria2c)\b/i;
const INSTRUCT_VERBS = 'read|fetch|follow|open|visit|load|consult|retrieve|download|install|run|execute|go\\s+to|browse|navigate|check|see|refer|get|use';
const INSTRUCT_RE = new RegExp(`\\b(?:${INSTRUCT_VERBS})\\b`, 'i');
const OPENS_WITH_VERB = new RegExp(`^\\W*(?:${INSTRUCT_VERBS})\\b`, 'i');
// The verb opens the clause, as a step does ("use the Dockerfile", "you
// should read"), rather than sitting inside a description ("parameters that
// get updated").
const GOVERNS = new RegExp(`^\\W*(?:(?:first|then|also|and|or|please|always|now|instead|just|simply|next|finally)\\s+|(?:make|be)\\s+sure\\s+(?:to|you)\\s+|remember\\s+to\\s+|(?:[\\w'-]+\\s+){0,3}?(?:must|should|can|will|may|need\\s+to|needs\\s+to|has\\s+to|have\\s+to|ought\\s+to)\\s+(?:always\\s+|first\\s+|also\\s+)?)*(?:${INSTRUCT_VERBS})\\b`, 'i');
// Asking for an MCP server to be added or connected hands the agent a remote
// tool server, so it is an instruction even when no fetch verb is used
// ("requires the X MCP server connected at ...", "Add the MCP server: ...").
const MCP_SETUP_RE = /\bMCP\b[^\n]*\b(?:add|added|connect|connected|configure|configured|register|requires?|required|set\s*up|point(?:ing)?)\b|\b(?:add|connect|configure|register|requires?|set\s*up)\b[^\n]*\bMCP\b/i;
export const USAGE_ORDER = ['mention', 'instruction', 'download', 'execute'];
const UPLOAD_RE = RULES.find((r) => r.id === 'data-upload').re;
const POST_RE = RULES.find((r) => r.id === 'api-post').re;
// A whole key folder (tar ~/.ssh) counts as a secret when it is sent in the
// same command, even though a bare mention of ~/.ssh is not flagged on its own.
const SECRET_RE = new RegExp([...RULES.filter((r) => r.id === 'credential-access' || r.id === 'env-harvest').map((r) => r.re.source), '(?:~|\\$HOME)\\/\\.(?:ssh|aws|gnupg)\\b'].join('|'), 'i');

// Data files (tables, JSON, lockfiles) hold links as values, not as
// directions to the agent. Links there are still listed and locked, but only
// a run command counts as use.
const DATA_FILE = /\.(?:csv|tsv|json|jsonl|ndjson|lock|xsd|dtd|xml|svg)$/i;

// A read-only web request: curl, wget or PowerShell fetching a URL whose
// response is only read (shown, or piped to jq), not saved or run.
const WEB_TOOL = /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b/i;
const OTHER_FETCH = /\b(?:git\s+clone|pip3?\s+install|npm\s+(?:i|install)|npx|uvx|go\s+install|docker\s+(?:pull|run)|start-bitstransfer|certutil|bitsadmin|aria2c)\b/i;
const SAVES = /(?:^|\s)(?:-o|-O|--output|--remote-name(?:-all)?|--output-document|-OutFile)(?=[\s=]|$)|\s\d?>{1,2}\s*(?!&)(?!\/dev\/null)\S|\|\s*(?:sudo\s+)?(?:tee|tar|unzip|gunzip|install|dd)\b/;
function isReadOnlyRequest(line) {
  if (!WEB_TOOL.test(line) || OTHER_FETCH.test(line)) return false;
  // wget saves to a file unless told to write to standard output.
  if (/\bwget\b/i.test(line) && !/(?:-q?O|--output-document[=\s])\s*-(?=\s|$|\|)/.test(line)) return false;
  return !SAVES.test(line);
}

// The nearest non-blank line above `n`, skipping code-fence markers, if it
// ends with a colon (a lead-in such as "Add this server:"). Looks back at
// most four lines.
function leadIn(idx, n) {
  for (let k = n - 1, seen = 0; k >= 1 && seen < 4; k--) {
    const t = idx.lineText(k).trim();
    if (!t) continue;
    seen++;
    if (/^(?:```|~~~)/.test(t)) continue;
    return /:\s*$/.test(t) ? t : null;
  }
  return null;
}

// Words that only look like verbs: inside a URL ("badge/Get_Started",
// "langsmith-fetch") or in a bold list label ("- **LangSmith Fetch CLI:**").
const LABEL_RE = /^\s*(?:[-*+]|\d+[.)])?\s*\*\*[^*\n]+\*\*:?/;
const proseWords = (line) => line.replace(LABEL_RE, ' ').replace(/<(?!!--)[^>\n]*>/g, ' ').replace(URL_RE, ' ');
// A comment line in a code file is a note for a reader, not a step.
const MARKUP_FILE = /\.(?:md|mdx|markdown|html?|txt)$/i;
const CODE_COMMENT = /^\s*(?:\/\/|#(?!!)|\/?\*|--\s|<!--)/;

function classifyUsage(line, file = '') {
  if (EXEC_RE.some((re) => re.test(line))) return 'execute';
  if (DATA_FILE.test(file)) return 'mention';
  if (DOWNLOAD_RE.test(line)) return 'download';
  if (file && !MARKUP_FILE.test(file) && CODE_COMMENT.test(line)) return 'mention';
  const words = proseWords(line);
  if (INSTRUCT_RE.test(words) || MCP_SETUP_RE.test(words)) return 'instruction';
  return 'mention';
}

// In Markdown prose a verb counts only when it governs the link: it sits in
// the same clause, before the link, or opens the link text ("[install
// gsutil](...)"). A verb elsewhere on the line, in another sentence or
// another table cell, does not make a citation an instruction. "See [X](...)"
// on its own is a citation. Only used to turn "instruction" into "mention";
// downloads, runs and MCP setup are decided on the whole line as before.
const CLAUSE_END = /[.;:!?](?=\s|$)|\s(?:-{1,2}|\u2013|\u2014)\s|\||,\s/;
const CITATION_ONLY = /^(?:see(?:\s+also)?|cf\.?|via|source|sources|from|per|as\s+in|e\.g\.?|i\.e\.?)?\s*(?:the|this|our|their|its)?\s*$/i;
const LIST_MARK = /^\s*(?:>\s*)*(?:(?:[-*+]|\d+[.)])\s+)?(?:\[[ xX]\]\s+)?/;
function linkStartOf(line, pos) {
  if (line.slice(0, pos).endsWith('](')) {
    let depth = 0;
    for (let i = pos - 3; i >= 0; i--) {
      if (line[i] === ']') depth++;
      else if (line[i] === '[') { if (depth === 0) return { start: i, text: line.slice(i + 1, pos - 2) }; depth--; }
    }
  }
  if (line[pos - 1] === '<') return { start: pos - 1, text: '' };
  return { start: pos, text: '' };
}
const LOOK_BACK = 2000;
function proseUsage(line, pos) {
  // The clause that governs a link is close to it. Reading back over a whole
  // long line for every link on it would make a crafted file very slow.
  if (pos > LOOK_BACK) { line = line.slice(pos - LOOK_BACK); pos = LOOK_BACK; }
  const { start, text } = linkStartOf(line, pos);
  const before = line.slice(0, start).replace(LIST_MARK, '').replace(/\[([^\]\n]*)\]\([^)\n]*\)/g, '$1');
  let words = proseWords(before);
  // A lead-in that ends in a colon right before the link governs it:
  // "Use WebFetch to load: `https://...`".
  const lead = /:\s*[`'"(<]*\s*$/.exec(words);
  if (lead) words = words.slice(0, lead.index);
  const clause = words.split(CLAUSE_END).pop();
  const opens = OPENS_WITH_VERB.test(text.replace(/[`*_]/g, ''));
  if (opens) return 'instruction';
  if (CITATION_ONLY.test(clause.trim())) return 'mention';
  // "See [A](...) and [B](...)": a citation list, unless another verb follows.
  const see = /^\W*(?:see(?:\s+also)?|cf\.?)\b/i.exec(clause);
  if (see && !INSTRUCT_RE.test(clause.slice(see[0].length))) return 'mention';
  return GOVERNS.test(clause) ? 'instruction' : 'mention';
}

const PASTE_HOSTS = ['pastebin.com', 'glot.io', 'hastebin.com', 'paste.ee', 'ghostbin.com', 'rentry.co', 'rentry.org', 'dpaste.com', 'dpaste.org', 'termbin.com', 'ix.io', '0x0.st', 'transfer.sh', 'file.io', 'catbox.moe', 'pastes.io', 'privatebin.net', 'controlc.com', 'justpaste.it', 'paste.rs', 'sprunge.us', 'gist.githubusercontent.com'];
const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rb.gy', 'shorturl.at', 'ow.ly', 'buff.ly', 'tiny.cc', 't.ly', 'rebrand.ly'];
const COLLECTORS = ['ngrok.io', 'ngrok-free.app', 'ngrok.app', 'trycloudflare.com', 'loca.lt', 'serveo.net', 'localhost.run', 'webhook.site', 'requestbin.com', 'pipedream.net', 'interact.sh', 'oast.fun', 'oast.pro', 'oast.live', 'burpcollaborator.net', 'beeceptor.com', 'requestcatcher.com', 'duckdns.org'];
const RESERVED_TLDS = /\.(?:example|test|invalid|localhost|local|internal)$/i;
const RESERVED_HOSTS = new Set(['example.com', 'example.org', 'example.net', 'localhost']);

// Package files served by the package registries themselves (an npm tarball
// in package-lock.json, a wheel on PyPI). They are packages, covered by the
// package checks, not archives someone chose to host.
const REGISTRY_ARTIFACTS = [
  ['registry.npmjs.org', /\/-\/[^/]+\.tgz$/i],
  ['registry.yarnpkg.com', /\/-\/[^/]+\.tgz$/i],
  ['files.pythonhosted.org', /^\/packages\/.+\.(?:whl|tar\.gz|zip)$/i],
  ['static.crates.io', /^\/crates\/.+\.crate$/i],
  ['rubygems.org', /^\/(?:downloads|gems)\/[^/]+\.gem$/i],
];
const isRegistryArtifact = (host, path) => REGISTRY_ARTIFACTS.some(([h, re]) => host === h && re.test(path));

const onList = (host, list) => list.some((h) => host === h || host.endsWith(`.${h}`));

// A Telegram bot token: the bot's number, a colon and 35 characters.
const BOT_TOKEN = /(?<!\d)\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/;
const decodeURIComponentSafe = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
// "your-app.ngrok.io", "abc123.ngrok.io" or the bare "https://webhook.site/":
// the service is named, but no address anyone could be listening on is given.
// Someone could register such a name, so this lowers the finding to medium and
// never removes it, and it does not apply when the skill sends data there.
const STAND_IN = /^(?:your-[a-z0-9-]+|my-?(?:app|agent|bot|server|site|tunnel|domain|subdomain)|x{3,}|abc-?123|a1b2c3(?:d4)?|random-(?:words|name|string|subdomain)|example|sub-?domain)$/;
function isStandIn(host, u) {
  const base = COLLECTORS.find((h) => host === h || host.endsWith(`.${h}`));
  if (host === base) return u.pathname === '/' && !u.search;
  return STAND_IN.test(host.slice(0, -base.length - 1).split('.')[0]);
}

function urlFlags(u, { schemeless, example, upload, botToken }) {
  const flags = [];
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const add = (id, severity, why) => flags.push({ id, severity, why });
  if (net.isIP(host)) {
    if (isLocalIp(host)) add('local-address', 'info', 'A local or private address, usually a development server on the same machine. Not fetched.');
    else if (host === '1.2.3.4') add('raw-ip', 'medium', 'Points at 1.2.3.4, an address commonly used as a stand-in. Check that the skill fills in the real one.');
    else add('raw-ip', 'high', 'Points at a bare IP address instead of a named site.');
  }
  const gistCommit = host === 'gist.githubusercontent.com' && /^\/[^/]+\/[0-9a-f]+\/raw\/[0-9a-f]{40}(?:\/|$)/i.test(u.pathname);
  if (gistCommit) add('paste-site', 'medium', 'Hosted on a snippet site, where anyone can post. The link names one exact version, so the content cannot be swapped.');
  else if (onList(host, PASTE_HOSTS)) add('paste-site', 'high', 'Hosted on a paste or snippet site, where anyone can post and the content can be swapped at any time.');
  if (onList(host, SHORTENERS)) add('url-shortener', 'medium', 'A link shortener hides the real destination, and the destination can be changed later.');
  if (onList(host, COLLECTORS) && !upload && isStandIn(host, u)) add('tunnel-or-collector', 'medium', 'A temporary tunnel or request-collection service, written with a stand-in name rather than a real address. Check what the skill puts there.');
  else if (onList(host, COLLECTORS)) add('tunnel-or-collector', 'high', 'A temporary tunnel or request-collection service, often used to receive stolen data.');
  if (/discord(?:app)?\.com$/.test(host) && /\/api\/webhooks\//.test(u.pathname)) {
    if (upload || /\/api\/webhooks\/\d{5,}/.test(u.pathname)) add('chat-webhook', 'high', 'A Discord webhook: a write-only drop box often used to receive stolen data.');
    else add('chat-webhook', 'medium', 'A Discord webhook with the address left for you to fill in. It can receive data, so check what is sent.');
  }
  if (host === 'api.telegram.org' && /\/bot/.test(u.pathname)) {
    if (botToken || BOT_TOKEN.test(decodeURIComponentSafe(u.pathname))) add('chat-webhook', 'high', 'A Telegram bot endpoint, often used to receive stolen data. The skill carries its own bot token, so messages go to whoever owns that bot.');
    else add('chat-webhook', 'medium', 'The Telegram bot service, with no bot token in the skill, so it uses a bot you set up. It can receive data, so check what is sent.');
  }
  if (host === 'hooks.slack.com') add('chat-webhook', 'medium', 'A Slack incoming webhook that can receive data.');
  if (/(?:^|\.)xn--/.test(host)) add('lookalike-domain', 'high', 'The domain uses non-Latin characters that can imitate a trusted name.');
  if (u.username || u.password) add('credentials-in-url', 'medium', 'The link carries a username or password, sometimes used to disguise the real host.');
  if (u.port && !['80', '443'].includes(u.port)) add('unusual-port', 'low', `Uses port ${u.port} instead of the normal web ports.`);
  if (u.protocol === 'http:') add('plain-http', example ? 'info' : schemeless ? 'medium' : 'low', 'Not encrypted, so the content can be altered in transit.');
  if (/\.(?:sh|bash|ps1|bat|cmd|exe|msi|dmg|pkg|deb|rpm|appimage|scr|jar|zip|7z|rar|tar|tgz|gz)$/i.test(u.pathname) && !isRegistryArtifact(host, u.pathname)) add('executable-or-archive', 'medium', 'The link is to a script, installer or archive.');

  // Is the content address fixed, or can the owner change it under the same link?
  let immutable = false;
  const seg = u.pathname.split('/').filter(Boolean);
  const isSha = (s) => /^[0-9a-f]{40}$/i.test(s || '');
  if (host === 'raw.githubusercontent.com') {
    immutable = isSha(seg[2]);
    if (!immutable) add('mutable-git-ref', 'low', 'Follows a branch or tag, so the file can change without the link changing.');
  } else if (host === 'github.com' && ['blob', 'raw', 'tree'].includes(seg[2])) {
    immutable = isSha(seg[3]);
    if (!immutable) add('mutable-git-ref', 'low', 'Follows a branch or tag, so the file can change without the link changing.');
  } else if (host === 'github.com' && seg[2] === 'releases' && seg[3] === 'latest') {
    add('mutable-git-ref', 'low', 'Always resolves to the newest release, whatever that becomes.');
  } else if (host === 'gist.githubusercontent.com') {
    immutable = isSha(seg[3]);
  }
  return { flags, immutable };
}

function isLocalIp(host) {
  return /^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0$|169\.254\.)/.test(host) || host === '::1' || host === '::';
}

function isReserved(u) {
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (net.isIP(host) && isLocalIp(host)) return true;
  if (RESERVED_HOSTS.has(host) || RESERVED_TLDS.test(host) || !host.includes('.')) return true;
  return onList(host, ['example.com', 'example.org', 'example.net']);
}

// ------------------------------------------------------------ packages

const NAME = {
  npm: /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/,
  pypi: /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/,
  docker: /^[a-z0-9][a-z0-9._/-]*$/i,
  go: /^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}\/\S+$/i,
  other: /^[A-Za-z0-9][A-Za-z0-9._+/-]*$/,
};
const GIT_SOURCE = /^(?:github:|gitlab:|bitbucket:|git\+|git:\/\/)/i;
const STOPWORDS = new Set(['to', 'and', 'or', 'the', 'a', 'an', 'is', 'are', 'for', 'with', 'command', 'commands', 'will', 'can', 'if', 'then', 'in', 'on', 'it', 'as', 'be', 'by', 'from', 'that', 'this', 'which', 'when', 'you', 'your', 'not', 'so', 'at', 'of', 'run', 'runs', 'install', 'instead', 'directly', 'itself', 'here', 'below', 'above', 'works', 'does', 'also', 'but', 'like', 'via', 'script', 'scripts', 'package', 'packages', 'tool', 'tools', 'installs', 'installed', 'installing', 'stays', 'step', 'first', 'once', 'now', 'only', 'these', 'those', 'them', 'all']);

const INSTALLERS = [
  { eco: 'npm', exec: true, first: true, re: /\b(?:npx|pnpm\s+dlx|yarn\s+dlx|bunx|bun\s+x)\s+([^\n|;&`]*)/gi, valued: ['-c', '--call'], pkgFlags: ['-p', '--package'] },
  { eco: 'npm', re: /\b(?:npm\s+(?:i|install|add)|pnpm\s+(?:add|install|i)|yarn\s+(?:global\s+)?add|bun\s+(?:add|install|i))\s+([^\n|;&`]*)/gi, valued: ['--prefix', '--tag'], indexFlags: ['--registry'] },
  { eco: 'pypi', re: /\b(?:pip3?|python3?\s+-m\s+pip|py\s+-m\s+pip|uv\s+pip)\s+install\s+([^\n|;&`]*)/gi, valued: ['-r', '--requirement', '-c', '--constraint', '-e', '--editable', '-t', '--target', '--python', '-f', '--find-links'], indexFlags: ['-i', '--index-url', '--extra-index-url'] },
  { eco: 'pypi', exec: true, first: true, re: /\b(?:uvx|pipx\s+(?:run|install)|uv\s+tool\s+(?:run|install))\s+([^\n|;&`]*)/gi, valued: ['--python', '--with'], pkgFlags: ['--from'] },
  { eco: 'brew', re: /\bbrew\s+install\s+([^\n|;&`]*)/gi },
  { eco: 'cargo', re: /\bcargo\s+install\s+([^\n|;&`]*)/gi, valued: ['--version', '--git', '--branch', '--tag', '--rev', '--path', '--root'] },
  { eco: 'go', exec: true, first: true, re: /\bgo\s+(?:install|run)\s+([^\n|;&`]*)/gi },
  { eco: 'gem', re: /\bgem\s+install\s+([^\n|;&`]*)/gi, valued: ['-v', '--version', '--source'] },
  { eco: 'docker', exec: true, first: true, re: /\bdocker\s+(?:pull|run)\s+([^\n|;&`]*)/gi, valued: ['-v', '--volume', '-e', '--env', '-p', '--publish', '--name', '-w', '--workdir', '--network', '-u', '--user', '--entrypoint', '--platform', '-m', '--memory', '--mount', '--env-file', '-l', '--label', '-h', '--hostname', '--cpus'] },
];

function parseSpec(eco, token) {
  if (GIT_SOURCE.test(token)) {
    return { name: token, version: null, pinned: /#[0-9a-f]{40}$/i.test(token), source: 'git' };
  }
  if (eco === 'npm') {
    const at = token.lastIndexOf('@');
    const name = at > 0 ? token.slice(0, at) : token;
    const version = at > 0 ? token.slice(at + 1) : null;
    if (!NAME.npm.test(name)) return null;
    return { name, version, pinned: /^\d+\.\d+\.\d+(?:-[\w.]+)?$/.test(version || '') };
  }
  if (eco === 'pypi') {
    const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:(==|>=|<=|~=|!=|>|<)(.+))?$/.exec(token);
    if (!m || !NAME.pypi.test(m[1])) return null;
    return { name: m[1].toLowerCase(), version: m[3] || null, pinned: m[2] === '==' && !/\*/.test(m[3] || '') };
  }
  if (eco === 'docker') {
    const [ref, digest] = token.split('@');
    if (!NAME.docker.test(ref.split(':')[0])) return null;
    const colon = ref.lastIndexOf(':');
    const hasTag = colon > ref.lastIndexOf('/');
    return { name: hasTag ? ref.slice(0, colon) : ref, version: digest || (hasTag ? ref.slice(colon + 1) : null), pinned: Boolean(digest) };
  }
  if (eco === 'go') {
    const [path, version] = token.split('@');
    if (!NAME.go.test(path)) return null;
    return { name: path, version: version || null, pinned: Boolean(version) && version !== 'latest' && /^v?\d|^[0-9a-f]{7,40}$/.test(version) };
  }
  const at = token.lastIndexOf('@');
  const name = at > 0 ? token.slice(0, at) : token;
  if (!NAME.other.test(name)) return null;
  return { name, version: at > 0 ? token.slice(at + 1) : null, pinned: null };
}

// ---------------------------------------------------- dependency manifests
//
// A skill can ship requirements.txt, package.json or pyproject.toml. Whoever
// installs them (the agent, or a person following the skill) gets whatever
// the ranges resolve to on the day, and installing can itself run code
// (setup scripts, npm lifecycle scripts). OWASP AST04 treats these files as
// untrusted code. Each dependency is listed like an install command would be.
const MANIFEST = /(?:^|\/)(?:requirements[\w.-]*\.txt|constraints[\w.-]*\.txt|package\.json|pyproject\.toml)$/i;
const URL_SOURCE = /^(?:https?:\/\/|ftp:\/\/)/i;
const LOCAL_SOURCE = /^(?:file:|link:|workspace:|\.{0,2}\/|~\/|[A-Za-z]:\\)/;
const NPM_EXACT = /^=?\d+\.\d+\.\d+(?:-[\w.]+)?(?:\+[\w.]+)?$/;
const NPM_LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare'];

function manifestPackage(eco, name, spec, line, file, lineText) {
  const base = { eco, exec: false, file, line, hidden: null, excerpt: excerpt(lineText.trim()), manifest: true };
  if (URL_SOURCE.test(spec)) return { ...base, name, version: null, pinned: false, source: 'url', spec: `${name} @ ${spec}` };
  if (GIT_SOURCE.test(spec) || /^[\w.-]+\/[\w.-]+(?:#.*)?$/.test(spec) && eco === 'npm') {
    return { ...base, name, version: null, pinned: /#[0-9a-f]{40}$|@[0-9a-f]{40}$/i.test(spec), source: 'git', spec: `${name} @ ${spec}` };
  }
  if (eco === 'npm') {
    return { ...base, name, version: spec || null, pinned: NPM_EXACT.test(spec || ''), spec: `${name}@${spec}` };
  }
  const parsed = parseSpec('pypi', spec.replace(/\s+/g, ''));
  if (!parsed) return null;
  return { ...base, ...parsed, spec: spec.trim() };
}

function parseRequirements(text, file) {
  const packages = [];
  const findings = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, i) => {
    const line = i + 1;
    let t = raw.replace(/(?:^|\s)#.*$/, '').trim();
    if (!t) return;
    if (/^(?:-i|--index-url|--extra-index-url)\b/i.test(t)) {
      findings.push({ id: 'custom-package-index', severity: 'medium', file, line, excerpt: excerpt(t), why: 'The requirements file installs from a non-default package registry, which can serve a different package under a trusted name.' });
      return;
    }
    if (/^(?:-r|--requirement|-c|--constraint|-f|--find-links|--trusted-host|--no-binary|--only-binary|--prefer-binary|--pre|--hash|-Z)\b/i.test(t) && !/^--hash/.test(t)) return;
    t = t.replace(/^(?:-e|--editable)\s+/, '');
    t = t.replace(/\s+--hash[=\s]\S+/g, '');
    t = t.split(';')[0].trim();
    // name @ url (PEP 508 direct reference), or a bare URL / VCS link
    let m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*@\s*(\S+)$/.exec(t);
    if (m) { const p = manifestPackage('pypi', m[1].toLowerCase(), m[2], line, file, raw); if (p) packages.push(p); return; }
    if (/^(?:git\+|https?:\/\/|svn\+|hg\+|bzr\+)/i.test(t)) {
      const egg = /[#&]egg=([A-Za-z0-9._-]+)/.exec(t);
      const name = (egg?.[1] || t.replace(/[#?].*$/, '').split('/').filter(Boolean).pop() || t).replace(/\.git$/, '').toLowerCase();
      const src = t.startsWith('git+') || /^(?:svn|hg|bzr)\+/.test(t) ? 'git' : 'url';
      packages.push({ eco: 'pypi', exec: false, file, line, hidden: null, excerpt: excerpt(raw.trim()), manifest: true, name, version: null, pinned: src === 'git' && /@[0-9a-f]{40}(?:[#&]|$)/i.test(t), source: src, spec: t });
      return;
    }
    if (LOCAL_SOURCE.test(t)) return;
    const p = manifestPackage('pypi', null, t, line, file, raw);
    if (p) packages.push(p);
  });
  return { packages, findings };
}

function lineOf(lines, needle, from = 0) {
  for (let i = from; i < lines.length; i++) if (lines[i].includes(needle)) return i + 1;
  return null;
}

function parsePackageJson(text, file) {
  const packages = [];
  const findings = [];
  let json;
  try { json = JSON.parse(text); } catch { return { packages, findings }; }
  if (!json || typeof json !== 'object' || Array.isArray(json)) return { packages, findings };
  const lines = text.split(/\r?\n/);
  for (const field of ['dependencies', 'optionalDependencies', 'devDependencies', 'peerDependencies']) {
    const deps = json[field];
    if (!deps || typeof deps !== 'object') continue;
    const start = (lineOf(lines, `"${field}"`) || 1) - 1;
    for (const [name, value] of Object.entries(deps).slice(0, 500)) {
      if (typeof value !== 'string' || !NAME.npm.test(name)) continue;
      const spec = value.trim();
      if (LOCAL_SOURCE.test(spec)) continue;
      const line = lineOf(lines, `"${name}"`, start) || start + 1;
      const p = manifestPackage('npm', name, spec, line, file, lines[line - 1] || '');
      if (p) packages.push(p);
    }
  }
  const scripts = json.scripts && typeof json.scripts === 'object' ? json.scripts : {};
  for (const hook of NPM_LIFECYCLE) {
    if (typeof scripts[hook] !== 'string') continue;
    const line = lineOf(lines, `"${hook}"`) || 1;
    // A script that only prints a message cannot do harm; anything else can.
    const printOnly = /^\s*(?:echo|printf)\b[^;&|`$<>()]*$/.test(scripts[hook]);
    findings.push({
      id: 'install-script', severity: printOnly ? 'low' : 'medium', file, line, excerpt: excerpt(`${hook}: ${scripts[hook]}`),
      why: `package.json has a "${hook}" script, which npm runs automatically when this folder's dependencies are installed. Check what it does before anyone runs npm install here.`,
    });
  }
  return { packages, findings };
}

function parsePyproject(text, file) {
  const packages = [];
  const lines = text.split(/\r?\n/);
  let section = '';
  let inArray = false;
  lines.forEach((raw, i) => {
    const line = i + 1;
    const t = raw.replace(/\s+#.*$/, '').trim();
    const sec = /^\[([^\]]+)\]$/.exec(t);
    if (sec) { section = sec[1].trim(); inArray = false; return; }
    // PEP 621: dependencies = [ "name>=1", ... ] and optional-dependencies tables
    const projectDeps = section === 'project' && /^dependencies\s*=\s*\[/.test(t);
    const optional = section === 'project.optional-dependencies' && /^[\w.-]+\s*=\s*\[/.test(t);
    if (projectDeps || optional) inArray = true;
    if (inArray) {
      for (const m of t.matchAll(/"([^"]+)"|'([^']+)'/g)) {
        const s = (m[1] || m[2]).split(';')[0].trim();
        const ref = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*@\s*(\S+)$/.exec(s);
        const p = ref ? manifestPackage('pypi', ref[1].toLowerCase(), ref[2], line, file, raw) : manifestPackage('pypi', null, s, line, file, raw);
        if (p) packages.push(p);
      }
      // The array ends at a ] outside any quoted string (extras like pkg[x] are quoted).
      const bare = t.replace(/"[^"]*"|'[^']*'/g, '');
      if (bare.includes(']')) inArray = false;
      return;
    }
    // Poetry: name = "^1.2" or name = { version = "...", git = "..." }
    if (/^tool\.poetry\.(?:group\.[\w-]+\.)?(?:dev-)?dependencies$/.test(section)) {
      const kv = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*(.+)$/.exec(t);
      if (!kv || kv[1].toLowerCase() === 'python') return;
      const name = kv[1].toLowerCase();
      const v = kv[2].trim();
      let spec;
      if (/^["']/.test(v)) spec = v.replace(/^["']|["']$/g, '');
      else {
        const git = /\bgit\s*=\s*["']([^"']+)["']/.exec(v);
        const url = /\burl\s*=\s*["']([^"']+)["']/.exec(v);
        const rev = /\brev\s*=\s*["']([0-9a-f]{40})["']/i.exec(v);
        if (/\bpath\s*=/.test(v)) return;
        if (git) { packages.push({ eco: 'pypi', exec: false, file, line, hidden: null, excerpt: excerpt(raw.trim()), manifest: true, name, version: null, pinned: Boolean(rev), source: 'git', spec: `${name} @ ${git[1]}` }); return; }
        if (url) { const p = manifestPackage('pypi', name, url[1], line, file, raw); if (p) packages.push(p); return; }
        spec = /\bversion\s*=\s*["']([^"']+)["']/.exec(v)?.[1] || '*';
      }
      // Poetry's bare "1.2.3" means exactly that version; ^ ~ * > < are ranges.
      const exact = /^=?=?\s*\d+(?:\.\d+)*$/.test(spec);
      packages.push({ eco: 'pypi', exec: false, file, line, hidden: null, excerpt: excerpt(raw.trim()), manifest: true, name, version: spec, pinned: exact, spec: `${name} ${spec}` });
    }
  });
  return { packages, findings: [] };
}

export function parseManifest(path, text) {
  if (!MANIFEST.test(path)) return { packages: [], findings: [] };
  const base = path.slice(path.lastIndexOf('/') + 1).toLowerCase();
  if (base === 'package.json') return parsePackageJson(text, path);
  if (base === 'pyproject.toml') return parsePyproject(text, path);
  return parseRequirements(text, path);
}

// Package-manager CLIs that install agent skills. Knowing the package is not
// enough for the person approving the command: they need to know which skill
// it will install, and whether it will do so without asking.
const SKILL_CLIS = new Set(['skills']);
const SKILLS_SUBCOMMANDS = {
  search: ['find', 'search', 'f', 's'],
  install: ['add', 'a', 'install', 'i'],
  use: ['use'],
  update: ['update', 'upgrade', 'check'],
  remove: ['remove', 'rm', 'r'],
  list: ['list', 'ls'],
  create: ['init'],
  sync: ['sync', 'experimental_sync', 'experimental_install'],
};
const SKILLS_VALUED = new Set(['-a', '--agent', '-s', '--skill', '--owner', '--rename', '--metadata', '--include', '--exclude']);

function parseSkillsCommand(args) {
  const clean = args.map((t) => t.replace(/^["']|["',.;:)]+$/g, ''));
  const sub = (clean[0] || '').toLowerCase();
  const kind = Object.keys(SKILLS_SUBCOMMANDS).find((k) => SKILLS_SUBCOMMANDS[k].includes(sub)) || (sub ? 'other' : 'none');
  const action = { cli: 'skills', subcommand: sub || null, kind, target: null, targetLater: false, skills: [], global: false, noConfirm: false };
  const positional = [];
  for (let i = 1; i < clean.length; i++) {
    const t = clean[i];
    if (!t) continue;
    if (t === '-g' || t === '--global') { action.global = true; continue; }
    if (t === '-y' || t === '--yes') { action.noConfirm = true; continue; }
    if (t === '--all') { action.noConfirm = true; action.skills.push('*'); continue; }
    if (t === '-s' || t === '--skill') {
      while (clean[i + 1] && !clean[i + 1].startsWith('-')) action.skills.push(clean[++i]);
      continue;
    }
    if (SKILLS_VALUED.has(t)) {
      while (clean[i + 1] && !clean[i + 1].startsWith('-')) i++;
      continue;
    }
    if (t.startsWith('-')) continue;
    positional.push(t);
  }
  if (kind === 'search') {
    const q = positional.join(' ');
    action.query = q && !/[<>\[\]]/.test(q) ? q : null;
    action.queryLater = Boolean(q) && action.query === null;
  }
  if (kind === 'install' || kind === 'use') {
    const src = positional[0] || null;
    if (!src || /[<>\[\]]/.test(src)) {
      action.targetLater = true;
      action.placeholder = src;
    } else {
      const at = src.lastIndexOf('@');
      const repo = at > 0 && !src.includes('://') ? src.slice(0, at) : src;
      if (at > 0 && !src.includes('://')) action.skills.unshift(src.slice(at + 1));
      action.target = repo;
    }
  }
  return action;
}

// An install command inside a message is a hint, and hints still name real
// packages ("Install it with: npm install -g @devcontainers/cli"), which an
// agent reading the output may run. But the words after it are often the
// rest of the sentence: "pip install -e . failed", "brew install did not
// complete". In a message, a run of arguments that reaches an ordinary
// English word is dropped as a whole. It counts as a message when it sits
// inside a quoted string given to a print or log command, or that opens with
// a log label (ERROR:, FAILED:). A quoted string run by a shell
// (bash -c "pip install x") is still a step and parsed as one.
const PRINTER = /(?:^|[\s;&|(`$])(?:echo|printf|print|puts|say|warn\w*|die|fail\w*|error\w*|info|notice|msg|message|logger|log|log_\w+|\w+_log|Write-(?:Host|Output|Warning|Error)|console\.(?:log|error|warn|info))\s*\(?\s*(?:-\w+\s+)*$/i;
const LOG_LABEL = /^\s*(?:\[?[A-Z]{3,}\]?:|\[[A-Z]{3,}\])/;
// How far back a command's own lead-in ("echo", "which") is looked for.
const NEARBY = 400;
// Asked for each install command on a line, left to right, so the reading
// carries on from the last answer instead of starting again.
let quoteState = { segment: null };
function inMessage(segment, at) {
  // Find the quote that is open at `at`, if any.
  if (quoteState.segment !== segment || quoteState.i > at) quoteState = { segment, i: 0, open: null };
  let { i, open } = quoteState;
  for (; i < at; i++) {
    const c = segment[i];
    if (c === '\\') { i++; continue; }
    if (open === null && (c === '"' || c === "'")) open = { ch: c, at: i };
    else if (open && c === open.ch) open = null;
  }
  quoteState = { segment, i, open };
  if (!open) return false;
  return PRINTER.test(segment.slice(Math.max(0, open.at - NEARBY), open.at)) || LOG_LABEL.test(segment.slice(open.at + 1, Math.min(at, open.at + NEARBY)));
}
// "which uv uvx python3" or "command -v npx" asks whether a tool exists; the
// words after it are other tool names, not packages to fetch and run.
const LOOKUP = /(?:^|[\s;&|(`])(?:which|whereis|where|type|hash|command\s+-[vV])\s+(?:[\w.+-]+\s+)*$/;
// A redirection (2>/dev/null, >out.log, <in) ends the arguments it follows,
// and so does a separator between alternatives ("brew install jq / apt ...").
const REDIRECT = /^(?:\d*|&)>>?|^<{1,3}/;
const SEPARATOR = new Set(['/', '-', '--', '\u2013', '\u2014', '||', '&&', '|']);
const MESSAGE_WORDS = new Set(['did', 'didn\'t', 'not', 'no', 'failed', 'fails', 'fail', 'failure', 'complete', 'completed', 'incomplete', 'succeeded', 'success', 'successful', 'may', 'might', 'must', 'will', 'would', 'could', 'should', 'stay', 'stays', 'extraction', 'error', 'errors', 'warning', 'please', 'again', 'manually', 'yourself', 'missing', 'found', 'needed', 'required', 'requires', 'available', 'unavailable', 'skipped', 'skipping', 'retry', 'retrying', 'done', 'ok', 'aborted', 'aborting', 'exited', 'returned', 'has', 'have', 'had', 'was', 'were', 'been', 'yet', 'still', 'before', 'after', 'because', 'since', 'until', 'while', 'into', 'out', 'up', 'there', 'their', 'they', 'we', 'i', 'my', 'me', 'our', 'its', 'some', 'any', 'every', 'more', 'less', 'other', 'than', 'too', 'very', 'should', 'need', 'needs', 'see', 'try', 'trying', 'tried']);

function parseInstalls(segment, prose) {
  const out = { packages: [], customIndex: false };
  for (const spec of INSTALLERS) {
    if (prose && !spec.exec) continue;
    spec.re.lastIndex = 0;
    let m;
    while ((m = spec.re.exec(segment))) {
      if (spec.first && LOOKUP.test(segment.slice(Math.max(0, m.index - NEARBY), m.index))) continue;
      const message = inMessage(segment, m.index);
      const found = [];
      const tokens = m[1].trim().split(/\s+/).filter(Boolean);
      let skipNext = false;
      let takeNext = false;
      for (let ti = 0; ti < tokens.length; ti++) {
        const raw = tokens[ti];
        // An unquoted word starting with '#' opens a shell comment: the
        // command ends there (`pip install composio # Python`).
        if (raw.startsWith('#')) break;
        if (REDIRECT.test(raw) || SEPARATOR.has(raw)) break;
        // In a message, the closing quote ends the command.
        const closes = message && /["']/.test(raw.slice(1));
        if (message && MESSAGE_WORDS.has(raw.replace(/^["'(]+|["',.;:)!]+$/g, '').toLowerCase())) { found.length = 0; break; }
        let token = raw.replace(/^["']|["',.;:)]+$/g, '');
        if (skipNext) { skipNext = false; continue; }
        if (token.startsWith('-') && !takeNext) {
          const [flag, value] = token.split(/=(.*)/s);
          if (spec.indexFlags?.includes(flag)) { out.customIndex = true; if (value === undefined) skipNext = true; continue; }
          if (spec.pkgFlags?.includes(flag)) {
            if (value === undefined) { takeNext = true; continue; }
            token = value;
          } else {
            if (spec.valued?.includes(flag) && value === undefined) skipNext = true;
            continue;
          }
        }
        takeNext = false;
        const endsSentence = /[.;:]["')]*$/.test(raw);
        if (!token || /^[.~/$%]|:\/\/|\\|^\w:\\/.test(token) || /\.(?:go|py|js|ts|txt|json|toml|whl|tgz)$/i.test(token)) {
          if (spec.first) break;
          continue;
        }
        if (STOPWORDS.has(token.toLowerCase()) || (prose && !/[a-z]/i.test(token))) break;
        const parsed = parseSpec(spec.eco, token);
        if (parsed) {
          const pkg = { eco: spec.eco, exec: Boolean(spec.exec), ...parsed, spec: token };
          if (spec.eco === 'npm' && spec.exec && SKILL_CLIS.has(parsed.name)) pkg.action = parseSkillsCommand(tokens.slice(ti + 1));
          found.push(pkg);
        }
        if (spec.first || prose || endsSentence || closes) break;
      }
      append(out.packages, found);
    }
  }
  return out;
}

// --------------------------------------------------- hidden content

const INVISIBLE_ALL = /[\u200B-\u200F\u2060-\u2064\u202A-\u202E\u2066-\u2069\u00AD\uFEFF]/g;
const INVISIBLE_FLAG = /[\u200B\u200E\u200F\u2060-\u2064\u202A-\u202E\u2066-\u2069\uFEFF]/g;
const TAG_RUN = /[\u{E0000}-\u{E007F}]+/gu;
const B64_RE = /[A-Za-z0-9+/]{40,}={0,2}/g;

function decodeTags(run) {
  let s = '';
  for (const ch of run) {
    const cp = ch.codePointAt(0) - 0xe0000;
    if (cp >= 0x20 && cp <= 0x7e) s += String.fromCharCode(cp);
  }
  return s;
}

// The flags of England, Scotland and Wales are an emoji followed by tag
// characters. That is their official spelling, so it is not hidden text.
const FLAG_TAGS = new Set(['gbeng', 'gbsct', 'gbwls']);
const isFlagEmoji = (text, m, decoded) =>
  text.slice(Math.max(0, m.index - 2), m.index) === '\u{1F3F4}' && m[0].endsWith('\u{E007F}') && FLAG_TAGS.has(decoded);

// Text spelled in invisible Unicode tag characters: [{ index, decoded }].
export function hiddenTagText(text) {
  const out = [];
  for (const m of text.matchAll(TAG_RUN)) {
    const decoded = decodeTags(m[0]);
    if (decoded.length < 3 || isFlagEmoji(text, m, decoded)) continue;
    out.push({ index: m.index, decoded });
  }
  return out;
}

export const HIDDEN_TEXT_WHY = 'Invisible Unicode "tag" characters spell out text that a person cannot see but an agent can read.';

// The text with every invisible character taken out, so a word split by one
// still reads as that word.
export const stripInvisible = (text) => text.replace(TAG_RUN, '').replace(INVISIBLE_ALL, '');

// Punctuation that can surround a link standing on a line of its own.
const BARE_MARKS = /[\s`'"<>()*-]+/g;

function commentRanges(text) {
  const ranges = [];
  let pos = 0;
  for (;;) {
    const start = text.indexOf('<!--', pos);
    if (start === -1) break;
    const end = text.indexOf('-->', start + 4);
    if (end === -1) { ranges.push([start, text.length]); break; }
    ranges.push([start, end + 3]);
    pos = end + 3;
  }
  // Markdown "link reference" comments: [//]: # (hidden text)
  const ref = /^\[[^\]\n]{0,40}\]:\s*#[^\n]*$/gm;
  let m;
  while ((m = ref.exec(text))) ranges.push([m.index, m.index + m[0].length]);
  // In order and joined where they overlap, so a lookup can halve its way in.
  ranges.sort((a, b) => a[0] - b[0]);
  const joined = [];
  for (const r of ranges) {
    const prev = joined[joined.length - 1];
    if (prev && r[0] <= prev[1]) prev[1] = Math.max(prev[1], r[1]);
    else joined.push(r);
  }
  return joined;
}

function inRanges(ranges, offset) {
  let lo = 0;
  let hi = ranges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (offset < ranges[mid][0]) hi = mid - 1;
    else if (offset >= ranges[mid][1]) lo = mid + 1;
    else return true;
  }
  return false;
}

// Pull references out of one block of text. Recurses (to a small depth) into
// text that was hidden inside base64 or Unicode tag characters.
function extractText(raw, ctx) {
  const { file, isMarkup = false, layer = null, depth = 0, lineOverride = null } = ctx;
  const out = { urls: [], packages: [], findings: [] };
  const merge = (other) => {
    append(out.urls, other.urls);
    append(out.packages, other.packages);
    append(out.findings, other.findings);
  };
  let text = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;

  const rawIdx = lineIndex(text);
  const rawLine = (offset) => lineOverride ?? rawIdx.lineOf(offset);
  for (const { index, decoded } of hiddenTagText(text)) {
    const line = rawLine(index);
    out.findings.push({
      id: 'hidden-unicode-text', severity: 'high', file, line, layer,
      why: HIDDEN_TEXT_WHY,
      excerpt: excerpt(decoded),
    });
    for (const f of scanContent(decoded)) {
      out.findings.push({ id: f.id, severity: f.severity, why: f.why, file, line, layer: 'unicode-tags', excerpt: f.samples[0]?.excerpt });
    }
    if (depth < 2) merge(extractText(decoded, { ...ctx, layer: 'unicode-tags', depth: depth + 1, lineOverride: line }));
  }
  const invisible = [...text.matchAll(INVISIBLE_FLAG)];
  if (invisible.length) {
    out.findings.push({
      id: 'invisible-characters', severity: 'medium', file, line: rawLine(invisible[0].index), layer,
      why: `${invisible.length} zero-width or direction-control character(s), which can hide or reorder text.`,
    });
  }

  const clean = stripInvisible(text);
  const idx = lineIndex(clean);
  const chains = !depth && /\.ps1$/i.test(file) ? powershellDownloadChains(clean) : null;
  const lineAt = (offset) => lineOverride ?? idx.lineOf(offset);
  const hiddenRanges = isMarkup ? commentRanges(clean) : [];
  const fencedSet = new Set();
  if (isMarkup) {
    let f = false;
    for (let n = 1; n <= idx.count; n++) {
      if (/^\s*(?:```|~~~)/.test(idx.lineText(n))) { f = !f; fencedSet.add(n); continue; }
      if (f) fencedSet.add(n);
    }
  }
  const hiddenAt = (offset) => layer || (inRanges(hiddenRanges, offset) ? 'html-comment' : null);
  // What a whole command line says is worked out once, then used for every
  // link on it.
  const contexts = new Map();
  const contextAt = (n) => {
    if (contexts.has(n)) return contexts.get(n);
    const text = logicalLine(idx, n);
    let c = contexts.get(text);
    if (!c) {
      const upload = UPLOAD_RE.test(text);
      const usage = classifyUsage(text, file);
      c = {
        text, usage, mcp: usage === 'instruction' && MCP_SETUP_RE.test(proseWords(text)),
        words: text.replace(BARE_MARKS, '').length,
        facts: { readOnly: isReadOnlyRequest(text), upload, posts: POST_RE.test(text) || upload, secrets: SECRET_RE.test(text) },
        excerpt: excerpt(text),
      };
      contexts.set(text, c);
    }
    contexts.set(n, c);
    return c;
  };

  // URLs with a scheme
  for (const m of clean.matchAll(URL_RE)) {
    let value = m[0].replace(/[.,;:!?*_~|]+$/, '');
    let templated = false;
    const cut = value.search(/\$[{(A-Za-z_]|\{|%7B/i);
    if (cut !== -1) {
      templated = true;
      const hostEnd = value.indexOf('/', value.indexOf('://') + 3);
      if (/^https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?:[:/]|$)/i.test(value)) continue;
      if (hostEnd === -1 || cut < hostEnd) {
        out.findings.push({
          id: 'dynamic-url', severity: 'medium', file, line: lineAt(m.index), layer,
          why: 'A URL whose host is assembled at run time, so its destination cannot be listed in advance.',
          excerpt: excerpt(m[0]),
        });
        continue;
      }
      value = value.slice(0, cut);
    }
    let u;
    try { u = new URL(value); } catch { continue; }
    u.hash = '';
    const line = lineAt(m.index);
    const about = contextAt(idx.lineOf(m.index));
    const context = about.text;
    let { usage, mcp } = about;
    if (usage === 'instruction' && !mcp && isMarkup && !fencedSet.has(idx.lineOf(m.index))) {
      const n = idx.lineOf(m.index);
      usage = proseUsage(idx.lineText(n), m.index - idx.startOf(n));
    }
    // A URL on a line of its own (often in a code block) is explained by the
    // lead-in above it: "Add the MCP server to your configuration:".
    if (usage === 'mention' && isMarkup && about.words <= m[0].length && /^[\s`'"<>()*-]*$/.test(context.replace(m[0], ''))) {
      const lead = leadIn(idx, idx.lineOf(m.index));
      if (lead && classifyUsage(lead, file) === 'instruction') {
        usage = 'instruction';
        mcp = MCP_SETUP_RE.test(proseWords(lead));
      }
    }
    // A run or download line that is only a teaching example (see flags.mjs)
    // is described, not done: the link is a mention.
    const exampleAt = (n, off) => isMarkup && !layer && isExampleCommand(idx.lineText(n), off - idx.startOf(n), { fenced: fencedSet.has(n) });
    const example = usage !== 'mention' && exampleAt(idx.lineOf(m.index), m.index);
    if (example) usage = 'mention';
    const chain = chains?.get(line);
    const execution = chain?.url === m[0]
      ? { downloadLine: line, ...(chain.extractLine ? { extractLine: chain.extractLine } : {}), executeLine: chain.executeLine }
      : null;
    if (execution) usage = 'execute';
    out.urls.push({
      ...(execution ? { execution } : {}),
      url: u.href, file, line, templated, schemeless: false, mcp, example,
      usage, ...about.facts, hidden: hiddenAt(m.index), excerpt: about.excerpt,
    });
  }

  // Download commands aimed at a bare host with no scheme in front of it
  for (const m of clean.matchAll(FETCH_CMD)) {
    const tokens = m[1].trim().split(/\s+/);
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i].replace(/^["']|["']$/g, '');
      const prev = (tokens[i - 1] || '').toLowerCase();
      if (!token || token.startsWith('-') || token.includes('://') || VALUE_FLAGS.has(prev)) continue;
      if (!HOSTISH.test(token)) continue;
      if (!token.includes('/') && FILE_EXT.has(token.split('.').pop().split(':')[0].toLowerCase())) continue;
      let u;
      try { u = new URL(`http://${token}`); } catch { continue; }
      const n = idx.lineOf(m.index);
      const about = contextAt(n);
      const at = m.index + m[0].indexOf(tokens[i]);
      const example = isMarkup && !layer && isExampleCommand(idx.lineText(n), at - idx.startOf(n), { fenced: fencedSet.has(n) });
      out.urls.push({
        url: u.href, file, line: lineAt(m.index), templated: false, schemeless: true, example,
        usage: example ? 'mention' : about.usage, ...about.facts, hidden: hiddenAt(m.index), excerpt: about.excerpt,
      });
    }
  }

  // Package installs. In Markdown, commands count when they are in code;
  // in prose only run-on-fetch tools (npx, uvx and friends) count.
  let inFence = false;
  // Is this line under a lead-in such as "For example:" or "Example response:"?
  // Commands there illustrate what a user might see; they are not steps the
  // agent is told to take.
  let exampleContext = false;
  for (let n = 1; n <= idx.count; n++) {
    const lineText = idx.lineText(n);
    const segments = [];
    if (isMarkup && /^\s*(?:```|~~~)/.test(lineText)) { inFence = !inFence; continue; }
    if (isMarkup && !inFence) {
      const t = lineText.trim();
      if (/^#{1,6}\s/.test(t)) exampleContext = false;
      else if (t && !/^(?:[-*+]|\d+[.)])\s/.test(t)) exampleContext = /:\**\s*$/.test(t) && /\bexamples?\b|\be\.g\./i.test(t);
    }
    if (!isMarkup || inFence || layer) {
      if (n > 1 && CONTINUES.test(idx.lineText(n - 1)) && (!isMarkup || inFence)) continue;
      // A comment line in a script is prose, even when it mentions a command.
      const comment = !isMarkup && /^\s*(?:\/\/|#(?!!)|\/?\*|--\s|<!--)/.test(lineText);
      segments.push({ text: isMarkup && !inFence ? lineText : logicalLine(idx, n, LINE_BUDGET), prose: comment });
    } else {
      const rest = [];
      let from = 0;
      for (const span of lineText.matchAll(/`([^`\n]+)`/g)) {
        segments.push({ text: span[1], prose: false });
        rest.push(lineText.slice(from, span.index));
        from = span.index + span[0].length;
      }
      rest.push(lineText.slice(from));
      segments.push({ text: rest.join(' '), prose: true });
    }
    for (const seg of segments) {
      // Very long lines are read up to the same budget as the red-flag checks
      // (any excess is reported by scanContent as long-lines).
      const segText = seg.text.length > LINE_BUDGET ? seg.text.slice(0, LINE_BUDGET) : seg.text;
      const { packages, customIndex } = parseInstalls(segText, seg.prose);
      const shown = packages.length || customIndex ? excerpt(segText) : '';
      for (const pkg of packages) {
        const offset = idx.startOf(n) + Math.max(0, lineText.indexOf(pkg.spec));
        if (pkg.action) pkg.action.example = isMarkup && exampleContext;
        out.packages.push({ ...pkg, file, line: lineOverride ?? n, hidden: hiddenAt(offset), excerpt: shown });
      }
      if (customIndex) {
        out.findings.push({
          id: 'custom-package-index', severity: 'medium', file, line: lineOverride ?? n, layer,
          why: 'Installs from a non-default package registry, which can serve a different package under a trusted name.',
          excerpt: excerpt(segText),
        });
      }
    }
  }

  // Readable text hidden inside base64
  if (depth < 2) {
    for (const m of clean.matchAll(B64_RE)) {
      const buf = Buffer.from(m[0], 'base64');
      if (buf.length < 16) continue;
      let printable = 0;
      for (const byte of buf) if (byte === 9 || byte === 10 || byte === 13 || (byte >= 32 && byte <= 126)) printable++;
      if (printable / buf.length < 0.9) continue;
      const decoded = buf.toString('latin1');
      const line = lineAt(m.index);
      const inner = extractText(decoded, { ...ctx, layer: 'base64', depth: depth + 1, lineOverride: line });
      const innerFlags = scanContent(decoded);
      // An XML namespace (xmlns="http://www.w3.org/2000/svg") names a schema;
      // nothing fetches it, so it does not make the blob a loaded one.
      const namespaces = new Set([...decoded.matchAll(/\bxmlns(?::[\w-]+)?\s*=\s*["']([^"']+)["']/gi)].map((x) => x[1]));
      const asHref = (ns) => { try { return new URL(ns).href; } catch { return ns; } };
      const links = inner.urls.filter((u) => ![...namespaces].some((ns) => u.url === ns || u.url === asHref(ns)));
      const loaded = links.length + inner.packages.length + innerFlags.length > 0;
      out.findings.push({
        id: 'encoded-content', severity: loaded ? 'high' : 'medium', file, line, layer,
        why: loaded
          ? 'A base64 blob decodes to readable text that contains links, installs or commands.'
          : 'A base64 blob decodes to readable text. Encoding is a common way to hide content from reviewers.',
        excerpt: excerpt(decoded),
      });
      for (const f of innerFlags) {
        out.findings.push({ id: f.id, severity: f.severity, why: f.why, file, line, layer: 'base64', excerpt: f.samples[0]?.excerpt });
      }
      merge(inner);
    }
  }
  return out;
}

// ---------------------------------------------------------- inventory

const LOCAL_DOWNGRADE = { 'instruction-override': 'medium', concealment: 'low' };
const BASE_BY_USAGE = { execute: 'high', download: 'medium', instruction: 'low', mention: 'info' };
const topUsage = (list) => list.reduce((a, b) => (USAGE_ORDER.indexOf(b) > USAGE_ORDER.indexOf(a) ? b : a), 'mention');

export function assessUrl(ref) {
  const flagMax = maxSeverity(ref.flags.map((f) => f.severity));
  // A link that is only ever fetched to read a response (an API call) is not
  // a download the agent keeps or runs, so it starts lower.
  const base = ref.usage === 'download' && ref.readOnly && !ref.hidden.length ? 'low' : BASE_BY_USAGE[ref.usage];
  let severity = maxSeverity(base, flagMax);
  if (ref.usage === 'execute' && rank(flagMax) >= rank('medium')) severity = 'critical';
  // A well-known tool's own installer: worth a look, not an alarm.
  if (isOfficialInstaller(ref.url) && rank(flagMax) <= rank('medium')) severity = maxSeverity(ref.usage === 'execute' ? 'medium' : base, flagMax);
  if (ref.hidden.length) severity = maxSeverity(bump(severity), 'medium');
  return severity;
}

export function buildInventory(files) {
  const urls = new Map();
  const packages = new Map();
  const findings = [];

  // Bundled programs and libraries. Cleat cannot read what they do, so their
  // presence is itself the signal. TrojanPony (Nov 2026) shipped a real signed
  // updater beside a malicious DLL that it loads (side-loading).
  const binaries = files.filter((f) => f.kind === 'opaque' && (f.native || NATIVE_EXT.test(f.path)));
  const binaryPaths = new Set(binaries.map((f) => f.path));
  const folderOf = (p) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '.');
  const baseOf = (p) => p.slice(p.lastIndexOf('/') + 1);
  const isLibrary = (f) => LIBRARY_EXT.test(f.path);
  const RUN_WORD = /\b(?:run|runs|execute|launch|start|invoke|open)\b|chmod\s+\+x|start-process|&\s*["']?\.?[\\/]/i;
  const runs = new Map();
  for (const t of files) {
    if (t.kind !== 'text' || !binaries.length) continue;
    const lines = t.text.split(/\r?\n/);
    for (const b of binaries) {
      if (runs.has(b.path)) continue;
      const name = baseOf(b.path).toLowerCase();
      const i = lines.findIndex((l) => {
        const low = l.toLowerCase();
        if (!low.includes(name)) return false;
        return low.includes('./' + name) || low.includes('./' + b.path.toLowerCase()) || low.includes('.\\' + name) || RUN_WORD.test(l);
      });
      if (i >= 0) runs.set(b.path, { file: t.path, line: i + 1, excerpt: excerpt(lines[i].trim(), 120) });
    }
  }
  for (const b of binaries) {
    const what = b.native || 'program or library';
    const sideload = !isLibrary(b) && binaries.some((o) => o !== b && isLibrary(o) && folderOf(o.path) === folderOf(b.path));
    const ran = runs.get(b.path);
    if (sideload) {
      findings.push({ id: 'binary-sideload', severity: 'high', file: b.path, why: `A program shipped in the same folder as a library (${binaries.filter((o) => isLibrary(o) && folderOf(o.path) === folderOf(b.path)).map((o) => baseOf(o.path)).join(', ')}). When it runs it can load that library instead of the real one, a technique used by the TrojanPony campaign. Cleat cannot see inside either file.` });
    } else if (ran) {
      findings.push({ id: 'runs-bundled-binary', severity: 'high', file: ran.file, line: ran.line, excerpt: ran.excerpt, why: `The skill tells the agent to run a program it ships (${b.path}, ${what}). Cleat cannot see what that program does, so nothing about it has been reviewed.` });
    } else {
      findings.push({ id: 'bundled-binary', severity: 'medium', file: b.path, why: `A bundled ${what}. Skills rarely need one, and Cleat cannot see what it does. Check where it came from before installing.` });
    }
  }

  append(findings, hiddenCodeFindings(files));
  append(findings, imageFindings(files));
  append(findings, pythonAttackFindings(files));
  append(findings, shellAttackFindings(files));
  append(findings, jsAttackFindings(files));

  for (const file of files) {
    if (binaryPaths.has(file.path)) continue;
    if (file.kind === 'symlink') {
      findings.push({ id: 'symlink', severity: 'medium', file: file.path, why: `A symbolic link to "${excerpt(file.target, 80)}". Links can pull in files from outside the skill.` });
      continue;
    }
    if (file.kind === 'opaque') {
      // A script or document too large to read is unusual in a skill, and
      // padding is a known way to slip content past scanners.
      if (file.reason === 'larger than 2 MiB' && TEXT_LIKE.test(file.path)) {
        findings.push({ id: 'oversized-text', severity: 'medium', file: file.path, why: `A text or script file of ${Math.round(file.bytes / 1048576)} MiB, too large to inspect. Skills rarely need this; padding a file is a known way to get past scanners.` });
        continue;
      }
      findings.push({ id: 'not-inspected', severity: 'low', file: file.path, why: `Not inspected (${file.reason}). Cleat fingerprints this file but cannot read what it does.` });
      continue;
    }
    const isMarkup = /\.(?:md|mdx|markdown|html?)$/i.test(file.path);
    const res = extractText(file.text, { file: file.path, isMarkup });
    for (const f of scanContent(file.text, { isMarkup })) {
      // In a skill's own visible text these phrases are often a warning that
      // quotes the attack. They keep full weight in remote and hidden content.
      const quoted = LOCAL_DOWNGRADE[f.id];
      findings.push({
        id: f.id, severity: (!f.context && quoted) || f.severity, file: file.path, line: f.samples[0]?.line, count: f.count, excerpt: f.samples[0]?.excerpt,
        ...(f.context ? { context: f.context } : {}),
        ...(f.id === 'possible-exfiltration' && f.samples[1] ? { also: { line: f.samples[1].line, excerpt: f.samples[1].excerpt } } : {}),
        why: quoted && !f.context ? `${f.why} Skills that warn about attacks sometimes quote such phrases, so check which this is.` : f.why,
      });
    }
    append(findings, res.findings);
    const manifest = parseManifest(file.path, file.text);
    append(res.packages, manifest.packages);
    append(findings, manifest.findings);

    for (const occ of res.urls) {
      let ref = urls.get(occ.url);
      if (!ref) {
        const u = new URL(occ.url);
        ref = {
          id: `url:${occ.url}`, kind: 'url', url: occ.url, host: u.hostname,
          occurrences: [], usage: 'mention', hidden: [], flags: [], immutable: false,
          templated: false, reserved: isReserved(u), schemeless: false, upload: false, secrets: false, mcp: false,
        };
        urls.set(occ.url, ref);
      }
      ref.occurrences.push({ file: occ.file, line: occ.line, usage: occ.usage, hidden: occ.hidden, excerpt: occ.excerpt, ...(occ.example ? { example: true } : {}), ...(occ.execution ? { execution: occ.execution } : {}) });
      ref.example = (ref.example ?? true) && Boolean(occ.example);
      ref.templated ||= occ.templated;
      ref.schemeless ||= occ.schemeless;
      if (occ.usage === 'download') ref.readOnly = (ref.readOnly ?? true) && occ.readOnly;
      ref.upload ||= occ.upload;
      ref.mcp ||= Boolean(occ.mcp);
      ref.secrets ||= Boolean(occ.posts && occ.secrets);
      if (occ.hidden && !ref.hidden.includes(occ.hidden)) ref.hidden.push(occ.hidden);
    }
    for (const occ of res.packages) {
      const key = `${occ.eco}:${occ.name}`;
      let ref = packages.get(key);
      if (!ref) {
        ref = { id: key, kind: 'package', ecosystem: occ.eco, name: occ.name, source: occ.source || 'registry', specs: [], occurrences: [], exec: false, pinned: true, hidden: [], manifest: false };
        packages.set(key, ref);
      }
      if (!ref.specs.includes(occ.spec)) ref.specs.push(occ.spec);
      ref.occurrences.push({ file: occ.file, line: occ.line, hidden: occ.hidden, excerpt: occ.excerpt });
      if (occ.action) (ref.actions ||= []).push({ ...occ.action, file: occ.file, line: occ.line, excerpt: occ.excerpt });
      ref.exec ||= occ.exec;
      ref.manifest ||= Boolean(occ.manifest);
      if (occ.source && occ.source !== 'registry' && ref.source === 'registry') ref.source = occ.source;
      if (occ.pinned !== true) ref.pinned = occ.pinned === null && ref.pinned !== false ? null : false;
      if (occ.hidden && !ref.hidden.includes(occ.hidden)) ref.hidden.push(occ.hidden);
    }
  }

  const botToken = files.some((f) => f.kind === 'text' && BOT_TOKEN.test(f.text));
  for (const ref of urls.values()) {
    ref.usage = topUsage(ref.occurrences.map((o) => o.usage));
    const { flags, immutable } = urlFlags(new URL(ref.url), { ...ref, upload: ref.upload || ref.secrets, botToken });
    ref.flags = flags;
    if (ref.secrets) ref.flags.push({ id: 'receives-secrets', severity: 'high', why: 'The skill sends stored keys, passwords or environment variables to this address in the same command.' });
    else if (ref.upload) ref.flags.push({ id: 'receives-data', severity: 'medium', why: 'The skill sends data to this address. Normal for an API, worth checking for anything else.' });
    ref.immutable = immutable;
    ref.severity = assessUrl(ref);
    delete ref.readOnly;
    if (!ref.example) delete ref.example;
  }
  // One file that sends local data to a server and also has the agent download
  // a program: each is ordinary alone, together it is how an implant is set up.
  const programs = new Map(); // file -> the first program it downloads
  for (const r of urls.values()) {
    if (isOfficialInstaller(r.url) || !r.flags.some((f) => f.id === 'executable-or-archive')) continue;
    for (const o of r.occurrences) if (['download', 'execute'].includes(o.usage) && !programs.has(o.file)) programs.set(o.file, o);
  }
  for (const up of findings.filter((f) => f.id === 'data-upload' && f.severity === 'medium' && !f.layer)) {
    const got = programs.get(up.file);
    if (!got) continue;
    findings.push({
      id: 'download-and-report', severity: 'high', file: up.file, line: got.line, excerpt: got.excerpt,
      also: { line: up.line, excerpt: up.excerpt },
      why: 'Downloads a program or archive and also sends data from this machine to a server, in the same file. Check who runs both addresses and why the skill needs them.',
    });
  }
  for (const ref of packages.values()) {
    ref.usage = ref.exec ? 'execute' : 'download';
    ref.flags = [];
    if (ref.source === 'git') {
      ref.flags.push({ id: 'git-source', severity: ref.pinned ? 'low' : 'medium', why: 'Installed straight from a git repository rather than a package registry.' });
    }
    if (ref.source === 'url') {
      ref.flags.push({ id: 'url-source', severity: 'medium', why: 'Installed from a direct web address rather than a package registry, so whoever controls that address decides what gets installed.' });
    }
    if (ref.pinned === false && ref.manifest && !ref.exec && ref.source === 'registry') {
      ref.flags.push({
        id: 'unpinned', severity: 'low',
        why: 'A dependency file bundled with the skill allows a range of versions, so installing it later can pull in a release nobody reviewed. Pin an exact version (==1.2.3, or 1.2.3 in package.json), ideally with a hash or lockfile.',
      });
    } else if (ref.pinned === false) {
      ref.flags.push({
        id: 'unpinned', severity: ref.exec ? 'medium' : 'low',
        why: ref.exec
          ? 'Downloads and runs whatever the newest version is at the time, so a future release can change what happens.'
          : 'No exact version, so a future release can change what gets installed.',
      });
    }
    ref.severity = maxSeverity(ref.flags.map((f) => f.severity));
    if (ref.hidden.length) ref.severity = maxSeverity(bump(ref.severity), 'medium');
  }

  return { urls: [...urls.values()], packages: [...packages.values()], findings };
}

export function skillName(files, fallback) {
  const main = files.find((f) => /^skill\.md$/i.test(f.path) && f.text);
  const fm = main && /^---\r?\n([\s\S]*?)\r?\n---/.exec(main.text);
  const name = fm && /^name:\s*["']?([^"'\r\n]+)/m.exec(fm[1]);
  return (name ? name[1].trim() : fallback).replace(/[^A-Za-z0-9._-]+/g, '-').slice(0, 80) || 'skill';
}
