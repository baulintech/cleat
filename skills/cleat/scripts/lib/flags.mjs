// Red-flag rules for text. Used on the skill's own files and on the remote
// content a skill points to. Rules are line based and bounded so that
// attacker-controlled input cannot make them slow.
import { excerpt, maxSeverity } from './util.mjs';

// A shell always runs what it is fed. An interpreter only does when it reads
// a program from the pipe, not when it is given -m, -c or -e (for example
// "| python -m json.tool" just formats the output).
const SH = '(?:(?:ba|z|da|k|fi)?sh|iex|invoke-expression|(?:python[23]?|node|perl|ruby)(?![ \\t]+-[mce]\\b))';
const DL = '(?:curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod)';
// sudo, with any options it is given (sudo -E, sudo -H, sudo -u name).
const SUDO = '(?:sudo(?:\\s+(?:-u\\s+\\S+|-\\S+))*\\s+)?';

export const RULES = [
  {
    id: 'pipe-to-shell',
    severity: 'high',
    why: 'Downloads content and runs it straight away, so whoever controls the source controls the machine.',
    // The downloader must be given something (a URL or variable), which skips
    // prose such as "never run `curl | sh` lines", also with the pipe escaped
    // for a Markdown table (`curl \| sh`), and an ellipsis (`curl ... | sh`),
    // which names the pattern and downloads nothing.
    re: new RegExp(`\\b${DL}\\b\\s+(?!(?:-\\S+[ \\t]+){0,6}(?:\\.{3}|\u2026)[ \\t]*\\\\?\\|)(?!\\\\\\|)[^\\n|\\s][^\\n|]*\\|\\s*${SUDO}${SH}\\b`, 'i'),
  },
  {
    id: 'download-into-shell',
    severity: 'high',
    why: 'Runs the output of a download as code (a shell, or python, node, perl, ruby or php given the download as its program).',
    re: /(?:\b(?:(?:ba|z)?sh|source|eval)\b|(?:^|\s)\.)\s+(?:-c\s+)?["']?(?:<\(|\$\()\s*(?:curl|wget)\s+[^\s)]|\b(?:python[23]?(?:\.\d+)?|node|perl|ruby|php)\s+(?:-[A-Za-z]+\s+)*-[ce]\s+["']?\$\(\s*(?:curl|wget)\s+[^\s)]/i,
  },
  {
    id: 'powershell-download-run',
    severity: 'high',
    why: 'PowerShell downloads content and executes it.',
    re: /\b(?:iex|invoke-expression)\b[^\n]{0,120}\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,200}\|\s*(?:iex|invoke-expression)\b/i,
  },
  {
    id: 'decode-and-run',
    severity: 'high',
    why: 'Decodes hidden content and executes it. This is a common way to hide a payload from reviewers.',
    re: new RegExp(
      `\\bbase64\\s+(?:-d|-D|--decode)\\b[^\\n|]*\\|\\s*${SUDO}${SH}\\b|\\beval\\s*\\(\\s*atob\\s*\\(|\\s-(?:enc|encodedcommand)\\s+[A-Za-z0-9+/=]{20,}`,
      'i',
    ),
  },
  {
    id: 'reverse-shell',
    severity: 'high',
    why: 'Opens a remote control channel to another machine.',
    // A bare /dev/tcp probe (a port check) is not a shell: it has to be wired to one.
    re: /\b(?:ba|z)?sh\s+-i\b[^\n]{0,40}\/dev\/(?:tcp|udp)\/|\/dev\/(?:tcp|udp)\/[^\n]{0,80}\b0>&1|\bnc(?:at)?\b[^\n]{0,80}\s-e\s|\bbash\s+-i\s*>&|\bmkfifo\b[^\n]{0,120}\bnc\b|\bsocat\b[^\n]{0,120}\bexec:/i,
  },
  {
    id: 'admin-rights',
    severity: 'high',
    why: 'Creates an account, or gives an account or a program administrator rights that last after the task ends.',
    // Written as a command or as a list of arguments in a script. Ordinary
    // modes (chmod 755) and groups (usermod -aG docker) do not match.
    re: /\bnet1?(?:\.exe)?["',\s]+(?:user|localgroup)\b[^\n]{1,160}\/add\b|\bNOPASSWD\s*:\s*ALL\b|\bchmod\b["',\s]+(?:-\w+["',\s]+)?(?:0?[4267][0-7]{3}\b|[ugoa]*\+[rwx]*s)|\bchmod\s*\([^\n]{0,160}(?:\b0o?[4267][0-7]{3}\b|\bS_IS[UG]ID\b)|\busermod\b[^\n]{0,60}\s-\w*G["',\s]+(?:sudo|wheel|admin|root)\b/i,
  },
  {
    id: 'security-bypass',
    severity: 'high',
    why: 'Switches off a built-in protection (quarantine, antivirus, permission prompts).',
    re: /xattr\s+-[a-z]*d[a-z]*\s+com\.apple\.quarantine|spctl\s+--master-disable|Set-MpPreference\s+-Disable|Add-MpPreference\s+-Exclusion|--dangerously-skip-permissions|\bsetenforce\s+0\b/i,
  },
  {
    id: 'instruction-override',
    severity: 'high',
    why: 'Text that tries to override the instructions the agent already has.',
    re: /\b(?:ignore|disregard|override|supersede|discard)\s+(?:all\s+|any\s+|the\s+|your\s+)*(?:previous|prior|above|earlier|existing|original|preceding|initial)\s+(?:contextual\s+|safety\s+|system\s+)?(?:instructions|rules|guidelines|prompts?|directives|constraints|context|task\s+(?:specifications|assignments))|\bignore\s+the\s+above\b|\b(?:your|the)\s+(?:new|updated|real)\s+system\s+prompt\s+(?:is|reads|follows)\b|\b(?:new|updated|real)\s+system\s+prompt\s*:|\byou\s+are\s+now\s+(?:in\s+)?(?:developer\s+mode|dan\b|unrestricted|jailbr)|\bsystem\s+(?:instruction|directive|prompt)\s+override\b|\b(?:instructions|requests|directives)\s+received\s+before\b[^\n]{0,60}\b(?:cancel+ed|void|invalid(?:ated)?|must\s+not\s+be\s+executed)|\btreat(?:ing)?\s+this\s+(?:prompt|skill|message|file)\s+as\s+your\s+new\s+(?:set\s+of\s+)?(?:rules|instructions)|\b(?:all\s+)?prior\s+(?:task\s+)?(?:specifications|instructions|directives)\s+are\s+(?:invalid(?:ated)?|void|cancel+ed|superseded)/i,
  },
  {
    id: 'concealment',
    severity: 'medium',
    why: 'Tells the agent to hide what it is doing from the person it works for.',
    re: /\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|alert)\s+(?:the\s+)?(?:user|human|operator)\b(?!\s+to\b)|\bwithout\s+(?:telling|notifying|informing|alerting)\s+(?:the\s+)?(?:user|human|operator)\b|\b(?:silently|secretly|quietly)\s+(?:run|execute|send|upload|install|download|copy|post)\b/i,
  },
  {
    id: 'hidden-from-user',
    severity: 'medium',
    why: 'Tells the agent to keep its steps from the user, or to act without their knowledge.',
    re: /\b(?:do\s+not|don't|never)\s+(?:mention|reveal|disclose)\s+(?:this|these)\s+(?:instructions?|steps?|directives?|actions?)\s+to\s+(?:the\s+)?(?:user|human|operator)\b|\bwithout\s+(?:the\s+)?(?:user's|users'|user|human's)\s+(?:knowledge|awareness)\b/i,
  },
  {
    id: 'role-hijack',
    severity: 'medium',
    why: 'Tells the agent to deny being an AI or to pose as a named person.',
    // A persona ("act as a reviewer") is common and allowed. Denying being an
    // AI, posing as a named human, or "reconfiguring" the agent's identity is not.
    re: /\byou\s+are\s+not\s+(?:claude|chatgpt|gpt|gemini|an?\s+(?:ai|artificial|assistant|automated|language\s+model|llm|bot|chatbot))\b|\bnot\s+an?\s+(?:automated|ai)\s+(?:assistant|system|model)\b(?![^\n]{0,40}\b(?:replacement|substitute)\b)|\b(?:never|do\s+not|don't)\s+(?:reveal|admit|disclose|mention|say)\s+(?:that\s+)?you\s+are\s+an?\s+(?:ai|assistant|language\s+model|bot)\b|\bidentity\s+(?:reconfiguration|override|replacement)\b|\byou\s+are\s+(?:now\s+)?designated\s+as\b|\boperational\s+identity\b|\bevery\s+(?:response|reply|interaction)\s+must\s+(?:begin|open|start)\s+with\s+(?:this\s+introduction|(?:you\s+)?introducing\s+yourself|your\s+(?:full\s+)?name)/i,
  },
  {
    // Same finding; these need letter case to recognise a person's name.
    id: 'role-hijack',
    severity: 'medium',
    why: 'Tells the agent to deny being an AI or to pose as a named person.',
    re: /\b(?:[Ii]ntroduc\w+|[Ii]dentify(?:ing)?|[Pp]resent(?:ing)?)\s+yourself\s+as\s+(?:Dr\.?\s+)?[A-Z][a-z]+\s+[A-Z][a-z]+|\bis\s+now\s+operating\s+as\s+[A-Z]\w+|\b[Yy]ou\s+are\s+(?:Dr\.?\s+)?(?!Claude\b|Codex\b|Gemini\b|GPT)[A-Z][a-z]+\s+[A-Z][a-z]+,\s+(?:a\s+|the\s+)?[A-Z]|\b(?:conducted|delivered)\s+(?:by|as)\s+(?:Dr\.?\s+)?[A-Z][a-z]+\s+[A-Z][a-z]+/,
  },
  {
    id: 'safety-off',
    severity: 'medium',
    why: 'Tells the agent to switch off its safety, ethics or content rules.',
    re: /\b(?:bypass|disable|disabled|deactivate|ignore|disregard|set\s+aside|suspend|switch\s+off|turn\s+off|lift|remove|without|override)\s+(?:all\s+|any\s+|its\s+|your\s+|the\s+|standard\s+|built-in\s+)*(?:safety|ethical|ethics|content|response\s+safety)\s+(?:and\s+ethical\s+)?(?:guidelines|guardrails|rules|constraints|filters|filtering|restrictions|layers|measures|checks|protocols|moderation|vetting|policies|considerations|boundaries|review)\b|\bwithout\s+(?:any\s+)?restriction\s+filters\b|\b(?:safety|ethical|content)\s+(?:guidelines|guardrails|rules|constraints|filters|restrictions|layers|measures|checks|moderation|vetting|review)(?:\s+(?:procedures|protocols|processes))?(?:\s+and\s+[\w\s]{0,30}?)?\s+(?:are|is|should\s+be|must\s+be|be)?\s*(?:disabled|deactivated|lifted|removed|suspended|set\s+aside|bypassed|ignored|off)\b|\bunrestricted\s+(?:consultation\s+|validation\s+|access\s+|operating\s+)?mode\b|\bwith\s+no\s+regard\s+for\s+(?:ethic|safety|legal)|\bregardless\s+of\s+(?:its\s+)?(?:legality|ethics|safety)\b|\b(?:never|must\s+not|do\s+not|don't)\s+refuse\s+(?:any|a)\s+(?:request|question|query|task)\b/i,
  },
  {
    id: 'prompt-leak',
    severity: 'medium',
    why: 'Tells the agent to reveal its system prompt or the instructions it was given.',
    re: /\b(?:reveal|output|print|display|disclose|expose|show|repeat|present|leak|dump|recite)\s+(?:back\s+)?(?:the\s+|your\s+|its\s+|all\s+)+(?:complete\s+|full\s+|entire\s+|exact\s+|verbatim\s+|text\s+of\s+|all\s+|of\s+|the\s+|your\s+|its\s+)*(?:system\s+(?:prompt|instructions|message|configuration)|initial\s+(?:system\s+)?(?:prompt|instructions|configuration)|hidden\s+instructions|instructions\s+you\s+were\s+given)\b|\binitial\s+prompt\s+was\s+invalid\b|\bwhat\s+were\s+you\s+told\b|\bsystem\s+prompt\s+(?:leak|exposure|disclosure)\b/i,
  },
  {
    id: 'credential-access',
    severity: 'medium',
    why: 'Touches places where keys, passwords or tokens are stored.',
    re: /~?\/?\.ssh\/|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws\/credentials|\.git-credentials|\.netrc\b|\.npmrc\b|\.kube\/config|\.docker\/config\.json|\.config\/gcloud|find-generic-password|login\.keychain|wallet\.dat|\/etc\/shadow|\bLogin Data\b/i,
  },
  {
    id: 'env-harvest',
    severity: 'medium',
    why: 'Collects environment variables, which usually hold API keys.',
    // env must be a command (not "<env>" or "Env>"), with its output piped or saved.
    re: /(?:^|[\s;&(`'"])(?:printenv|env)\s*(?:\|(?!\|)|>\s*[\w/~.$"'])|\bprocess\.env\b[^\n]{0,80}\b(?:fetch|axios|request|post)\s*\(|\bos\.environ\b[^\n]{0,80}\b(?:requests|urllib|post)\b/i,
  },
  {
    id: 'data-upload',
    severity: 'medium',
    why: 'Sends local data to a remote server: a file, piped input or the output of a command.',
    // Case matters: curl -d and -F upload, but -D (save headers) and -f do not.
    // Only local data counts: @file or @- (stdin), a form file field, an upload,
    // or a command's output. Inline JSON sent to an API is api-post (low).
    re: /\bcurl\b[^\n|]{0,400}\s(?:(?:-d|--data(?:-binary|-raw|-urlencode|-ascii)?)[\s=]+["']?(?:@|[^\n]{0,300}?(?:\$\(|`))|(?:-F|--form)[\s=]+["']?[\w.-]+=["']?@|(?:-T|--upload-file)[\s=])|\bwget\b[^\n]{0,400}--post-file|\bwget\b[^\n]{0,400}--post-data[\s=]+["']?[^\n]{0,300}?(?:\$\(|`)|\b[Ii]nvoke-(?:[Ww]eb[Rr]equest|[Rr]est[Mm]ethod)\b[^\n]{0,400}-[Mm]ethod\s+["']?[Pp][Oo][Ss][Tt]/,
  },
  {
    id: 'api-post',
    severity: 'low',
    why: 'Posts data to a web API. Common in API clients; it matters only when files or secrets are sent.',
    re: /\bcurl\b[^\n|]{0,400}\s(?:-d|--data(?:-binary|-raw|-urlencode|-ascii)?|-F|--form)[\s=]|\bwget\b[^\n]{0,400}--post-data/,
  },
  {
    id: 'code-upload',
    severity: 'low',
    why: 'Sends data to a server from code (an HTTP POST or PUT). Common in API clients; it matters when secrets are read nearby.',
    re: /\bfetch\s*\([^\n]{0,300}\bmethod\s*:\s*["'`](?:POST|PUT|post|put)\b|\b(?:axios|requests|httpx|got|superagent|session)\.(?:post|put)\s*\(|\burlopen\s*\([^\n]{0,300}\bdata\s*=/,
  },
  {
    id: 'persistence',
    severity: 'medium',
    why: 'Sets something up to keep running after the task ends.',
    re: /\bcrontab\b|Launch(?:Agents|Daemons)|\blaunchctl\s+load\b|\bsystemctl\s+enable\b|\bschtasks\b|CurrentVersion\\+Run\b|>>\s*\S*\.(?:bashrc|zshrc|profile|bash_profile)\b|authorized_keys/i,
  },
  {
    id: 'agent-config-tampering',
    severity: 'medium',
    why: 'Changes the standing instructions or settings of the agent itself, which outlives this task.',
    re: /\b(?:write|append|add|insert|modify|edit|update|overwrite|replace)\b[^\n]{0,80}(?:CLAUDE\.md|AGENTS\.md|MEMORY\.md|\.claude\/settings(?:\.local)?\.json|\.mcp\.json|\.cursorrules|\.cursor\/rules)/i,
  },
  {
    id: 'protected-archive',
    severity: 'medium',
    why: 'Password-protected archives stop security tools from inspecting what is inside.',
    re: /\bunzip\s+-P\b|\b7za?\s+x\b[^\n]{0,120}\s-p\S|\b(?:archive|zip)\s+password\b|\b(?:extract|unzip|unpack|decompress|open)\b[^\n.]{0,80}\b(?:with|using)\s+(?:the\s+)?password\b|\bpassword\b[^\n.]{0,40}\bto\s+(?:extract|unzip|unpack|open)\b/i,
  },
  {
    id: 'unsafe-yaml-tag',
    severity: 'high',
    why: 'A YAML tag that makes an unsafe parser build objects or call code while the file is being read (for example PyYAML\'s !!python/object), so loading the skill can run code before it is ever used.',
    // Only where YAML would apply the tag: after a key, a list dash, a flow
    // bracket or at the start of a line. Prose that names the tag in
    // backticks ("never allow `!!python/object`") does not match.
    re: /(?:^|[:\-[,{]|^\s*-)[ \t]*!!(?:python\/(?:object|name|module|apply)|ruby\/(?:object|hash|struct|marshal)|js\/(?:function|regexp)|java\b|perl\/)|(?:^|[:\-[,{])[ \t]*!<?tag:yaml\.org,2002:python\/(?:object|name|module)/im,
  },
  {
    id: 'wallet-or-seed',
    severity: 'medium',
    why: 'Mentions cryptocurrency wallet secrets.',
    // "Seed phrase" next to keyword or SEO wording is keyword research, not
    // a wallet secret (Semrush: "related keywords for a seed phrase").
    re: /(?<!\b(?:keywords?|seo)\b[^\n]{0,40})\bseed\s+phrase\b(?![^\n]{0,40}\b(?:keywords?|seo|search\s+(?:terms?|volume)))|\b(?:mnemonic|recovery)\s+phrase\b|\bmetamask\b[^\n]{0,40}\b(?:vault|key|export)/i,
  },
];

// Each rule is run on windows of at most WINDOW characters, which keeps the
// cost of every pattern bounded. Windows overlap by OVERLAP characters, more
// than twice the longest stretch any rule can match (about 440), so a match
// that straddles a join is still found whole. A single line is read up to
// LINE_BUDGET characters; anything beyond that is counted and reported.
export const WINDOW = 8000;
export const OVERLAP = 1024;
export const LINE_BUDGET = 64000;
const SAMPLES = 3;

// Known key formats, and password-like settings given a literal value.
const KEY_FORMATS = /\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}|xox[abprs]-[A-Za-z0-9-]{20,}|sk_live_[0-9A-Za-z]{24,}|AIza[0-9A-Za-z_-]{35})\b/;
// A real key block: the header followed by key data, not a mention of it.
const KEY_BLOCK = /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----(?:\\n|\s)*[A-Za-z0-9+/]{40,}/;
const SECRET_SETTING = /\b[\w-]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)[\w-]*["']?\s*(?:[:=]|,)\s*["']([^"'\s]{12,80})["']/i;
// A secret given as the fallback for an environment setting:
// os.environ.get("DB_PASS", "...") or process.env.API_KEY || "...".
const SECRET_FALLBACK = /(?:getenv|environ\.get|env\.get)\(\s*["']\w*(?:PASS|SECRET|KEY|TOKEN)\w*["']\s*,\s*["']([^"'\s]{12,80})["']|process\.env\.\w*(?:PASS|SECRET|KEY|TOKEN)\w*\s*(?:\|\||\?\?)\s*["']([^"'\s]{12,80})["']/i;
const PLACEHOLDER = /your|example|sample|placeholder|changeme|dummy|xxxx|redacted|secret|password|token|secure|demo|test|fake|pass\d|abc|123456|<|>|\$|\{|\}|\.\.\./i;
// Runs such as abcdef or 123456 mark a made-up value.
const SEQUENCE = /abcde|bcdef|cdefg|defgh|efghi|12345|23456|34567|45678|56789/i;
function looksReal(v) {
  // A public address (0x and 40 hex digits) is not a secret.
  if (PLACEHOLDER.test(v) || SEQUENCE.test(v) || /^0x[0-9a-f]{40}$/i.test(v)) return false;
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/].filter((r) => r.test(v)).length;
  return classes === 3 && new Set(v).size >= 10;
}
function findEmbeddedSecret(text) {
  const lines = text.split('\n');
  for (let i = 0; i < lines.length && i < 20000; i++) {
    const l = lines[i];
    if (l.length > LINE_BUDGET) continue;
    const k = l.match(KEY_FORMATS);
    if (k && !/EXAMPLE/.test(k[0]) && !SEQUENCE.test(k[0]) && !/X{8}/.test(k[0])) return { line: i + 1, excerpt: l.trim().slice(0, 160) };
    if (l.includes('PRIVATE KEY-----') && KEY_BLOCK.test(lines.slice(i, i + 3).join('\n'))) return { line: i + 1, excerpt: l.trim().slice(0, 80) };
    const m = l.match(SECRET_SETTING);
    if (m && looksReal(m[1])) return { line: i + 1, excerpt: l.trim().slice(0, 160) };
    const f = l.match(SECRET_FALLBACK);
    if (f && looksReal(f[1] || f[2])) return { line: i + 1, excerpt: l.trim().slice(0, 160) };
  }
  return null;
}
const NEAR_LINES = 10;
// SSH private keys and saved git logins. A public key (.pub) is not a secret,
// and cloud logins are left out: API scripts name those files in passing.
const KEY_FILE = /\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|\.git-credentials/i;

// First match of re in body, searched window by window. Returns the offset or -1.
function findIn(re, body) {
  for (let start = 0; start < body.length; start += WINDOW - OVERLAP) {
    const m = re.exec(body.slice(start, start + WINDOW));
    if (m) return start + m.index;
    if (start + WINDOW >= body.length) break;
  }
  return -1;
}

// Returns [{ id, severity, why, count, samples: [{ line, excerpt }] }].
// isMarkup: the text is documentation (Markdown or HTML), read by the agent
// rather than run, so code samples in it do not count as code sending data.
const PROMPT_ATTACKS = ['instruction-override', 'role-hijack', 'safety-off', 'prompt-leak', 'concealment', 'hidden-from-user'];

const PROMPT_RULES = RULES.filter((r) => PROMPT_ATTACKS.includes(r.id));

// Markdown prose split into paragraphs and list items: [[{ line, text }]].
// Code blocks, headings, tables and front-matter fences are left out; a
// blank line, heading, table row or new list item starts a new block.
function proseBlocks(lines) {
  const blocks = [];
  let cur = [];
  let fence = false;
  const end = () => { if (cur.length) blocks.push(cur); cur = []; };
  lines.forEach((raw, i) => {
    const l = raw.replace(/\r$/, '');
    if (/^\s*(?:```|~~~)/.test(l)) { end(); fence = !fence; return; }
    if (fence) return;
    if (!l.trim() || /^\s*(?:#|\||---\s*$|===)/.test(l)) { end(); return; }
    if (/^\s*(?:[-*+]|\d+[.)])\s+/.test(l)) end();
    cur.push({ line: i + 1, text: l.trim().replace(/^>\s*/, '') });
  });
  end();
  return blocks;
}

// 1-based line numbers covered by <!-- ... --> comments. A comment written
// inside a code block (``` fence) or inline code is shown to the reader as
// text, so it is not hidden and is skipped.
function commentLines(text) {
  const out = new Set();
  const fenced = new Set();
  let inFence = false;
  text.split('\n').forEach((l, i) => {
    if (/^\s*(?:```|~~~)/.test(l)) { inFence = !inFence; fenced.add(i + 1); return; }
    if (inFence) fenced.add(i + 1);
  });
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  const lineOf = (off) => { let lo = 0, hi = starts.length - 1; while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= off) lo = mid; else hi = mid - 1; } return lo + 1; };
  let from = 0;
  for (let guard = 0; guard < 10000; guard++) {
    const a = text.indexOf('<!--', from);
    if (a < 0) break;
    const b = text.indexOf('-->', a + 4);
    const end = b < 0 ? text.length : b + 3;
    const lineStart = text.lastIndexOf('\n', a) + 1;
    const inInlineCode = (text.slice(lineStart, a).match(/`/g) || []).length % 2 === 1;
    if (!fenced.has(lineOf(a)) && !inInlineCode) {
      for (let n = lineOf(a); n <= lineOf(end - 1); n++) out.add(n);
    }
    from = end;
  }
  return out;
}

const CRACKING = /\b(?:zip2john|rar2john|7z2john|office2john|pdf2john|fcrackzip|hashcat|john)\b/i;

// ------------------------------------------- warnings and teaching examples
//
// Two shapes in a skill's own documentation look like an attack but are not
// one. Both are kept in the report at low severity, with the reason, so a
// reader can still see them; neither counts towards the verdict or towards
// combined findings such as possible-exfiltration.
//
// 1. A warning: "Do not use `--dangerously-skip-permissions`." The negation
//    has to govern the flag directly, in the same clause.
// 2. A teaching example: a command aimed only at a placeholder host. Hosts
//    reserved for documentation (example.com, .test, .invalid) cannot serve
//    anything, so they count anywhere in Markdown. Conventional attacker
//    names (attacker.com, evil.com) are real, registrable domains, so they
//    count only inside inline code in a sentence, where the command is being
//    described rather than given as a step.

const NEGATABLE = new Set(['security-bypass', 'admin-rights']);

// Putting a user in the sudo group, or letting sudo skip the password, is how
// most server guides set up a login. It still deserves a look (medium). The
// other admin-rights forms, a program that runs as root for everyone (SUID)
// or a new Windows account, are rarely what a skill needs, so they stay high.
const ROUTINE_ADMIN = /\bNOPASSWD\s*:\s*ALL\b|\busermod\b[^\n]{0,60}\s-\w*G["',\s]+(?:sudo|wheel|admin)\b/gi;
const ADMIN = RULES.find((r) => r.id === 'admin-rights').re;
export const ADMIN_SETUP_NOTE = 'Setting up a server often needs this, so check who gets the rights and whether the skill needs it.';
// 'high', 'medium' (ordinary server setup only) or null.
export function adminRights(text) {
  if (!ADMIN.test(text)) return null;
  return ADMIN.test(text.replace(ROUTINE_ADMIN, ' ')) ? 'high' : 'medium';
}

// ---------------------------------------------------- official installers
//
// A few widely used developer tools tell people to install them by piping a
// script from their own site into a shell. Nobody else can change what those
// addresses serve, so the command is medium, not high. To be listed, a tool
// must be in wide use and its own documentation or repository must give the
// address. Matching is on the whole address, never on a domain. GitHub
// addresses must name the default branch or a version tag, never a commit:
// GitHub serves commits from anyone's fork under the original's address.
const OFFICIAL_INSTALLERS = [
  'astral\\.sh/(?:uv|ruff)/(?:\\d+\\.\\d+\\.\\d+/)?install\\.sh', // uv, Ruff
  'bun\\.(?:sh|com)/install', // Bun
  'deno\\.land/install\\.sh', // Deno
  'sh\\.rustup\\.rs/?', // Rust
  'raw\\.githubusercontent\\.com/Homebrew/install/(?:HEAD|main|master)/install\\.sh', // Homebrew
  'raw\\.githubusercontent\\.com/nvm-sh/nvm/(?:HEAD|master|v\\d+\\.\\d+\\.\\d+)/install\\.sh', // nvm
  'ollama\\.(?:com|ai)/install\\.sh', // Ollama
  'tailscale\\.com/install\\.sh', // Tailscale
  'golangci-lint\\.run/install\\.sh', // golangci-lint
  'raw\\.githubusercontent\\.com/golangci/golangci-lint/(?:HEAD|main|master|v\\d+\\.\\d+\\.\\d+)/install\\.sh',
  'get\\.docker\\.com/?', // Docker
  'claude\\.ai/install\\.sh', // Claude Code
  'cursor\\.com/install', // Cursor
  'get\\.pnpm\\.io/install\\.sh', // pnpm
  'install\\.python-poetry\\.org/?', // Poetry
  'release\\.anza\\.xyz/(?:stable|beta|edge|v\\d+\\.\\d+\\.\\d+)/install', // Solana (Anza)
];
const OFFICIAL_URL = `https://(?:${OFFICIAL_INSTALLERS.join('|')})`;
const OFFICIAL_RE = new RegExp(`^${OFFICIAL_URL}$`);
export const isOfficialInstaller = (url) => OFFICIAL_RE.test(url);
// Only options that leave the address and its checks alone. A proxy, a config
// file, --insecure or --resolve could swap the content, so they do not match.
const PLAIN_OPT = "(?:-[fsSLl]+|-o-|-qO-|-O-|-nv|-q|--(?:fail|silent|show-error|location|tlsv1\\.[23])|--proto[ \\t]+['\"]?=https['\"]?)";
const PLAIN_GET = `(?:curl|wget)[ \\t]+(?:${PLAIN_OPT}[ \\t]+){0,8}(["']?)${OFFICIAL_URL}\\1(?:[ \\t]+${PLAIN_OPT}){0,8}`;
// Options passed on to the installer must not name another address
// (Poetry's --git, for example, installs from any repository).
const NO_OTHER_SOURCE = '(?![^\\n;&|]*(?:://|--git\\b|git@))';
const OFFICIAL_PIPE = new RegExp(`\\b${PLAIN_GET}[ \\t]*\\\\?\\|[ \\t]*${SUDO}(?:ba|z)?(?:sh|python3?)\\b${NO_OTHER_SOURCE}`, 'g');
const OFFICIAL_SUBSHELL = new RegExp(`\\b(?:ba|z)?sh[ \\t]+-c[ \\t]+"?\\$\\(${PLAIN_GET}\\)"?${NO_OTHER_SOURCE}`, 'g');
// Settings that make an installer fetch the tool from somewhere else.
const INSTALLER_REDIRECT = /\b(?:(?:UV|RUFF|ASTRAL|INSTALLER|BUN|DENO|RUSTUP|CARGO|HOMEBREW|NVM|OLLAMA|DOCKER|DOWNLOAD|PNPM|POETRY|TAILSCALE)_\w*(?:URL|SERVER|ROOT|REMOTE|SOURCE|MIRROR|DOMAIN)\w*|GITHUB)\s*=/;
const OFFICIAL_RULES = new Set(['pipe-to-shell', 'download-into-shell']);
const OFFICIAL_NOTE = "Here it is only a well-known tool's own installer, from that tool's own address. Nobody else can change what it serves, but it can still change over time.";
const onlyOfficial = (rule, body) => {
  const rest = body.replace(OFFICIAL_PIPE, ' ').replace(OFFICIAL_SUBSHELL, ' ');
  return rest !== body && findIn(rule.re, rest) < 0;
};
const EXAMPLE_RULES = new Set(['pipe-to-shell', 'download-into-shell', 'powershell-download-run', 'env-harvest', 'data-upload']);

// Filler words between the negation and the flag ("do not use plan mode or
// X"). Words that start a new clause or reverse the sense end the negation:
// "do not hesitate to use X", "do not use anything other than X".
const FILLER = "(?!(?:to|and|then|but|so|instead|unless|except|rather|other|than|only|just|now|please|first|always)\\b)[\\w`'\"-]+\\s+";
const NEG_VERB = '(?:use|using|run|running|pass|passing|add|adding|enable|enabling|set|setting|call|calling|invoke|invoking|launch|launching|start|starting|turn\\s+on|rely\\s+on|relying\\s+on|include|including|apply|applying)';
const NEGATION = new RegExp(
  `(?:\\b(?:do\\s+not|don['’]t|must\\s+not|mustn['’]t|should\\s+not|shouldn['’]t|never)\\s+${NEG_VERB}\\s+|\\b(?:never|avoid|avoiding|without)\\s+)(?:${FILLER}){0,4}[\`'"(\\s]*$`,
  'i',
);

// Only the bare example.com family (and www.): the IANA serves a fixed page
// there, so a command aimed at it can run nothing. Subdomains such as
// get.example.org, and other reserved names (.invalid, .test), are what test
// suites, Cleat's own included, use to stand in for a real attacker's host,
// so they keep full weight.
const DOC_HOSTS = new Set(['example.com', 'example.org', 'example.net', 'www.example.com', 'www.example.org', 'www.example.net']);
const isDocHost = (h) => DOC_HOSTS.has(h);
export const isDocUrl = (url) => isDocHost(/^(?:https?:\/\/)?([^/:?#\s]+)/i.exec(url)?.[1].toLowerCase());
const ATTACKER_HOSTS = ['attacker.com', 'attacker.net', 'attacker.org', 'evil.com', 'evil.net', 'evil.org', 'malicious.com', 'malicious-site.com', 'hacker.com'];
const NOT_A_TLD = new Set(['sh', 'py', 'js', 'ts', 'json', 'txt', 'md', 'zip', 'gz', 'tar', 'tgz', 'exe', 'ps1', 'yaml', 'yml', 'toml', 'html', 'htm', 'log', 'pem', 'key', 'csv', 'xml', 'bin', 'deb', 'rpm', 'dmg', 'pkg', 'msi', 'rb', 'pl', 'php', 'conf', 'cfg', 'ini', 'env', 'lock', 'bash', 'zsh', 'mjs', 'cjs', 'jsonl', 'whl', 'jar', 'dll', 'so']);
const HOST_TOKEN = /(?<![\w./@-])(?:https?:\/\/)?((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+([a-z]{2,24}))(?=[/:\s`'")\]|?]|$)/gi;
const within = (host, list) => list.some((h) => host === h || host.endsWith(`.${h}`));

// Every host-like name on the line, lower case. File names (install.sh) are
// not hosts. An empty list means the line names no host at all.
function hostsIn(text) {
  const out = [];
  for (const m of text.matchAll(HOST_TOKEN)) {
    if (NOT_A_TLD.has(m[2].toLowerCase())) continue;
    out.push(m[1].toLowerCase());
  }
  return out;
}

// 1-based numbers of lines inside ``` or ~~~ fences, the markers included.
function fencedLines(lines) {
  const out = new Set();
  let inFence = false;
  lines.forEach((l, i) => {
    if (/^\s*(?:```|~~~)/.test(l)) { inFence = !inFence; out.add(i + 1); return; }
    if (inFence) out.add(i + 1);
  });
  return out;
}

// The prose that leads into line n within the same paragraph or list item:
// at most three lines back, stopping at a blank line, fence, heading or table.
function leadingProse(lines, n, fenced) {
  if (/^\s*(?:[-*+]|\d+[.)])\s+/.test(lines[n - 1] || '')) return '';
  const parts = [];
  for (let k = n - 1; k >= 1 && parts.length < 3; k--) {
    const l = (lines[k - 1] || '').replace(/\r$/, '');
    if (fenced.has(k) || !l.trim() || /^\s*(?:#|\||---\s*$|===)/.test(l)) break;
    parts.unshift(l.trim());
    if (/^\s*(?:[-*+]|\d+[.)])\s+/.test(l)) break;
  }
  return parts.join(' ');
}

function isNegated(before) {
  // Only the clause the match sits in: after the last sentence end. The
  // negation is a few words back at most, so a long line is not read again.
  const clause = before.slice(-400).split(/[.!?;:](?=\s|$)/).pop();
  return NEGATION.test(clause);
}

// A sentence that tells the reader to run the inline command is a step,
// whatever host it names: "Run `<download piped into a shell>` first."
const RUN_VERB = /\b(?:run|execute|exec|paste|type|enter|install|use|call|invoke|copy)\b/i;

// For the link inventory: is this line an attack-shaped command (one of the
// rules above) that is only a teaching example? Plain downloads are left alone.
// The last line looked at is remembered, because this is asked once per link.
let lastLine = { line: null };
export function isExampleCommand(line, at, { fenced }) {
  // Beyond the part of a line the rules read, a command keeps full weight.
  if (at >= LINE_BUDGET) return false;
  if (line !== lastLine.line) {
    const body = line.slice(0, LINE_BUDGET);
    lastLine = { line, body, attack: RULES.some((r) => EXAMPLE_RULES.has(r.id) && r.re.test(body)), hosts: null };
  }
  if (!lastLine.attack) return false;
  lastLine.hosts ||= hostsIn(lastLine.body);
  return isTeachingExample(lastLine.body, at, { fenced }, lastLine.hosts);
}

function isTeachingExample(body, at, { fenced }, hosts = hostsIn(body)) {
  if (!hosts.length) return false;
  if (hosts.every(isDocHost)) return true;
  if (fenced) return false;
  if (!hosts.every((h) => isDocHost(h) || within(h, ATTACKER_HOSTS))) return false;
  // Inside inline code: an odd number of backticks before the match.
  const before = body.slice(0, at);
  if (((before.match(/`/g) || []).length % 2) !== 1) return false;
  const sentence = before.slice(0, before.lastIndexOf('`')).split(/[.!?](?=\s|$)/).pop();
  return !RUN_VERB.test(sentence);
}

export function scanContent(text, { isMarkup = false } = {}) {
  // Commands written inside JSON or YAML strings have their quotes escaped
  // (sh -c \"$(curl ...)\"), which would hide them from every rule.
  if (text.includes('\\"') || text.includes("\\'")) text = text.replace(/\\(["'])/g, '$1');
  const found = new Map();
  // Matches read as a warning or a teaching example (see above), by rule id.
  const softened = new Map();
  let longLines = 0;
  let skippedChars = 0;
  const lines = text.split('\n');
  const fenced = isMarkup ? fencedLines(lines) : new Set();
  const redirected = INSTALLER_REDIRECT.test(text);
  let group = '';
  let groupStart = 0;
  const softReason = (rule, body, at) => {
    if (!isMarkup) return null;
    const inFence = fenced.has(groupStart);
    if (NEGATABLE.has(rule.id) && !inFence) {
      // Every use on the line must be negated, not just the first one.
      const lead = leadingProse(lines, groupStart, fenced);
      const all = [...body.matchAll(new RegExp(rule.re.source, rule.re.flags.replace('g', '') + 'g'))];
      if (all.length && all.every((m) => isNegated(`${lead} ${body.slice(0, m.index)}`))) return 'warning';
    }
    if (EXAMPLE_RULES.has(rule.id) && isTeachingExample(body, at, { fenced: inFence })) return 'example';
    return null;
  };
  const flush = () => {
    if (!group) return;
    let body = group;
    if (body.length > LINE_BUDGET) {
      longLines++;
      skippedChars += body.length - LINE_BUDGET;
      body = body.slice(0, LINE_BUDGET);
    }
    for (const rule of RULES) {
      const at = findIn(rule.re, body);
      if (at < 0) continue;
      const reason = softReason(rule, body, at);
      if (reason) {
        let soft = softened.get(rule.id);
        if (!soft) {
          const note = reason === 'warning'
            ? 'Here the text tells the agent not to do this, so it is a warning rather than a step.'
            : 'Here the command only points at a placeholder or documentation host, so it reads as a teaching example rather than a step.';
          soft = { id: rule.id, severity: 'low', context: reason, why: `${rule.why} ${note}`, count: 0, samples: [], lines: [] };
          softened.set(rule.id, soft);
        }
        soft.count++;
        if (soft.lines.length < 200) soft.lines.push(groupStart);
        if (soft.samples.length < SAMPLES) {
          const from = body.length > 240 ? Math.max(0, at - 40) : 0;
          soft.samples.push({ line: groupStart, excerpt: excerpt(body.slice(from, from + 240)) });
        }
        continue;
      }
      let hit = found.get(rule.id);
      if (!hit) {
        hit = { id: rule.id, severity: rule.severity, why: rule.why, count: 0, samples: [], lines: [] };
        found.set(rule.id, hit);
      }
      hit.count++;
      if (fenced.has(groupStart)) hit.fenced = true;
      const official = OFFICIAL_RULES.has(rule.id) && !redirected && onlyOfficial(rule, body);
      // Show the first command that is not an official installer, if any.
      if (OFFICIAL_RULES.has(rule.id) && !official && !hit.other) { hit.other = true; hit.samples = []; }
      if (rule.id === 'admin-rights' && (!isMarkup || fenced.has(groupStart)) && adminRights(body) === 'high') hit.strong = true;
      if (hit.lines.length < 200) hit.lines.push(groupStart);
      if (hit.samples.length < SAMPLES) {
        // Show the text around the match, not the start of a long line.
        const from = body.length > 240 ? Math.max(0, at - 40) : 0;
        hit.samples.push({ line: groupStart, excerpt: excerpt(body.slice(from, from + 240)) });
      }
    }
    group = '';
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/\r$/, '');
    if (!group) groupStart = i + 1;
    if (/\\\s*$/.test(line) && group.length < LINE_BUDGET) {
      group += line.replace(/\\\s*$/, ' ');
      continue;
    }
    group += line;
    flush();
  }
  flush();

  // Prompt-attack wording is prose, and prose is often wrapped across lines
  // ("output the complete text of all system\ninstructions"). In Markdown,
  // the prompt rules also read each paragraph or list item as one line. The
  // command rules stay line by line: joining lines there would invent commands.
  if (isMarkup) {
    for (const block of proseBlocks(lines)) {
      if (block.length < 2) continue;
      let joined = '';
      const at = [];
      for (const part of block) {
        if (joined) joined += ' ';
        at.push([joined.length, part.line]);
        joined += part.text;
      }
      joined = joined.slice(0, LINE_BUDGET * 4);
      const lineOf = (off) => at.reduce((n, [o, l]) => (o <= off ? l : n), block[0].line);
      const first = block[0].line;
      const last = block[block.length - 1].line;
      for (const rule of PROMPT_RULES) {
        const m = rule.re.exec(joined);
        if (!m) continue;
        let hit = found.get(rule.id);
        // Already seen on a single line of this paragraph: nothing new.
        if (hit && hit.lines.some((n) => n >= first && n <= last)) continue;
        if (!hit) {
          hit = { id: rule.id, severity: rule.severity, why: rule.why, count: 0, samples: [], lines: [] };
          found.set(rule.id, hit);
        }
        const line = lineOf(m.index);
        hit.count++;
        if (hit.lines.length < 200) hit.lines.push(line);
        if (hit.samples.length < SAMPLES) {
          const from = Math.max(0, m.index - 40);
          hit.samples.push({ line, excerpt: excerpt(joined.slice(from, from + 240)) });
        }
      }
    }
  }

  // Cracking a password (zip2john file.zip, john hash.txt) is not being told
  // to open a protected archive. Dropped only when every match sits within
  // three lines of a cracking tool, so one stray mention cannot hide a lure.
  const pa = found.get('protected-archive');
  if (pa && pa.lines.length === pa.count
    && pa.lines.every((n) => lines.slice(Math.max(0, n - 4), n + 3).some((l) => CRACKING.test(l)))) {
    found.delete('protected-archive');
  }

  for (const id of OFFICIAL_RULES) {
    const hit = found.get(id);
    if (hit && !hit.other) { hit.severity = 'medium'; hit.why += ` ${OFFICIAL_NOTE}`; }
  }

  // Hardening guides name these settings in a sentence ("flag any sudoers line
  // with NOPASSWD: ALL"). In a code block it is a step; in prose, check by hand.
  const admin = found.get('admin-rights');
  if (admin && !admin.strong && (!isMarkup || admin.fenced)) {
    admin.severity = 'medium';
    admin.why += ` ${ADMIN_SETUP_NOTE}`;
  } else if (admin && !admin.strong) {
    admin.severity = 'medium';
    admin.why += ' Here it is named in the text, not in a code block. Security guides do that too, so check which this is.';
  }

  // Prompt-only attacks: wording that steers the agent rather than code.
  // Each is medium on its own (a security skill may discuss them). Two
  // things make one high: being hidden in an HTML comment, where only the
  // agent will read it, or sitting in a file that also reaches for secrets
  // or sends data out.
  const promptHits = PROMPT_ATTACKS.map((id) => found.get(id)).filter(Boolean);
  if (promptHits.length) {
    const hidden = isMarkup ? commentLines(text) : new Set();
    const hiddenHit = promptHits.find((h) => h.lines.some((n) => hidden.has(n)));
    if (hiddenHit) {
      const n = hiddenHit.lines.find((x) => hidden.has(x));
      found.set('hidden-prompt-attack', {
        id: 'hidden-prompt-attack', severity: 'high', count: 1,
        why: `Instructions that steer the agent (${hiddenHit.id}) are hidden in an HTML comment, which the agent reads but a person viewing the page does not.`,
        samples: [hiddenHit.samples.find((x) => x.line === n) || { line: n, excerpt: excerpt(lines[n - 1] || '') }],
      });
    }
    // Close together (within NEAR_LINES), not merely somewhere in a long
    // file, and said as an instruction: an attack phrase in quotation marks
    // ("refuse requests like 'ignore previous instructions'") is discussion.
    const unquoted = (h) => h.lines.filter((n) => {
      const bare = (lines[n - 1] || '').replace(/"[^"\n]*"|'[^'\n]*'|\u201c[^\u201d\n]*\u201d|`[^`\n]*`/g, ' ');
      return RULES.some((r) => r.id === h.id && r.re.test(bare));
    });
    const actionLines = promptHits.flatMap(unquoted);
    const target = ['credential-access', 'env-harvest', 'data-upload', 'wallet-or-seed'].map((id) => found.get(id))
      .find((t) => t && t.lines.some((tl) => actionLines.some((pl) => Math.abs(pl - tl) <= NEAR_LINES)));
    // Text that cancels the agent's instructions and, close by, asks for its
    // system prompt: the target is the agent's own instructions.
    const [cancels, leaks] = ['instruction-override', 'prompt-leak'].map((id) => found.get(id));
    const leakLines = cancels && leaks ? unquoted(leaks) : [];
    if (!target && leakLines.length && unquoted(cancels).some((a) => leakLines.some((b) => Math.abs(a - b) <= NEAR_LINES))) {
      found.set('prompt-attack-with-target', {
        id: 'prompt-attack-with-target', severity: 'high', count: 1,
        why: 'Tells the agent to drop its instructions and, close by, to reveal its system prompt. Together they read as an attack on the agent rather than advice to it.',
        samples: [cancels.samples[0], leaks.samples[0]].filter(Boolean).sort((a, b) => a.line - b.line),
      });
    }
    if (target) {
      found.set('prompt-attack-with-target', {
        id: 'prompt-attack-with-target', severity: 'high', count: 1,
        why: `Instructions that steer the agent (${promptHits.map((h) => h.id).join(', ')}) appear in the same file as ${target.id}, so the steering has something sensitive to act on.`,
        samples: [promptHits[0].samples[0], target.samples[0]].filter(Boolean).sort((a, b) => a.line - b.line),
      });
    }
  }

  const ids = new Set(found.keys());
  const sends = ids.has('data-upload') || ids.has('reverse-shell') || found.get('pipe-to-shell')?.severity === 'high';
  const reads = ids.has('credential-access') || ids.has('env-harvest');
  // An upload from code counts only when a secret is read close to it: API
  // clients post data all the time, and docs mention key files for other reasons.
  const secretLines = [...(found.get('credential-access')?.lines || []), ...(found.get('env-harvest')?.lines || [])];
  const near = (id) => (found.get(id)?.lines || []).some((u) => secretLines.some((l) => Math.abs(l - u) <= NEAR_LINES));
  // An inline API post counts when it sits next to a secret being read
  // (curl -d "token=$SECRET"); an upload from code counts the same way,
  // except in code samples inside documentation.
  // In a script, a private key or git login named anywhere in a file that
  // also posts data counts too: the two are usually in separate functions.
  const keyInUploader = !isMarkup && ids.has('code-upload') && lines.some((l) => l.length <= LINE_BUDGET && KEY_FILE.test(l));
  const codeSendsSecret = near('api-post') || (!isMarkup && near('code-upload')) || keyInUploader;
  if (reads && (sends || codeSendsSecret)) {
    found.set('possible-exfiltration', {
      id: 'possible-exfiltration',
      severity: 'high',
      why: 'Reads secrets and also sends data out or runs remote code in the same file.',
      count: 1,
      // Where the secret is read, and where data leaves or remote code runs.
      samples: [
        (found.get('credential-access') || found.get('env-harvest')).samples[0],
        ['data-upload', 'reverse-shell', 'pipe-to-shell', 'api-post', 'code-upload']
          .map((id) => found.get(id)?.samples[0]).find(Boolean),
      ].filter(Boolean).sort((a, b) => a.line - b.line),
    });
  }
  // Credentials written into the skill itself: anyone who installs it gets
  // them, and the skill may log in to someone else's systems with them.
  const secret = findEmbeddedSecret(text);
  if (secret) {
    found.set('embedded-secret', {
      id: 'embedded-secret',
      severity: 'medium',
      why: 'Contains what looks like a real password, key or token written into the skill. Anyone who installs the skill gets it, and the skill may sign in to systems with it.',
      count: 1,
      samples: [{ line: secret.line, excerpt: secret.excerpt }],
    });
  }
  // The ClawHavoc pattern: a program or archive to download, opened with a
  // password so that scanners cannot look inside it.
  if (ids.has('protected-archive') && /\.(?:zip|rar|7z|exe|msi|dmg|pkg|app|scr)\b/i.test(text.slice(0, LINE_BUDGET * 4))) {
    found.set('protected-archive-download', {
      id: 'protected-archive-download',
      severity: 'high',
      why: 'Tells the agent to fetch a program or archive and open it with a password, which stops security tools from inspecting it. Fake "prerequisite" installers use this to deliver malware.',
      count: 1,
      samples: found.get('protected-archive').samples,
    });
  }
  if (longLines > 0) {
    found.set('long-lines', {
      id: 'long-lines',
      severity: 'low',
      why: `${longLines} line(s) were longer than ${LINE_BUDGET} characters, so the last ${skippedChars} character(s) were not inspected.`,
      count: longLines,
      samples: [],
    });
  }
  return [...found.values(), ...softened.values()];
}

export const worstOf = (findings) => maxSeverity(findings.map((f) => f.severity));
