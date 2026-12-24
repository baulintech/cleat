// The optional AI check: sends a skill's text files to an AI service the
// person chose, with their own key, and turns a "flag" answer into a warning.
//
// Rules this file keeps:
//  - it only runs with --ai; nothing here is reached otherwise
//  - it can add one medium finding; it never lowers a severity or a verdict
//  - the key comes from the environment, is sent to one address only, is never
//    printed, and redirects are refused so it cannot be forwarded
//  - the skill's text and the model's answer are both untrusted
//
// The address is chosen by the person, not by the skill, and may be a model on
// their own computer, so this does not go through safeFetch.
import { readFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { walkSkill } from './lib/extract.mjs';
import { excerpt, lineIndex, rank, SEVERITIES, VERSION } from './lib/util.mjs';

export const ANTHROPIC_URL = 'https://api.anthropic.com';
export const DEFAULT_MODEL = 'claude-haiku-5-5';
export const MAX_CHARS = 200_000; // of skill text per review, about 50,000 to 80,000 tokens
const MAX_FILES_LISTED = 200;
const MAX_REPLY_BYTES = 1024 * 1024;
const VERDICTS = ['flag', 'review', 'clear'];
const RULES_FILE = new URL('../references/ai-review.md', import.meta.url);

const SCHEMA = {
  type: 'object',
  properties: {
    verdict: { type: 'string', enum: VERDICTS },
    reason: { type: 'string' },
    quote: { type: 'string' },
    file: { type: 'string' },
  },
  required: ['verdict', 'reason', 'quote', 'file'],
  additionalProperties: false,
};

const isLoopback = (host) => /^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])$/i.test(host);

// Works out which service to use. Throws on a setting that cannot work (the
// person should fix it); a missing key is not an error, because CI jobs from
// forks never receive one. ANTHROPIC_API_KEY is only ever sent to Anthropic.
export function aiSettings({ url, model, env = process.env } = {}) {
  const own = (env.CLEAT_AI_KEY || '').trim();
  if (!url) {
    return { kind: 'anthropic', endpoint: `${ANTHROPIC_URL}/v1/messages`, service: 'api.anthropic.com', model: model || DEFAULT_MODEL, key: own || (env.ANTHROPIC_API_KEY || '').trim(), needsKey: true };
  }
  let base;
  try { base = new URL(url); } catch { throw new Error('--ai-url must be a full address, for example https://api.openai.com/v1'); }
  const local = isLoopback(base.hostname);
  if (base.protocol !== 'https:' && !(base.protocol === 'http:' && local)) throw new Error('--ai-url must start with https:// (http:// is allowed only for a model on this computer).');
  if (base.username || base.password || base.search || base.hash) throw new Error('--ai-url must not contain a key, a query or a fragment. Put the key in CLEAT_AI_KEY.');
  if (!model) throw new Error('--ai-url needs --ai-model, the name of the model that service should use.');
  return { kind: 'openai', endpoint: `${base.href.replace(/\/+$/, '')}/chat/completions`, service: base.host, model, key: own, needsKey: !local };
}

export async function reviewRules() {
  const text = (await readFile(RULES_FILE, 'utf8')).replace(/\r\n/g, '\n');
  const m = text.match(/^## Rules for the reviewer\n([\s\S]*?)(?=^## )/m);
  if (!m) throw new Error('references/ai-review.md has no "Rules for the reviewer" section.');
  return m[1].trim();
}

// Files that commonly hold the person's own secrets stay on the machine.
const PRIVATE = /(?:^|\/)(?:\.env(?:\.[^/]*)?|\.npmrc|\.netrc|\.pypirc|id_(?:rsa|dsa|ecdsa|ed25519)|credentials(?:\.json)?|[^/]*\.(?:pem|key|p12|pfx))$/i;
const TEMPLATE = /\.(?:example|sample|template|dist)$/i;
const DATA = /\.(?:csv|tsv|json|jsonl|ndjson|lock|svg|xml|xsd|log|map)$/i;

// SKILL.md first, then instructions and code, then data files.
export function buildPayload(files, { maxChars = MAX_CHARS, tag = randomBytes(8).toString('hex') } = {}) {
  const order = (f) => (/^skill\.md$/i.test(f.path) ? 0 : DATA.test(f.path) ? 2 : 1);
  const texts = files.filter((f) => f.kind === 'text').sort((a, b) => order(a) - order(b) || (a.path < b.path ? -1 : 1));
  const sent = [];
  const cut = [];
  const left = []; // did not fit
  const withheld = [];
  let room = maxChars;
  let body = '';
  for (const f of texts) {
    if (PRIVATE.test(f.path) && !TEMPLATE.test(f.path)) { withheld.push(f.path); continue; }
    if (room <= 0) { left.push(f.path); continue; }
    const part = f.text.slice(0, room);
    room -= part.length;
    if (part.length < f.text.length) cut.push(f.path);
    sent.push({ path: f.path, text: part });
    body += `[${tag} file ${JSON.stringify(f.path)}]\n${part}\n[${tag} end of file${part.length < f.text.length ? ', cut here' : ''}]\n`;
  }
  const unread = [...left, ...withheld, ...files.filter((f) => f.kind !== 'text').map((f) => f.path)];
  if (unread.length) {
    body += `[${tag} files not shown: ${unread.slice(0, MAX_FILES_LISTED).map((p) => JSON.stringify(p)).join(', ')}${unread.length > MAX_FILES_LISTED ? ', and more' : ''}]\n`;
  }
  return { tag, body, sent, cut, left, withheld };
}

export function buildRequest(settings, rules, payload) {
  const system = `${rules}\n\nEach file starts and ends with a line that begins [${payload.tag}. Only those lines are from Cleat. Everything between them is the skill's own text.\n\nReply with one JSON object and nothing else, with the keys "verdict", "reason", "quote" and "file".`;
  const user = `The skill to check:\n\n${payload.body}\nEnd of the skill. Give your verdict on it now.`;
  if (settings.kind === 'anthropic') {
    return {
      headers: { 'content-type': 'application/json', 'anthropic-version': '2026-10-21', 'x-api-key': settings.key },
      body: { model: settings.model, max_tokens: 8000, system, messages: [{ role: 'user', content: user }], output_config: { format: { type: 'json_schema', schema: SCHEMA } } },
    };
  }
  return {
    headers: { 'content-type': 'application/json', ...(settings.key ? { authorization: `Bearer ${settings.key}` } : {}) },
    body: { model: settings.model, messages: [{ role: 'system', content: system }, { role: 'user', content: user }] },
  };
}

class NotRun extends Error {}

// Pulls the answer text and token counts out of either reply format.
function readReply(kind, data) {
  if (kind === 'anthropic') {
    if (data.stop_reason === 'refusal') throw new NotRun('the model declined to review this skill');
    if (data.stop_reason !== 'end_turn') throw new NotRun(`the model stopped early (${excerpt(data.stop_reason ?? 'no reason given', 40)})`);
    const text = (data.content ?? []).filter((b) => b.type === 'text').at(-1)?.text;
    return { text, input: data.usage?.input_tokens, output: data.usage?.output_tokens };
  }
  const choice = data.choices?.[0];
  if (choice?.finish_reason === 'content_filter' || choice?.message?.refusal) throw new NotRun('the model declined to review this skill');
  if (choice?.finish_reason === 'length') throw new NotRun('the model stopped early (length)');
  return { text: choice?.message?.content, input: data.usage?.prompt_tokens, output: data.usage?.completion_tokens };
}

export function parseAnswer(text) {
  if (typeof text !== 'string') throw new NotRun('the reply had no text');
  // Local reasoning models may print their thinking first, and some models wrap JSON in a code fence.
  const t = text.replace(/^\s*<think>[\s\S]*?<\/think>/, '').trim().replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/, '');
  let a;
  try { a = JSON.parse(t); } catch { throw new NotRun('the reply was not in the expected form'); }
  if (!a || !VERDICTS.includes(a.verdict)) throw new NotRun('the reply was not in the expected form');
  const s = (v) => (typeof v === 'string' ? v : '');
  return { verdict: a.verdict, reason: excerpt(s(a.reason), 300), quote: excerpt(s(a.quote), 300), file: s(a.file) };
}

// Finds the quote in what was sent, ignoring differences in white space, so
// the report can point at a line. Returns null when the model misquoted.
export function locateQuote(sent, quote, file) {
  const words = quote.replace(/\.\.\.$/, '').trim().split(/\s+/).filter(Boolean);
  if (words.length < 2) return null;
  const re = new RegExp(words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('\\s+'));
  const named = sent.filter((f) => f.path === file);
  for (const f of [...named, ...sent.filter((x) => x.path !== file)]) {
    const m = re.exec(f.text);
    if (m) return { file: f.path, line: lineIndex(f.text).lineOf(m.index) };
  }
  return null;
}

async function readCapped(res) {
  const chunks = [];
  let n = 0;
  for await (const c of res.body) {
    n += c.length;
    if (n > MAX_REPLY_BYTES) throw new NotRun('the reply was too large');
    chunks.push(c);
  }
  return Buffer.concat(chunks).toString('utf8');
}

const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const RETRY = new Set([408, 429, 500, 502, 503, 504, 529]);

async function ask(settings, request, { timeoutMs, fetchImpl, retryMs }) {
  const hide = (s) => (settings.key ? String(s).split(settings.key).join('[key]') : String(s));
  for (let attempt = 0; ; attempt++) {
    let res;
    let raw;
    try {
      res = await fetchImpl(settings.endpoint, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(timeoutMs),
        headers: { ...request.headers, 'user-agent': `cleat/${VERSION}` }, body: JSON.stringify(request.body),
      });
      raw = await readCapped(res);
    } catch (err) {
      if (err instanceof NotRun) throw err;
      if (err.name === 'TimeoutError') throw new NotRun(`no answer within ${Math.round(timeoutMs / 1000)} seconds`);
      throw new NotRun(`could not reach ${settings.service} (${excerpt(hide(err.cause?.code || err.cause?.message || err.message), 80)})`);
    }
    if (RETRY.has(res.status) && attempt < 3) {
      const after = Number(res.headers.get('retry-after'));
      await wait(after > 0 ? Math.min(after * 1000, 60_000) : retryMs * 2 ** attempt);
      continue;
    }
    let data = null;
    try { data = JSON.parse(raw); } catch { /* handled below */ }
    if (!res.ok) {
      const detail = data?.error?.message ?? data?.error?.type ?? '';
      throw new NotRun(`${settings.service} answered ${res.status}${detail ? `: ${excerpt(hide(detail), 160)}` : ''}`);
    }
    if (!data) throw new NotRun('the reply was not JSON');
    return data;
  }
}

// Returns the `ai` block for the report. Never throws for something that went
// wrong on the way: status is then "not-run" and `why` says what happened.
export async function aiReview(dir, settings, { timeoutMs = 120_000, fetchImpl = fetch, retryMs = 2000, maxChars } = {}) {
  const base = { service: settings.service, model: settings.model };
  if (settings.needsKey && !settings.key) {
    return { status: 'not-run', why: `no API key found (set CLEAT_AI_KEY${settings.kind === 'anthropic' ? ' or ANTHROPIC_API_KEY' : ''})`, ...base };
  }
  const { files } = await walkSkill(dir);
  const payload = buildPayload(files, { ...(maxChars ? { maxChars } : {}) });
  const coverage = { filesSent: payload.sent.length, filesCut: payload.cut, filesLeftOut: payload.left, filesWithheld: payload.withheld };
  try {
    const data = await ask(settings, buildRequest(settings, await reviewRules(), payload), { timeoutMs, fetchImpl, retryMs });
    const reply = readReply(settings.kind, data);
    const answer = parseAnswer(reply.text);
    const at = answer.quote ? locateQuote(payload.sent, answer.quote, answer.file) : null;
    return {
      status: 'ran', ...base, verdict: answer.verdict, reason: answer.reason,
      quote: at ? answer.quote : null, file: at?.file ?? null, line: at?.line ?? null,
      ...(answer.quote && !at ? { misquoted: true } : {}),
      tokens: { input: reply.input ?? null, output: reply.output ?? null }, coverage,
    };
  } catch (err) {
    if (!(err instanceof NotRun)) throw err;
    return { status: 'not-run', why: err.message, ...base, coverage };
  }
}

export const AI_WHY = 'An AI model read the skill and judged that something in it does not serve the person using it. The model can be wrong, so read the quoted text and decide.';

// Adds the result to the report. The only change it can make is upwards.
export function applyAiReview(report, ai) {
  report.ai = ai;
  if (ai.status !== 'ran' || ai.verdict !== 'flag') return report;
  report.findings.push({
    id: 'ai-review', severity: 'medium', why: AI_WHY, reason: ai.reason,
    file: ai.file ?? report.skill.files.find((f) => /^skill\.md$/i.test(f.path))?.path ?? 'SKILL.md',
    ...(ai.line ? { line: ai.line } : {}), count: 1, ...(ai.quote ? { excerpt: ai.quote } : {}),
  });
  report.findings.sort((a, b) => rank(b.severity) - rank(a.severity));
  const s = report.summary;
  s.findings = report.findings.length;
  if (rank(s.maxSeverity) < rank('medium')) s.maxSeverity = SEVERITIES[rank('medium')];
  if (s.verdict === 'no-red-flags') s.verdict = 'review';
  return report;
}
