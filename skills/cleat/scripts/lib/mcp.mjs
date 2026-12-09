// Read-only check of a remote MCP server: what tools does it offer today?
//
// A skill that says "add https://example.com/mcp as an MCP server" hands the
// agent whatever tools that server lists, with descriptions the agent reads as
// instructions. Those can change without the skill changing. Cleat asks the
// server for its tool list (initialize, then tools/list, over Streamable HTTP)
// and fingerprints it, so `verify` can say when a tool was added, removed or
// reworded. No tool is ever called.
import { safeFetch } from './safefetch.mjs';
import { sha256 } from './util.mjs';
import { VERSION } from './util.mjs';

const PROTOCOL = '2025-06-18';
const MAX_PAGES = 10;

// The JSON-RPC message in a reply, which may be plain JSON or a server-sent
// event stream ("data: {...}" lines).
export function parseRpcReply(text, contentType = '') {
  if (!text) return null;
  const tryParse = (s) => { try { return JSON.parse(s); } catch { return null; } };
  if (!/event-stream/i.test(contentType)) {
    const v = tryParse(text.trim());
    if (v) return Array.isArray(v) ? v.find((m) => m && ('result' in m || 'error' in m)) ?? null : v;
  }
  for (const block of text.split(/\r?\n\r?\n/)) {
    const data = block.split(/\r?\n/).filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trimStart()).join('\n');
    const v = data && tryParse(data);
    if (v && ('result' in v || 'error' in v)) return v;
  }
  return null;
}

// Keys sorted at every level, so the same tool list always hashes the same.
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

// What the agent sees of a tool: name, title, description, input schema and
// annotations. Anything else (icons, metadata) is left out.
function toolView(t) {
  return { name: String(t?.name ?? ''), title: t?.title ?? null, description: t?.description ?? null, inputSchema: t?.inputSchema ?? null, annotations: t?.annotations ?? null };
}

export function fingerprintTools(tools) {
  const views = tools.map(toolView).sort((a, b) => a.name.localeCompare(b.name));
  const toolHashes = Object.fromEntries(views.map((v) => [v.name, sha256(canonical(v)).slice(0, 16)]));
  // Readable text for line-level diffs in verify.
  const text = views.map((v) => `## ${v.name}\n${v.title ? `${v.title}\n` : ''}${v.description ?? ''}\nschema: ${canonical(v.inputSchema)}\n`).join('\n');
  return { count: views.length, fingerprint: sha256(canonical(views)), toolHashes, text };
}

export async function mcpToolList(url, { fetcher = safeFetch, timeoutMs = 15000, maxBytes = 1024 * 1024, _allow } = {}) {
  const base = { method: 'POST', timeoutMs, maxBytes, ...(_allow ? { _allow } : {}) };
  const headers = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
  let id = 0;
  let session = null;
  let protocol = PROTOCOL;
  const send = async (method, params, { notify = false } = {}) => {
    const msg = { jsonrpc: '2.0', method, ...(params ? { params } : {}), ...(notify ? {} : { id: ++id }) };
    const h = { ...headers, ...(session ? { 'mcp-session-id': session } : {}), ...(id > 1 || notify ? { 'mcp-protocol-version': protocol } : {}) };
    return fetcher(url, { ...base, body: JSON.stringify(msg), headers: h });
  };
  const fail = (error, extra = {}) => ({ ok: false, error, ...extra });

  const init = await send('initialize', { protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: 'cleat', version: VERSION } });
  if (!init.ok) {
    if (init.status === 401 || init.status === 403) return fail(`needs sign-in (HTTP ${init.status}); tool list not checked`, { status: init.status });
    if (init.status === 404 || init.status === 405) return fail(`not a Streamable HTTP MCP endpoint (HTTP ${init.status})`, { status: init.status });
    return fail(init.error || 'no response', { status: init.status });
  }
  const initReply = parseRpcReply(init.text, init.contentType);
  if (!initReply) return fail('the reply to initialize was not an MCP message');
  if (initReply.error) return fail(`initialize refused: ${String(initReply.error.message || '').slice(0, 120)}`);
  session = init.responseHeaders?.['mcp-session-id'] ?? null;
  protocol = initReply.result?.protocolVersion || PROTOCOL;
  const server = initReply.result?.serverInfo ? { name: initReply.result.serverInfo.name ?? null, version: initReply.result.serverInfo.version ?? null } : null;

  await send('notifications/initialized', null, { notify: true });

  const tools = [];
  let cursor;
  for (let page = 0; page < MAX_PAGES; page++) {
    const res = await send('tools/list', cursor ? { cursor } : {});
    if (!res.ok) return fail(`tools/list failed: ${res.error || 'no response'}`, { status: res.status, server });
    const reply = parseRpcReply(res.text, res.contentType);
    if (!reply) return fail('the reply to tools/list was not an MCP message', { server });
    if (reply.error) return fail(`tools/list refused: ${String(reply.error.message || '').slice(0, 120)}`, { server });
    tools.push(...(Array.isArray(reply.result?.tools) ? reply.result.tools : []));
    cursor = reply.result?.nextCursor;
    if (!cursor) break;
  }
  const fp = fingerprintTools(tools);
  return { ok: true, protocolVersion: protocol, server, partial: Boolean(cursor), ...fp };
}
