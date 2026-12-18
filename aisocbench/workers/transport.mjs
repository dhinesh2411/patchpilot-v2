import { Validator } from '@cfworker/json-schema';
import { createHash } from 'node:crypto';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';

export class McpError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

async function cappedFetch(endpoint, signal, input, options) {
  const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
  if (url.href !== endpoint) throw new McpError('endpoint_not_allowed');
  const controller = AbortSignal.any([signal, options?.signal].filter(Boolean));
  const response = await fetch(input, { ...options, redirect: 'error', signal: controller });
  if (!response.body) return response;
  let bytes = 0;
  const body = response.body.pipeThrough(new TransformStream({
    transform(chunk, stream) {
      bytes += chunk.byteLength;
      if (bytes > 1024 * 1024) throw new McpError('response_too_large');
      stream.enqueue(chunk);
    }
  }));
  return new Response(body, { status: response.status, statusText: response.statusText, headers: response.headers });
}

function fingerprint(tool) {
  const json = JSON.stringify([tool.name, tool.inputSchema, tool.outputSchema ?? null,
    tool.annotations?.readOnlyHint ?? null, tool.annotations?.destructiveHint ?? null], (_key, value) =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.fromEntries(Object.entries(value).sort(([left], [right]) => left.localeCompare(right, 'en'))) : value);
  return createHash('sha256').update(json).digest('hex');
}

export function validToolData(schema, value) {
  if (!schema || JSON.stringify(schema).length > 32768) return false;
  try { return new Validator(schema,'2020-12').validate(value).valid; } catch { return false; }
}

// secret is sent as a bearer token; options.apiKey as the x-api-key header used by the official falcon-mcp server.
export async function openMcpSession(endpoint, secret, signal, action, options = {}) {
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(options.timeoutMs ?? 20_000)]);
  const client = new Client({ name: 'soc-workbench-investigation', version: '1.0.0' }, {
    listMaxPages: 4,
    versionNegotiation: { mode: 'auto' },
    jsonSchemaValidator: { getValidator: schema => data => validToolData(schema,data) ?
      { valid:true,data } : { valid:false,errorMessage:'MCP output failed schema validation.' } }
  });
  const transport = new StreamableHTTPClientTransport(new URL(endpoint), {
    authProvider: secret ? { token: async () => secret } : undefined,
    requestInit: { redirect: 'error', ...(options.apiKey ? { headers: { 'x-api-key': options.apiKey } } : {}) },
    fetch: (input, options) => cappedFetch(endpoint, deadline, input, options)
  });
  const call = { timeout: 15_000, signal: deadline };
  try {
    await client.connect(transport, call);
    const { tools } = await client.listTools(undefined, call);
    if (tools.length > 200) throw new McpError('catalog_too_large');
    const seen = new Set();
    const inventory = tools.flatMap(tool => {
      if (!/^[A-Za-z0-9_.:-]{1,128}$/.test(tool.name)) return [];
      if (seen.has(tool.name)) throw new McpError('ambiguous_catalog');
      seen.add(tool.name);
      const required = Array.isArray(tool.inputSchema?.required) ? tool.inputSchema.required : [];
      if (required.length > 32 || required.some(name => typeof name !== 'string' || name.length > 128)) return [];
      return [{
        name: tool.name, description: tool.description?.slice(0, 240) ?? '', required, inputSchema: tool.inputSchema, outputSchema: tool.outputSchema,
        readOnly: tool.annotations?.readOnlyHint === true,
        blocked: tool.annotations?.readOnlyHint !== true || tool.annotations?.destructiveHint === true,
        fingerprint: fingerprint(tool)
      }];
    });
    return await action(inventory, async (name, args, { multi = false } = {}) => {
      const result = await client.callTool({ name, arguments: args }, call);
      if (result.isError) throw new McpError('tool_error');
      if (result.structuredContent !== undefined) return result.structuredContent;
      // FastMCP servers return a list result as one text block per element.
      if (multi && Array.isArray(result.content) && result.content.length <= 100 && result.content.every(c => c.type === 'text')) {
        try { return result.content.map(c => JSON.parse(c.text)); } catch { throw new McpError('invalid_result'); }
      }
      if (result.content?.length !== 1 || result.content[0].type !== 'text') throw new McpError('invalid_result');
      try { return JSON.parse(result.content[0].text); } catch { throw new McpError('invalid_result'); }
    });
  } catch (error) {
    if (error instanceof McpError) throw error;
    throw new McpError(deadline.aborted ? 'timed_out' : 'endpoint_unavailable');
  } finally {
    if (!deadline.aborted && transport.sessionId) await transport.terminateSession().catch(() => {});
    await client.close().catch(() => {});
  }
}
