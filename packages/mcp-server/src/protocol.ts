import readline from 'node:readline';
import type { Readable, Writable } from 'node:stream';
import { logDiagnostic, redactSensitiveText } from './config';
import type { TorchLinkGatewayClient } from './gateway-client';
import {
  dispatchToolCall,
  InvalidToolParamsError,
  TORCHLINK_MCP_TOOLS,
} from './tools';

export const MCP_SERVER_INFO = {
  name: 'torchlink-mail',
  version: '2.9.0',
} as const;

const SUPPORTED_PROTOCOL_VERSIONS = new Set([
  '2024-11-05',
  '2025-03-26',
  '2025-06-18',
]);
const DEFAULT_PROTOCOL_VERSION = '2025-03-26';

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

function makeErrorResponse(
  id: string | number | null,
  code: number,
  message: string,
): JsonRpcResponse {
  return {
    jsonrpc: '2.0',
    id,
    error: { code, message },
  };
}

function makeResultResponse(id: string | number | null, result: unknown): JsonRpcResponse {
  return {
    jsonrpc: '2.0',
    id,
    result,
  };
}

export class TorchLinkMcpServer {
  private readonly client: TorchLinkGatewayClient;

  constructor(client: TorchLinkGatewayClient) {
    this.client = client;
  }

  async handleRawLine(line: string): Promise<JsonRpcResponse | null> {
    const trimmed = line.trim();
    if (!trimmed) return null;

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return makeErrorResponse(null, -32700, 'Parse error: invalid JSON');
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return makeErrorResponse(null, -32600, 'Invalid Request: expected JSON object');
    }

    const req = parsed as Partial<JsonRpcRequest>;
    const hasId = Object.prototype.hasOwnProperty.call(req, 'id') && req.id !== undefined;
    const responseId = hasId ? (req.id ?? null) : null;

    if (req.jsonrpc !== '2.0' || typeof req.method !== 'string' || req.method.length === 0) {
      return makeErrorResponse(responseId, -32600, 'Invalid Request: jsonrpc 2.0 and method required');
    }

    // Notifications (no id) MUST NOT produce a response per JSON-RPC 2.0 & MCP stdio spec
    if (!hasId) {
      return null;
    }

    const method = req.method;
    const params =
      req.params && typeof req.params === 'object' && !Array.isArray(req.params)
        ? req.params
        : {};

    if (method === 'initialize') {
      const clientVersion =
        typeof params.protocolVersion === 'string' && params.protocolVersion.trim().length > 0
          ? params.protocolVersion.trim()
          : DEFAULT_PROTOCOL_VERSION;
      const negotiatedVersion = SUPPORTED_PROTOCOL_VERSIONS.has(clientVersion)
        ? clientVersion
        : DEFAULT_PROTOCOL_VERSION;
      return makeResultResponse(responseId, {
        protocolVersion: negotiatedVersion,
        capabilities: {
          tools: {
            listChanged: false,
          },
        },
        serverInfo: MCP_SERVER_INFO,
      });
    }

    if (method === 'ping') {
      return makeResultResponse(responseId, {});
    }

    if (method === 'tools/list') {
      return makeResultResponse(responseId, {
        tools: TORCHLINK_MCP_TOOLS,
      });
    }

    if (method === 'tools/call') {
      const toolName = typeof params.name === 'string' ? params.name.trim() : '';
      if (!toolName) {
        return makeErrorResponse(responseId, -32602, 'Invalid params: missing tool name');
      }
      const isKnown = TORCHLINK_MCP_TOOLS.some((t) => t.name === toolName);
      if (!isKnown) {
        return makeErrorResponse(responseId, -32602, `Invalid params: unknown tool "${toolName}"`);
      }

      try {
        const result = await dispatchToolCall(this.client, toolName, params.arguments);
        return makeResultResponse(responseId, result);
      } catch (err) {
        if (err instanceof InvalidToolParamsError) {
          return makeErrorResponse(
            responseId,
            -32602,
            `Invalid params: ${redactSensitiveText(err.message)}`,
          );
        }
        return makeErrorResponse(
          responseId,
          -32603,
          redactSensitiveText(err instanceof Error ? err.message : 'Internal error'),
        );
      }
    }

    return makeErrorResponse(responseId, -32601, `Method not found: ${method}`);
  }

  attachStdio(input: Readable = process.stdin, output: Writable = process.stdout): Promise<void> {
    return new Promise((resolve) => {
      const rl = readline.createInterface({
        input,
        crlfDelay: Infinity,
      });

      // Preserve FIFO serialization so responses match clean single-line JSON framing
      let queue: Promise<void> = Promise.resolve();

      rl.on('line', (line) => {
        queue = queue
          .then(async () => {
            const response = await this.handleRawLine(line);
            if (response !== null) {
              output.write(`${JSON.stringify(response)}\n`);
            }
          })
          .catch((err) => {
            logDiagnostic(
              `unhandled line error: ${err instanceof Error ? err.message : String(err)}`,
            );
          });
      });

      rl.on('close', () => {
        void queue.finally(() => resolve());
      });
    });
  }
}
