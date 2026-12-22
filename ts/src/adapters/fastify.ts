import {
  createGatewayResolver,
  executeNodeGatewayRequest,
  type GatewayAdapterBaseOptions,
  generateEntropyHex,
  mapResolveOverrides,
  type NodeStreamLike,
  readNodeStreamBody,
  recordHeadersToPairs,
} from "../gateway-http";
import { loadEmbeddedUnderhookWasm } from "../index";
import type { DecisionData, ResolveRequestOverrides } from "../types";

export interface FastifyRequestLike {
  method?: string;
  url?: string;
  protocol?: string;
  ip?: string;
  socket?: { remoteAddress?: string; encrypted?: boolean };
  raw?: NodeStreamLike & { url?: string; socket?: { remoteAddress?: string; encrypted?: boolean } };
  headers: Record<string, string | string[] | undefined>;
  body?: unknown;
  underhook?: DecisionData;
}
export interface FastifyReplyLike {
  statusCode?: number;
  code(statusCode: number): FastifyReplyLike;
  header(name: string, value: string | string[]): FastifyReplyLike;
  getHeader?(name: string): string | number | string[] | undefined;
  send(payload?: unknown): unknown;
  raw?: { statusCode?: number; on?(event: "finish" | "close", listener: () => void): void };
}
export interface FastifyAdapterOptions extends GatewayAdapterBaseOptions {
  resolveOptions?: (req: FastifyRequestLike) => ResolveRequestOverrides | Promise<ResolveRequestOverrides>;
  onBlocked?: (decision: DecisionData, req: FastifyRequestLike, reply: FastifyReplyLike) => unknown | Promise<unknown>;
  onDecision?: (decision: DecisionData, req: FastifyRequestLike) => void | Promise<void>;
}

export function underhookFastify(
  options: FastifyAdapterOptions = {},
): (request: FastifyRequestLike, reply: FastifyReplyLike) => Promise<unknown> {
  const getGateway = createGatewayResolver(options, loadEmbeddedUnderhookWasm);
  return (request, reply) => {
    const hostHdr = request.headers.host;
    return executeNodeGatewayRequest(getGateway, {
      headers: request.headers,
      rawHttp: async () => ({
        method: request.method || "GET",
        raw_path_and_query: request.raw?.url || request.url || "/",
        host: (Array.isArray(hostHdr) ? hostHdr[0] : hostHdr) ?? null,
        peer_ip: request.raw?.socket?.remoteAddress ?? request.socket?.remoteAddress ?? request.ip ?? null,
        is_tls:
          request.protocol === "https" || request.socket?.encrypted === true || request.raw?.socket?.encrypted === true
            ? true
            : null,
        headers: recordHeadersToPairs(request.headers),
        now_ms: Date.now(),
        entropy_hex: generateEntropyHex(),
        overrides: mapResolveOverrides(options.resolveOptions ? await options.resolveOptions(request) : undefined),
      }),
      readBody: (max, ms) => readNodeStreamBody(request.body, request.raw, max, ms),
      setDecision: (d) => {
        request.underhook = d;
      },
      setHeader: (k, v) => reply.header(k, v),
      getHeader: reply.getHeader ? (k) => reply.getHeader?.(k) : undefined,
      getStatus: () => reply.statusCode ?? reply.raw?.statusCode,
      sendRespond: (status, body) => {
        reply.code(status);
        return reply.send(body.length > 0 ? body : undefined);
      },
      onFinish: reply.raw?.on
        ? (fn) => {
            reply.raw?.on?.("finish", fn);
            reply.raw?.on?.("close", fn);
          }
        : undefined,
      onNext: () => undefined,
      onDecision: options.onDecision ? (d) => options.onDecision?.(d, request) : undefined,
      onBlocked: options.onBlocked ? (d) => options.onBlocked?.(d, request, reply) : undefined,
      onError: options.onError,
    });
  };
}

export { underhookFastify as underhook };
