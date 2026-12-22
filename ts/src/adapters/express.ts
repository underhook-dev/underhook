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

export interface ExpressRequestLike extends NodeStreamLike {
  method?: string;
  originalUrl?: string;
  url?: string;
  path?: string;
  protocol?: string;
  secure?: boolean;
  ip?: string;
  socket?: { remoteAddress?: string; encrypted?: boolean };
  headers: Record<string, string | string[] | undefined>;
  body?: unknown;
  underhook?: DecisionData;
}
export interface ExpressResponseLike {
  statusCode?: number;
  status(code: number): ExpressResponseLike;
  setHeader(name: string, value: string | string[]): void;
  getHeader?(name: string): string | number | string[] | undefined;
  send?(body?: unknown): unknown;
  end?(body?: unknown): unknown;
  on?(event: "finish" | "close", listener: () => void): void;
}
export type ExpressNextFunction = (err?: unknown) => void;
export interface ExpressAdapterOptions extends GatewayAdapterBaseOptions {
  resolveOptions?: (req: ExpressRequestLike) => ResolveRequestOverrides | Promise<ResolveRequestOverrides>;
  onBlocked?: (decision: DecisionData, req: ExpressRequestLike, res: ExpressResponseLike) => unknown | Promise<unknown>;
  onDecision?: (decision: DecisionData, req: ExpressRequestLike) => void | Promise<void>;
}

export function underhookExpress(
  options: ExpressAdapterOptions = {},
): (req: ExpressRequestLike, res: ExpressResponseLike, next: ExpressNextFunction) => Promise<void> {
  const getGateway = createGatewayResolver(options, loadEmbeddedUnderhookWasm);
  return async (req, res, next) => {
    const hostHdr = req.headers.host;
    await executeNodeGatewayRequest(getGateway, {
      headers: req.headers,
      rawHttp: async () => ({
        method: req.method || "GET",
        raw_path_and_query: req.originalUrl || req.url || req.path || "/",
        host: (Array.isArray(hostHdr) ? hostHdr[0] : hostHdr) ?? null,
        peer_ip: req.socket?.remoteAddress ?? req.ip ?? null,
        is_tls: req.secure === true || req.protocol === "https" || req.socket?.encrypted === true ? true : null,
        headers: recordHeadersToPairs(req.headers),
        now_ms: Date.now(),
        entropy_hex: generateEntropyHex(),
        overrides: mapResolveOverrides(options.resolveOptions ? await options.resolveOptions(req) : undefined),
      }),
      readBody: (max, ms) => readNodeStreamBody(req.body, req, max, ms),
      setDecision: (d) => {
        req.underhook = d;
      },
      setHeader: (k, v) => res.setHeader(k, v),
      getHeader: res.getHeader ? (k) => res.getHeader?.(k) : undefined,
      getStatus: () => res.statusCode,
      sendRespond: (status, body) => {
        res.status(status);
        if (body.length > 0 && res.send) res.send(body);
        else res.end?.(body.length > 0 ? body : undefined);
      },
      onFinish: res.on
        ? (fn) => {
            res.on?.("finish", fn);
            res.on?.("close", fn);
          }
        : undefined,
      onNext: () => next(),
      onDecision: options.onDecision ? (d) => options.onDecision?.(d, req) : undefined,
      onBlocked: options.onBlocked ? (d) => options.onBlocked?.(d, req, res) : undefined,
      onError: options.onError,
    });
  };
}

export { underhookExpress as underhook };
