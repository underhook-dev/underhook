import {
  applyDebugCacheGuard,
  buildRawHttpRequestFromWeb,
  createGatewayResolver,
  executeWebGatewayRequest,
  finalizeWebRespond,
  type GatewayAdapterBaseOptions,
  mapResolveOverrides,
  runWebAction,
  scheduleTelemetryFlush,
} from "../gateway-http";
import type { DecisionData, HttpAction, ResolveRequestOverrides, WasmRuntimeLike } from "../types";
import type { Underhook } from "../underhook";

export interface NextRequestLike extends Request {
  ip?: string;
  geo?: { country?: string; region?: string; city?: string };
}
export interface NextFetchEventLike {
  waitUntil?(promise: Promise<unknown>): void;
}
export interface NextAdapterOptions extends GatewayAdapterBaseOptions {
  resolveOptions?: (req: NextRequestLike) => ResolveRequestOverrides | Promise<ResolveRequestOverrides>;
  onBlocked?: (decision: DecisionData, req: NextRequestLike) => Response | Promise<Response>;
  onDecision?: (decision: DecisionData, req: NextRequestLike) => void | Promise<void>;
}

const buildNextRawHttp = (req: NextRequestLike, resolved?: ResolveRequestOverrides) =>
  buildRawHttpRequestFromWeb(req, {
    peerIp: req.ip ?? null,
    country: req.geo?.country ?? null,
    overrides: mapResolveOverrides(resolved),
  });

export function createNextMiddlewareWithLoader(
  options: NextAdapterOptions,
  fallbackLoader?: () => Promise<WasmRuntimeLike>,
): (request: NextRequestLike, event?: NextFetchEventLike) => Promise<Response> {
  const getGateway = createGatewayResolver(options, fallbackLoader);
  return async (request, event) => {
    const wait = event?.waitUntil ? (p: Promise<unknown>) => event.waitUntil?.(p) : undefined;
    const passNext = (
      strip: string[],
      addReq: Array<[string, string]>,
      addResp: Array<[string, string]>,
      debugGuard: boolean,
    ): Response => {
      const headers = new Headers({ "x-middleware-next": "1" });
      const reqH = new Headers(request.headers);
      for (const k of strip) reqH.delete(k);
      for (const [k, v] of addReq) reqH.set(k, v);
      const keys: string[] = [];
      reqH.forEach((v, k) => {
        keys.push(k);
        headers.set(`x-middleware-request-${k}`, v);
      });
      headers.set("x-middleware-override-headers", keys.join(","));
      for (const [k, v] of addResp) {
        if (k.toLowerCase() === "set-cookie") headers.append(k, v);
        else headers.set(k, v);
      }
      if (debugGuard) applyDebugCacheGuard(headers);
      return new Response(null, { status: 200, headers });
    };

    let gw: Underhook;
    let action: HttpAction;
    try {
      gw = await getGateway();
      const resolved = options.resolveOptions ? await options.resolveOptions(request) : undefined;
      action = await runWebAction(gw, request, buildNextRawHttp(request, resolved));
    } catch (err) {
      options.onError?.(err);
      return passNext([], [], [], false);
    }

    if (action.action === "exempt") return passNext(action.strip_request_headers, [], [], false);
    if (action.action === "respond") {
      if (action.decision && options.onDecision) await options.onDecision(action.decision, request);
      const onBlocked = options.onBlocked;
      const response = await finalizeWebRespond(
        action,
        request,
        onBlocked ? (d, r) => onBlocked(d, r as NextRequestLike) : undefined,
      );
      if (action.telemetry_event) {
        action.telemetry_event.status = response.status;
        gw.recordTelemetry(action.telemetry_event);
        scheduleTelemetryFlush(gw, wait);
      }
      return response;
    }
    if (action.action !== "forward") return passNext([], [], [], false);
    try {
      if (options.onDecision) await options.onDecision(action.decision, request);
      if (action.telemetry_event) {
        gw.recordTelemetry(action.telemetry_event);
        scheduleTelemetryFlush(gw, wait);
      }
      return passNext(
        action.strip_request_headers,
        action.add_request_headers,
        action.add_response_headers,
        action.debug_cache_guard,
      );
    } finally {
      gw.releaseSlot(action.slot_token);
    }
  };
}

export function withNextRouteHandlerWithLoader<Ctx = unknown>(
  options: NextAdapterOptions,
  handler: (request: NextRequestLike, context: Ctx, decision?: DecisionData) => Response | Promise<Response>,
  fallbackLoader?: () => Promise<WasmRuntimeLike>,
): (request: NextRequestLike, context: Ctx) => Promise<Response> {
  const getGateway = createGatewayResolver(options, fallbackLoader);
  return async (request, context) => {
    let gw: Underhook;
    let resolved: ResolveRequestOverrides | undefined;
    try {
      gw = await getGateway();
      resolved = options.resolveOptions ? await options.resolveOptions(request) : undefined;
    } catch (err) {
      options.onError?.(err);
      return handler(request, context);
    }
    const { onBlocked, onDecision, onError } = options;
    return executeWebGatewayRequest(
      gw,
      request,
      buildNextRawHttp(request, resolved),
      (enriched, decision) => handler(enriched as NextRequestLike, context, decision),
      {
        onBlocked: onBlocked ? (d, r) => onBlocked(d, r as NextRequestLike) : undefined,
        onDecision: onDecision ? (d, r) => onDecision(d, r as NextRequestLike) : undefined,
        onError,
      },
    );
  };
}
