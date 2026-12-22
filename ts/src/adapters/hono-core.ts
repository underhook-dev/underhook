import {
  applyWebResponseHeaders,
  buildRawHttpRequestFromWeb,
  createGatewayResolver,
  finalizeWebRespond,
  type GatewayAdapterBaseOptions,
  mapResolveOverrides,
  runWebAction,
  scheduleTelemetryFlush,
} from "../gateway-http";
import type { DecisionData, HttpAction, ResolveRequestOverrides, WasmRuntimeLike } from "../types";
import type { Underhook } from "../underhook";

export interface HonoContextLike {
  req: { raw: Request & { cf?: { asn?: number; country?: string } } };
  res: Response;
  executionCtx?: { waitUntil?(promise: Promise<unknown>): void };
  set(key: string, value: unknown): void;
  get?(key: string): unknown;
}
export type HonoNext = () => Promise<void>;
export interface HonoAdapterOptions extends GatewayAdapterBaseOptions {
  resolveOptions?: (c: HonoContextLike) => ResolveRequestOverrides | Promise<ResolveRequestOverrides>;
  onBlocked?: (decision: DecisionData, c: HonoContextLike) => Response | Promise<Response>;
  onDecision?: (decision: DecisionData, c: HonoContextLike) => void | Promise<void>;
}

export function underhookHonoWithLoader(
  options: HonoAdapterOptions = {},
  fallbackLoader?: () => Promise<WasmRuntimeLike>,
): (c: HonoContextLike, next: HonoNext) => Promise<Response | undefined> {
  const getGateway = createGatewayResolver(options, fallbackLoader);
  return async (c, next) => {
    // Hono's getter throws outside Workers. Only read it inside scheduleTelemetryFlush's guarded callback.
    const wait = (p: Promise<unknown>) => c.executionCtx?.waitUntil?.(p);
    let gw: Underhook;
    let action: HttpAction;
    try {
      gw = await getGateway();
      const cf = c.req.raw.cf;
      const rawHttp = buildRawHttpRequestFromWeb(c.req.raw, {
        asn: typeof cf?.asn === "number" ? cf.asn : null,
        country: typeof cf?.country === "string" ? cf.country : null,
        overrides: mapResolveOverrides(options.resolveOptions ? await options.resolveOptions(c) : undefined),
      });
      action = await runWebAction(gw, c.req.raw, rawHttp);
    } catch (err) {
      options.onError?.(err);
      await next();
      return undefined;
    }

    if (action.action === "exempt") {
      for (const h of action.strip_request_headers) c.req.raw.headers.delete(h);
      await next();
      return undefined;
    }
    if (action.action === "respond") {
      if (action.decision) {
        c.set("underhook", action.decision);
        if (options.onDecision) await options.onDecision(action.decision, c);
      }
      const onBlocked = options.onBlocked;
      const response = await finalizeWebRespond(action, c.req.raw, onBlocked ? (d) => onBlocked(d, c) : undefined);
      if (action.telemetry_event) {
        action.telemetry_event.status = response.status;
        gw.recordTelemetry(action.telemetry_event);
        scheduleTelemetryFlush(gw, wait);
      }
      return response;
    }
    if (action.action !== "forward") {
      await next();
      return undefined;
    }
    try {
      c.set("underhook", action.decision);
      if (options.onDecision) await options.onDecision(action.decision, c);
      for (const h of action.strip_request_headers) c.req.raw.headers.delete(h);
      for (const [k, v] of action.add_request_headers) c.req.raw.headers.set(k, v);
      await next();
      if (action.telemetry_event) {
        action.telemetry_event.status = c.res?.status;
        gw.recordTelemetry(action.telemetry_event);
        scheduleTelemetryFlush(gw, wait);
      }
      if (c.res) c.res = applyWebResponseHeaders(c.res, action.add_response_headers, action.debug_cache_guard);
      return undefined;
    } finally {
      gw.releaseSlot(action.slot_token);
    }
  };
}
