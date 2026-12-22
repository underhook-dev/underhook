import { loadEmbeddedUnderhookWasm } from "../index";
import type { DecisionData } from "../types";
import {
  createNextMiddlewareWithLoader,
  type NextAdapterOptions,
  type NextFetchEventLike,
  type NextRequestLike,
  withNextRouteHandlerWithLoader,
} from "./next-core";

export type { NextAdapterOptions, NextFetchEventLike, NextRequestLike };

export function createNextMiddleware(
  options: NextAdapterOptions = {},
): (request: NextRequestLike, event?: NextFetchEventLike) => Promise<Response> {
  return createNextMiddlewareWithLoader(options, loadEmbeddedUnderhookWasm);
}

export function withNextRouteHandler<Ctx = unknown>(
  options: NextAdapterOptions,
  handler: (request: NextRequestLike, context: Ctx, decision?: DecisionData) => Response | Promise<Response>,
): (request: NextRequestLike, context: Ctx) => Promise<Response> {
  return withNextRouteHandlerWithLoader(options, handler, loadEmbeddedUnderhookWasm);
}

export { createNextMiddleware as underhook };
