import { loadEmbeddedUnderhookWasm } from "../index";
import { type HonoAdapterOptions, type HonoContextLike, type HonoNext, underhookHonoWithLoader } from "./hono-core";

export type { HonoAdapterOptions, HonoContextLike, HonoNext };

export function underhookHono(
  options: HonoAdapterOptions = {},
): (c: HonoContextLike, next: HonoNext) => Promise<Response | undefined> {
  return underhookHonoWithLoader(options, loadEmbeddedUnderhookWasm);
}

export { underhookHono as underhook };
