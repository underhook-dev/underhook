import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const name = "@underhook/sdk";

// A failed registry lookup must never be interpreted as permission to publish.
export async function registryStatus(
  version: string,
  tarball: Uint8Array,
  request: (url: string) => Promise<Response> = (url) =>
    fetch(url, { redirect: "error", signal: AbortSignal.timeout(30000) }),
): Promise<"absent" | "present"> {
  const response = await request(`https://registry.npmjs.org/${name}/${encodeURIComponent(version)}`);
  if (response.status === 404) return "absent";
  if (response.status !== 200) throw new Error(`npm registry returned HTTP ${response.status}`);

  const published = await response.json();
  const integrity = `sha512-${createHash("sha512").update(tarball).digest("base64")}`;
  if (published?.name !== name || published.version !== version || published.dist?.integrity !== integrity) {
    throw new Error(`npm metadata for ${name}@${version} does not match the tested tarball`);
  }
  return "present";
}

if (import.meta.main) {
  const { version } = JSON.parse(readFileSync(new URL("../dist/package.json", import.meta.url), "utf8"));
  console.log(await registryStatus(version, readFileSync(process.argv[2])));
}
