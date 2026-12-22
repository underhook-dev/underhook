import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { registryStatus } from "../scripts/registry";

const tarball = new TextEncoder().encode("tested contents");
const metadata = {
  name: "@underhook/sdk",
  version: "1.0.0-rc.1",
  dist: { integrity: `sha512-${createHash("sha512").update(tarball).digest("base64")}` },
};
const lookup = (response: Response) => registryStatus(metadata.version, tarball, async () => response);

test("only a missing version permits a first publish", async () => {
  const status = await registryStatus(metadata.version, tarball, async (url) => {
    expect(url).toBe("https://registry.npmjs.org/@underhook/sdk/1.0.0-rc.1");
    return new Response(null, { status: 404 });
  });
  expect(status).toBe("absent");
});

test("a retry skips the exact tarball and rejects conflicting metadata", async () => {
  expect(await lookup(Response.json(metadata))).toBe("present");
  for (const change of [
    { name: "other" },
    { version: "1.0.0" },
    { dist: {} },
    { dist: { integrity: "sha512-other" } },
  ]) {
    await expect(lookup(Response.json({ ...metadata, ...change }))).rejects.toThrow("does not match");
  }
});

test("registry outages and invalid responses stop the release", async () => {
  for (const status of [301, 403, 429, 503]) {
    await expect(lookup(new Response(null, { status }))).rejects.toThrow(`HTTP ${status}`);
  }
  await expect(lookup(new Response("invalid"))).rejects.toThrow();
  await expect(
    registryStatus(metadata.version, tarball, async () => {
      throw new Error("timeout");
    }),
  ).rejects.toThrow("timeout");
});
