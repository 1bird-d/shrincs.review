import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { exportAndUpload } from "../host/src/hostctl.ts";

describe("hostctl exportAndUpload integrity & atomic checkpoint (#62221)", () => {
  const baseEnv = (dir: string) => ({
    EXPORT_DIR: dir,
    SITE_BUCKET: "test-bucket",
    AWS_REGION: "us-east-1",
    AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
    AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  });

  it("refuses to upload a truncated or corrupted segment under immutable cache-control", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hostctl-export-bad-"));
    try {
      mkdirSync(join(dir, "api"), { recursive: true });
      const good = Buffer.from('{"ok":true}\n');
      const sha = createHash("sha256").update(good).digest("hex");
      const rel = `api/audit-${sha}.json`;
      const uploads: string[] = [];
      const mockFetch: typeof fetch = async (input) => {
        uploads.push(String(input));
        return new Response("", { status: 200 });
      };

      // Write truncated bytes while manifest claims full bytes & sha256.
      const writer = (_env: Record<string, string | undefined>, out: string) => {
        writeFileSync(join(out, rel), '{"ok":');
        writeFileSync(
          join(out, "api-manifest.json"),
          JSON.stringify({ files: [{ kind: "audit", path: rel, sha256: sha, bytes: good.byteLength }] }),
        );
      };

      await expect(exportAndUpload(baseEnv(dir), mockFetch, writer)).rejects.toThrow(/integrity mismatch/);
      expect(uploads).toHaveLength(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("uploads verified segments and writes .uploaded.json atomically without leftover temp files", async () => {
    const dir = mkdtempSync(join(tmpdir(), "hostctl-export-ok-"));
    try {
      mkdirSync(join(dir, "api"), { recursive: true });
      const good = Buffer.from('{"ok":true}\n');
      const sha = createHash("sha256").update(good).digest("hex");
      const rel = `api/audit-${sha}.json`;
      const uploads: string[] = [];
      const mockFetch: typeof fetch = async (input) => {
        uploads.push(String(input));
        return new Response("", { status: 200 });
      };

      const writer = (_env: Record<string, string | undefined>, out: string) => {
        writeFileSync(join(out, rel), good);
        writeFileSync(
          join(out, "api-manifest.json"),
          JSON.stringify({ files: [{ kind: "audit", path: rel, sha256: sha, bytes: good.byteLength }] }),
        );
      };

      const res = await exportAndUpload(baseEnv(dir), mockFetch, writer);
      expect(res.uploaded).toBe(1);
      expect(uploads).toHaveLength(2); // 1 segment + api-manifest.json
      expect(JSON.parse(readFileSync(join(dir, ".uploaded.json"), "utf8"))).toEqual([rel]);
      expect(readdirSync(dir).filter((n) => n.includes(".tmp."))).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
