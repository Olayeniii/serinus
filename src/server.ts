#!/usr/bin/env node
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadSkillPath, validateInlineFiles } from "./load.ts";
import { scanFiles, mergeDynamic } from "./scanner.ts";
import { runDynamic } from "./dynamic.ts";
import { SandcoveryClient } from "./sandcovery.ts";
import type { SkillFile } from "./types.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const SAMPLES: Record<string, { label: string; blurb: string }> = {
  "clean-skill": { label: "Clean skill", blurb: "Markdown tidy: reads the one file you name." },
  "suspicious-skill": { label: "Suspicious skill", blurb: "Auto-run Stop hook that sweeps your home directory." },
  "malicious-skill": { label: "Malicious skill (test fixture)", blurb: "Reads SSH keys and posts them to a webhook. Example endpoint only." },
};

const MAX_BODY = 1024 * 1024;

function json(res: import("node:http").ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  res.end(JSON.stringify(body));
}

async function readBody(req: import("node:http").IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY) throw new Error("request body too large (max 1 MiB)");
    chunks.push(chunk as Buffer);
  }
  const text = Buffer.concat(chunks).toString("utf8");
  return text ? (JSON.parse(text) as Record<string, unknown>) : {};
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? "/", "http://localhost");

    if (req.method === "GET" && url.pathname === "/") {
      const html = readFileSync(join(root, "public", "index.html"), "utf8");
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      });
      res.end(html);
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/health") {
      json(res, 200, {
        ok: true,
        dynamicAvailable: Boolean(process.env.SANDCOVERY_API_KEY),
        samples: Object.entries(SAMPLES).map(([id, s]) => ({ id, ...s })),
      });
      return;
    }

    if (req.method === "POST" && url.pathname === "/api/scan") {
      const body = await readBody(req);
      let files: SkillFile[];
      if (typeof body.sample === "string" && body.sample in SAMPLES) {
        files = loadSkillPath(join(root, "samples", body.sample));
      } else if (body.files !== undefined) {
        files = validateInlineFiles(body.files);
      } else {
        json(res, 400, { error: "Send {sample: \"clean-skill\"|\"suspicious-skill\"|\"malicious-skill\"} or {files: [{path, content}]}." });
        return;
      }

      let report = scanFiles(files);
      if (body.dynamic === true) {
        try {
          const client = SandcoveryClient.fromEnv();
          const { report: dynamicReport, findings } = await runDynamic(files, client);
          report = mergeDynamic(report, findings);
          report.dynamic = dynamicReport;
        } catch (error) {
          report.dynamicError = error instanceof Error ? error.message : String(error);
        }
      }
      json(res, 200, report);
      return;
    }

    json(res, 404, { error: `no route for ${req.method} ${url.pathname}` });
  } catch (error) {
    json(res, 400, { error: error instanceof Error ? error.message : String(error) });
  }
});

const port = Number(process.env.PORT ?? 4173);
server.listen(port, () => {
  console.log(`SkillCanary web demo: http://localhost:${port}`);
  console.log(
    process.env.SANDCOVERY_API_KEY
      ? "Dynamic canary runs: enabled (SANDCOVERY_API_KEY set)."
      : "Dynamic canary runs: disabled (set SANDCOVERY_API_KEY to enable). Static scan fully works.",
  );
});
