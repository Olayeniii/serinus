#!/usr/bin/env node
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { loadSkillPath, validateInlineFiles } from "./load.ts";
import { scanFiles, mergeDynamic } from "./scanner.ts";
import { runDynamic } from "./dynamic.ts";
import { SandcoveryClient } from "./sandcovery.ts";
import { handleMcpRequest, type JsonRpcRequest } from "./mcp-core.ts";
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

async function readBodyText(req: import("node:http").IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY) throw new Error("request body too large (max 1 MiB)");
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function readBody(req: import("node:http").IncomingMessage): Promise<Record<string, unknown>> {
  const text = await readBodyText(req);
  return text ? (JSON.parse(text) as Record<string, unknown>) : {};
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? "/", "http://localhost");

    if ((req.method === "GET" || req.method === "HEAD") && url.pathname === "/") {
      const html = readFileSync(join(root, "public", "index.html"), "utf8");
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Length": Buffer.byteLength(html),
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      });
      res.end(req.method === "HEAD" ? undefined : html);
      return;
    }

    if (req.method === "GET" && (url.pathname === "/favicon.ico" || url.pathname === "/icon.png")) {
      const png = Buffer.from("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", "base64");
      res.writeHead(200, { "Content-Type": "image/png", "Cache-Control": "public, max-age=86400" });
      res.end(png);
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

    // Public streamable-HTTP MCP endpoint (stateless, JSON responses, no SSE).
    // Security boundary: allowPath=false — callers send files inline; the
    // endpoint never reads the server filesystem.
    if (url.pathname === "/mcp") {
      if (req.method !== "POST") {
        res.writeHead(405, { Allow: "POST", "Content-Type": "application/json" });
        res.end(JSON.stringify({
          jsonrpc: "2.0", id: null,
          error: { code: -32000, message: "Serinus MCP is stateless: POST JSON-RPC requests to /mcp (no SSE stream)." },
        }));
        return;
      }
      const contentType = req.headers["content-type"] ?? "";
      if (contentType && !contentType.includes("application/json")) {
        json(res, 415, {
          jsonrpc: "2.0", id: null,
          error: { code: -32600, message: `unsupported content type: ${contentType}; send application/json` },
        });
        return;
      }
      let request: JsonRpcRequest;
      try {
        request = JSON.parse(await readBodyText(req)) as JsonRpcRequest;
      } catch {
        json(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error: body must be one JSON-RPC request" } });
        return;
      }
      if (Array.isArray(request) || typeof request !== "object" || request === null) {
        json(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "invalid request: batch requests are not supported; send one JSON-RPC request" } });
        return;
      }
      const response = await handleMcpRequest(request, { allowPath: false });
      if (response === null) {
        res.writeHead(202, { "Cache-Control": "no-store" });
        res.end();
        return;
      }
      json(res, 200, response);
      return;
    }

    json(res, 404, { error: `no route for ${req.method} ${url.pathname}` });
  } catch (error) {
    json(res, 400, { error: error instanceof Error ? error.message : String(error) });
  }
});

const port = Number(process.env.PORT ?? 4173);
server.listen(port, () => {
  console.log(`Serinus web demo: http://localhost:${port}`);
  console.log(
    process.env.SANDCOVERY_API_KEY
      ? "Dynamic canary runs: enabled (SANDCOVERY_API_KEY set)."
      : "Dynamic canary runs: disabled (set SANDCOVERY_API_KEY to enable). Static scan fully works.",
  );
});
