#!/usr/bin/env node
/**
 * SkillCanary MCP server (stdio, JSON-RPC 2.0, newline-delimited).
 * An agent calls scan_skill BEFORE installing a skill and gets a verdict
 * with a scored evidence trail. No dependencies; protocol handling is
 * deliberately small: initialize, ping, tools/list, tools/call.
 */
import { createInterface } from "node:readline";
import { loadSkillPath, validateInlineFiles } from "./load.ts";
import { scanFiles, mergeDynamic } from "./scanner.ts";
import { runDynamic } from "./dynamic.ts";
import { SandcoveryClient } from "./sandcovery.ts";
import type { SkillFile } from "./types.ts";

const TOOLS = [
  {
    name: "scan_skill",
    description:
      "Audit an AI-agent skill before installing it. Static-scans SKILL.md, scripts and config for credential access, " +
      "network exfiltration, auto-run hooks, shell exec/obfuscation, persistence and prompt-injection instructions. " +
      "With dynamic=true (needs SANDCOVERY_API_KEY on the server), also runs the skill's entrypoint in a Sandcovery " +
      "sandbox planted with canary secrets and reports any canary that leaks. Returns verdict SAFE/SUSPICIOUS/MALICIOUS, " +
      "a 0-100 score, and file:line evidence. Never executes scanned code on the host.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Path to a skill directory or single file on the server's filesystem." },
        files: {
          type: "array",
          description: "Inline skill files, as an alternative to path.",
          items: {
            type: "object",
            properties: { path: { type: "string" }, content: { type: "string" } },
            required: ["path", "content"],
          },
        },
        dynamic: {
          type: "boolean",
          description: "Also run the canary sandbox test (Sandcovery). Default false.",
        },
      },
    },
  },
];

interface JsonRpcRequest {
  jsonrpc: string;
  id?: number | string | null;
  method: string;
  params?: Record<string, unknown>;
}

function send(message: Record<string, unknown>): void {
  process.stdout.write(JSON.stringify(message) + "\n");
}

async function callScanSkill(args: Record<string, unknown>): Promise<Record<string, unknown>> {
  let files: SkillFile[];
  if (typeof args.path === "string" && args.path.length > 0) {
    files = loadSkillPath(args.path);
  } else if (args.files !== undefined) {
    files = validateInlineFiles(args.files);
  } else {
    throw new Error("scan_skill needs either `path` (skill directory/file) or `files` (inline {path, content} list)");
  }
  if (files.length === 0) throw new Error("no readable text files found to scan");

  let report = scanFiles(files);
  if (args.dynamic === true) {
    try {
      const client = SandcoveryClient.fromEnv();
      const { report: dynamicReport, findings } = await runDynamic(files, client);
      report = mergeDynamic(report, findings);
      report.dynamic = dynamicReport;
    } catch (error) {
      report.dynamicError = error instanceof Error ? error.message : String(error);
    }
  }
  return {
    content: [{ type: "text", text: JSON.stringify(report, null, 2) }],
    structuredContent: report,
    isError: false,
  };
}

async function handle(request: JsonRpcRequest): Promise<void> {
  const { id, method, params } = request;
  const isNotification = id === undefined || id === null;
  try {
    switch (method) {
      case "initialize": {
        const requested = (params?.protocolVersion as string) || "2025-06-18";
        send({
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: requested,
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: "skillcanary", version: "0.1.0" },
            instructions:
              "Call scan_skill before installing any agent skill. MALICIOUS means do not install; " +
              "SUSPICIOUS means show the evidence to the user first.",
          },
        });
        return;
      }
      case "notifications/initialized":
      case "notifications/cancelled":
        return;
      case "ping":
        if (!isNotification) send({ jsonrpc: "2.0", id, result: {} });
        return;
      case "tools/list":
        send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
        return;
      case "tools/call": {
        const name = params?.name as string;
        const args = (params?.arguments as Record<string, unknown>) ?? {};
        if (name !== "scan_skill") throw new Error(`unknown tool: ${name}`);
        const result = await callScanSkill(args);
        send({ jsonrpc: "2.0", id, result });
        return;
      }
      default:
        if (!isNotification) {
          send({
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `method not found: ${method}` },
          });
        }
        return;
    }
  } catch (error) {
    if (!isNotification) {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: error instanceof Error ? error.message : String(error) }],
          isError: true,
        },
      });
    }
  }
}

const rl = createInterface({ input: process.stdin, terminal: false });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let request: JsonRpcRequest;
  try {
    request = JSON.parse(trimmed) as JsonRpcRequest;
  } catch {
    send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } });
    return;
  }
  void handle(request);
});
