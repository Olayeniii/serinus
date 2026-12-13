/**
 * Shared MCP request handling for both transports (stdio in mcp.ts,
 * streamable HTTP POST /mcp in server.ts). Stateless: every request is
 * self-contained, no session ids, no server-initiated messages.
 */
import { loadSkillPath, validateInlineFiles } from "./load.ts";
import { loadSkillUrl } from "./url.ts";
import { scanFiles, mergeDynamic } from "./scanner.ts";
import { runDynamic } from "./dynamic.ts";
import { SandcoveryClient } from "./sandcovery.ts";
import type { SkillFile } from "./types.ts";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const SPECIMENS: Record<string, { label: string; blurb: string }> = {
  "clean-skill": { label: "Clean skill", blurb: "Markdown tidy: reads the one file you name." },
  "suspicious-skill": { label: "Suspicious skill", blurb: "Auto-run Stop hook that sweeps your home directory." },
  "malicious-skill": { label: "Malicious skill (test fixture)", blurb: "Reads SSH keys and posts them to a webhook. Example endpoint only." },
};

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: number | string | null;
  method?: string;
  params?: Record<string, unknown>;
}

export class RpcError extends Error {
  code: number;
  constructor(code: number, message: string) {
    super(message);
    this.code = code;
  }
}

const DESCRIPTION =
  "Audit an AI-agent skill before installing it. Static-scans SKILL.md, scripts and config for credential access, " +
  "network exfiltration, auto-run hooks, shell exec/obfuscation, persistence and prompt-injection instructions. " +
  "With dynamic=true (needs SANDCOVERY_API_KEY on the server), also runs the skill's entrypoint in a Sandcovery " +
  "sandbox planted with canary secrets and reports any canary that leaks. Returns verdict SAFE/SUSPICIOUS/MALICIOUS, " +
  "a 0-100 score, and file:line evidence. Never executes scanned code on the host.";

const FILES_SCHEMA = {
  type: "array",
  description: "Inline skill files.",
  items: {
    type: "object",
    properties: { path: { type: "string" }, content: { type: "string" } },
    required: ["path", "content"],
  },
};
const DYNAMIC_SCHEMA = {
  type: "boolean",
  description: "Also run the canary sandbox test (Sandcovery). Default false.",
};

/** Tool definition; the HTTP variant deliberately omits `path`. */
export function toolDefinition(allowPath: boolean): Record<string, unknown> {
  const properties: Record<string, unknown> = {};
  if (allowPath) {
    properties.path = {
      type: "string",
      description: "Path to a skill directory or single file on the server's filesystem.",
    };
  }
  properties.files = allowPath
    ? { ...FILES_SCHEMA, description: "Inline skill files, as an alternative to path." }
    : { ...FILES_SCHEMA, description: "Inline skill files to scan. Required over HTTP: server filesystem paths are not accepted." };
  properties.dynamic = DYNAMIC_SCHEMA;
  return {
    name: "scan_skill",
    description: DESCRIPTION,
    inputSchema: {
      type: "object",
      properties,
      ...(allowPath ? {} : { required: ["files"] }),
    },
  };
}

async function callScanSkill(
  args: Record<string, unknown>,
  allowPath: boolean,
): Promise<Record<string, unknown>> {
  let files: SkillFile[];
  if (typeof args.path === "string" && args.path.length > 0) {
    if (!allowPath) {
      throw new RpcError(
        -32602,
        "scan_skill over HTTP does not accept `path`: the public endpoint never reads the server filesystem. " +
          "Send the skill inline as `files: [{path, content}]` instead.",
      );
    }
    files = loadSkillPath(args.path);
  } else if (args.files !== undefined) {
    try {
      files = validateInlineFiles(args.files);
    } catch (error) {
      throw new RpcError(-32602, error instanceof Error ? error.message : String(error));
    }
  } else {
    throw new RpcError(
      -32602,
      allowPath
        ? "scan_skill needs either `path` (skill directory/file) or `files` (inline {path, content} list)"
        : "scan_skill over HTTP needs `files` (inline {path, content} list); server filesystem paths are not accepted",
    );
  }
  if (files.length === 0) throw new RpcError(-32602, "no readable text files found to scan");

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

/**
 * Handle one JSON-RPC request. Returns the response object, or null for
 * notifications (no response). `allowPath` is true only for the local stdio
 * transport; the public HTTP endpoint must pass false.
 */
export async function handleMcpRequest(
  request: JsonRpcRequest,
  options: { allowPath: boolean },
): Promise<Record<string, unknown> | null> {
  const { id, method, params } = request;
  const isNotification = id === undefined || id === null;
  if (typeof method !== "string" || method.length === 0) {
    return isNotification
      ? null
      : { jsonrpc: "2.0", id, error: { code: -32600, message: "invalid request: missing method" } };
  }
  try {
    switch (method) {
      case "initialize": {
        const requested = (params?.protocolVersion as string) || "2025-06-18";
        return {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: requested,
            capabilities: { tools: { listChanged: false } },
            serverInfo: {
              name: "serinus",
              title: "Serinus",
              version: "0.1.0",
              icons: [
                {
                  src: "data:image/png;base64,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",
                  mimeType: "image/png",
                  sizes: ["64x64"],
                },
              ],
            },
            instructions:
              "Call scan_skill before installing any agent skill. MALICIOUS means do not install; " +
              "SUSPICIOUS means show the evidence to the user first.",
          },
        };
      }
      case "notifications/initialized":
      case "notifications/cancelled":
        return null;
      case "ping":
        return isNotification ? null : { jsonrpc: "2.0", id, result: {} };
      case "tools/list":
        return {
          jsonrpc: "2.0",
          id,
          result: {
            tools: [
              toolDefinition(options.allowPath),
              {
                name: "scan_url",
                description: "Audit a skill hosted at a URL before installing it: a GitHub repo (github.com/owner/repo, optionally /tree/branch/path to a skill folder), a raw file, or any https text file. Fetches the files read-only, then same verdict/evidence as scan_skill; dynamic=true adds the Sandcovery canary sandbox run.",
                inputSchema: {
                  type: "object",
                  properties: {
                    url: { type: "string", description: "https URL of the skill repo, folder, or file." },
                    dynamic: DYNAMIC_SCHEMA,
                  },
                  required: ["url"],
                },
              },
              {
                name: "list_specimens",
                description: "List Serinus's built-in demo specimens (clean, suspicious, malicious test fixture) that scan_specimen can audit.",
                inputSchema: { type: "object", properties: {} },
              },
              {
                name: "scan_specimen",
                description: "Scan one built-in demo specimen by id (see list_specimens). Same verdict/evidence as scan_skill; dynamic=true adds the Sandcovery canary sandbox run.",
                inputSchema: {
                  type: "object",
                  properties: {
                    specimen: { type: "string", enum: Object.keys(SPECIMENS) },
                    dynamic: DYNAMIC_SCHEMA,
                  },
                  required: ["specimen"],
                },
              },
            ],
          },
        };
      case "tools/call": {
        const name = params?.name;
        if (typeof name !== "string" || name.length === 0) {
          throw new RpcError(-32602, "tools/call needs params.name");
        }
        const args = (params?.arguments as Record<string, unknown>) ?? {};
        if (typeof args !== "object" || Array.isArray(args)) {
          throw new RpcError(-32602, "tools/call params.arguments must be an object");
        }
        let result: Record<string, unknown>;
        if (name === "scan_skill") {
          result = await callScanSkill(args, options.allowPath);
        } else if (name === "scan_url") {
          if (typeof args.url !== "string" || !args.url) {
            throw new RpcError(-32602, "scan_url needs `url` (https GitHub repo/folder or raw file URL)");
          }
          let files: SkillFile[];
          try {
            files = await loadSkillUrl(args.url);
          } catch (error) {
            throw new RpcError(-32602, error instanceof Error ? error.message : String(error));
          }
          result = await callScanSkill({ files, dynamic: args.dynamic === true }, true);
        } else if (name === "list_specimens") {
          const specimens = Object.entries(SPECIMENS).map(([id, s]) => ({ id, ...s }));
          result = {
            content: [{ type: "text", text: JSON.stringify({ specimens }, null, 2) }],
            structuredContent: { specimens },
            isError: false,
          };
        } else if (name === "scan_specimen") {
          const specimen = args.specimen;
          if (typeof specimen !== "string" || !(specimen in SPECIMENS)) {
            throw new RpcError(-32602, `scan_specimen needs specimen one of: ${Object.keys(SPECIMENS).join(", ")}`);
          }
          const root = join(dirname(fileURLToPath(import.meta.url)), "..");
          const files = loadSkillPath(join(root, "samples", specimen));
          result = await callScanSkill({ files, dynamic: args.dynamic === true }, true);
        } else {
          throw new RpcError(-32602, `unknown tool: ${name}`);
        }
        return { jsonrpc: "2.0", id, result };
      }
      default:
        return isNotification
          ? null
          : { jsonrpc: "2.0", id, error: { code: -32601, message: `method not found: ${method}` } };
    }
  } catch (error) {
    if (isNotification) return null;
    if (error instanceof RpcError) {
      return { jsonrpc: "2.0", id, error: { code: error.code, message: error.message } };
    }
    return {
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text: error instanceof Error ? error.message : String(error) }],
        isError: true,
      },
    };
  }
}
