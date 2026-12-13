/**
 * Shared MCP request handling for both transports (stdio in mcp.ts,
 * streamable HTTP POST /mcp in server.ts). Stateless: every request is
 * self-contained, no session ids, no server-initiated messages.
 */
import { loadSkillPath, validateInlineFiles } from "./load.ts";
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
              websiteUrl: "https://serinus.iyforge.xyz",
              icons: [
                {
                  src: "https://serinus.iyforge.xyz/icon.png",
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
