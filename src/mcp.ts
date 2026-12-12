#!/usr/bin/env node
/**
 * SkillCanary MCP server (stdio, JSON-RPC 2.0, newline-delimited).
 * An agent calls scan_skill BEFORE installing a skill and gets a verdict
 * with a scored evidence trail. No dependencies; protocol handling lives
 * in mcp-core.ts, shared with the streamable-HTTP endpoint (POST /mcp).
 * Stdio is a local transport, so `path` arguments are allowed here.
 */
import { createInterface } from "node:readline";
import { handleMcpRequest, type JsonRpcRequest } from "./mcp-core.ts";

function send(message: Record<string, unknown>): void {
  process.stdout.write(JSON.stringify(message) + "\n");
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
  void handleMcpRequest(request, { allowPath: true }).then((response) => {
    if (response) send(response);
  });
});
