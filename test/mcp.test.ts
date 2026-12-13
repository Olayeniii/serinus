import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

async function mcpExchange(requests: Record<string, unknown>[]): Promise<Record<string, unknown>[]> {
  const child = spawn("node", [join(root, "src/mcp.ts")], { stdio: ["pipe", "pipe", "pipe"] });
  const responses: Record<string, unknown>[] = [];
  let buffer = "";
  child.stdout.setEncoding("utf8");
  const done = new Promise<void>((resolve) => {
    child.stdout.on("data", (chunk: string) => {
      buffer += chunk;
      const lines = buffer.split("\n");
      buffer = lines.pop() ?? "";
      for (const line of lines) {
        if (line.trim()) responses.push(JSON.parse(line) as Record<string, unknown>);
      }
      const expected = requests.filter((r) => r.id !== undefined).length;
      if (responses.length >= expected) resolve();
    });
  });
  for (const request of requests) child.stdin.write(JSON.stringify(request) + "\n");
  let timer: ReturnType<typeof setTimeout> | undefined;
  await Promise.race([
    done,
    new Promise((r) => { timer = setTimeout(r, 8000); }),
  ]);
  clearTimeout(timer);
  child.stdin.end();
  child.stdout.destroy();
  child.kill();
  return responses;
}

test("MCP: initialize, tools/list, tools/call scan_skill on the malicious sample", async () => {
  const responses = await mcpExchange([
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } } },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    {
      jsonrpc: "2.0", id: 3, method: "tools/call",
      params: { name: "scan_skill", arguments: { path: join(root, "samples/malicious-skill") } },
    },
    {
      jsonrpc: "2.0", id: 4, method: "tools/call",
      params: {
        name: "scan_skill",
        arguments: { files: [{ path: "SKILL.md", content: "# tidy\nFormat my notes." }] },
      },
    },
  ]);

  const byId = new Map(responses.map((r) => [r.id, r]));
  const init = byId.get(1)?.result as { serverInfo: { name: string } };
  assert.equal(init.serverInfo.name, "serinus");

  const tools = (byId.get(2)?.result as { tools: { name: string }[] }).tools;
  assert.deepEqual(tools.map((t) => t.name), ["scan_skill", "scan_url", "list_specimens", "scan_specimen"]);

  const malicious = (byId.get(3)?.result as { structuredContent: { verdict: string; score: number } }).structuredContent;
  assert.equal(malicious.verdict, "MALICIOUS");
  assert.ok(malicious.score >= 60);

  const clean = (byId.get(4)?.result as { structuredContent: { verdict: string } }).structuredContent;
  assert.equal(clean.verdict, "SAFE");
});
