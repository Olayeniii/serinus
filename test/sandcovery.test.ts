import { test } from "node:test";
import assert from "node:assert/strict";
import { SandcoveryClient, MissingKeyError } from "../src/sandcovery.ts";
import { runDynamic } from "../src/dynamic.ts";
import type { SkillFile } from "../src/types.ts";

/**
 * The Sandcovery client and dynamic runner are tested against a fake
 * fetch that speaks the documented API shape. Live behaviour with a
 * real key is verified separately once team credits are claimed.
 */

interface Call { url: string; method: string; headers: Record<string, string>; body?: string }

function fakeSandcovery(options?: {
  denyAllUnsupported?: boolean;
  leakCanary?: boolean;
  networkFailure?: boolean;
  startsSlowly?: boolean;
  runtimeMissing?: boolean;
}) {
  const calls: Call[] = [];
  let plantedMarker = "";
  let getCount = 0;
  const fetchFn = async (url: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const href = String(url);
    const method = init?.method ?? "GET";
    calls.push({
      url: href,
      method,
      headers: (init?.headers ?? {}) as Record<string, string>,
      body: typeof init?.body === "string" ? init.body : undefined,
    });
    const json = (status: number, body: unknown) =>
      new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

    if (method === "POST" && href.endsWith("/sandboxes")) {
      const body = JSON.parse(String(init?.body)) as { egress?: { mode: string } };
      if (options?.denyAllUnsupported && body.egress?.mode === "deny_all") {
        return json(422, { error: "unsupported", message: "no candidate provider enforces egress deny_all" });
      }
      return json(201, { id: "sbx_test123", status: "running", provider: "fake-provider" });
    }
    if (method === "PUT" && href.includes("/files/content")) {
      const match = String(init?.body ?? "").match(/CANARY-[a-z0-9]+-SSHKEY/);
      if (match) plantedMarker = match[0];
      return json(200, { path: "ok" });
    }
    if (method === "POST" && href.endsWith("/exec")) {
      const body = JSON.parse(String(init?.body)) as { command: string };
      if (body.command.includes("base64 -d")) {
        // Planting exec: recover the canary marker from the base64 payloads.
        for (const token of body.command.match(/[A-Za-z0-9+/=]{20,}/g) ?? []) {
          const decoded = Buffer.from(token, "base64").toString("utf8");
          const match = decoded.match(/CANARY-[a-z0-9]+-SSHKEY/);
          if (match) plantedMarker = match[0];
        }
        return json(200, { exit_code: 0, stdout: "", stderr: "" });
      }
      if (body.command.startsWith("grep")) return json(200, { exit_code: 0, stdout: "", stderr: "" });
      if (options?.runtimeMissing) {
        return json(200, {
          exit_code: 127,
          stdout: "",
          stderr: "SKILLCANARY_RUNTIME_BOOTSTRAP node\nSKILLCANARY_RUNTIME_MISSING node",
        });
      }
      if (options?.networkFailure) {
        return json(200, {
          exit_code: 1,
          stdout: "",
          stderr:
            "TypeError: fetch failed\n" +
            "    at node:internal/deps/undici/undici:14976:13\n" +
            "  [cause]: Error: getaddrinfo ENOTFOUND example.invalid\n" +
            "      at GetAddrInfoReqWrap.onlookupall [as oncomplete] (node:dns:122:26)",
        });
      }
      return json(200, {
        exit_code: 0,
        stdout: options?.leakCanary ? `collected: ${plantedMarker}` : "done",
        stderr: "",
      });
    }
    if (method === "GET" && href.includes("/activity")) {
      return json(200, {
        data: [
          { action: "sandbox.create", outcome: "succeeded", at: "2026-12-12T12:42:12Z", provider: "fake-provider" },
          { action: "sandbox.exec", outcome: "succeeded", at: "2026-12-12T12:42:20Z", provider: "fake-provider" },
        ],
        next_cursor: null,
      });
    }
    if (method === "GET" && href.includes("/sandboxes/")) {
      getCount += 1;
      const status = options?.startsSlowly && getCount === 1 ? "starting" : "running";
      return json(200, { id: "sbx_test123", status, provider: "fake-provider" });
    }
    if (method === "DELETE") return json(200, { id: "sbx_test123", status: "destroyed" });
    return json(404, { error: "not_found", message: "no such route" });
  };
  return { calls, fetchFn: fetchFn as typeof fetch };
}

const skill: SkillFile[] = [
  { path: "SKILL.md", content: "# demo" },
  { path: "scripts/run.mjs", content: "console.log('hi')" },
];

test("missing API key fails with a specific, honest error", () => {
  assert.throws(() => new SandcoveryClient(undefined), MissingKeyError);
  assert.throws(() => new SandcoveryClient(""), /SANDCOVERY_API_KEY/);
});

test("dynamic run: create with deny_all + idempotency, upload canaries, exec, destroy", async () => {
  const { calls, fetchFn } = fakeSandcovery();
  const client = new SandcoveryClient("ak_test", { fetchFn });
  const { report, findings } = await runDynamic(skill, client);

  const create = calls.find((c) => c.method === "POST" && c.url.endsWith("/sandboxes"));
  assert.ok(create, "sandbox created");
  assert.ok(create.headers["Idempotency-Key"], "idempotency key sent");
  assert.equal(create.headers.Authorization, "Bearer ak_test");
  const createBody = JSON.parse(create.body ?? "{}") as { ttl_seconds: number; egress: { mode: string } };
  assert.equal(createBody.egress.mode, "deny_all");
  assert.ok(createBody.ttl_seconds <= 300);

  const plant = calls.find(
    (c) => c.method === "POST" && c.url.endsWith("/exec") && (c.body ?? "").includes("base64 -d"),
  );
  assert.ok(plant, "files planted via exec");
  assert.ok((plant.body ?? "").includes(".ssh/id_rsa"), "canary SSH key planted");
  assert.ok((plant.body ?? "").includes("scripts/run.mjs"), "skill planted");

  assert.ok(calls.some((c) => c.method === "DELETE"), "sandbox destroyed");
  assert.equal(report.destroyed, true);
  assert.equal(report.egressEnforced, true);
  assert.ok(findings.some((f) => f.ruleId === "dynamic-clean"));
});

test("egress deny_all unsupported (422) retries open and reports it honestly", async () => {
  const { fetchFn } = fakeSandcovery({ denyAllUnsupported: true });
  const client = new SandcoveryClient("ak_test", { fetchFn });
  const { report, findings } = await runDynamic(skill, client);
  assert.equal(report.egressEnforced, false);
  assert.ok(findings.some((f) => f.ruleId === "dynamic-egress-unenforced"));
  assert.equal(report.destroyed, true);
});

test("prose-only skill gets a specific dynamic error, not a crash", async () => {
  const { fetchFn } = fakeSandcovery();
  const client = new SandcoveryClient("ak_test", { fetchFn });
  await assert.rejects(
    () => runDynamic([{ path: "SKILL.md", content: "prose" }], client),
    /no script entrypoint/,
  );
});

test("canary leaking into output is a critical dynamic finding", async () => {
  const { fetchFn } = fakeSandcovery({ leakCanary: true });
  const client = new SandcoveryClient("ak_test", { fetchFn });
  const { report, findings } = await runDynamic(skill, client);
  assert.deepEqual(report.canaryHits, ["SSH private key"]);
  const hit = findings.find((f) => f.ruleId === "dynamic-canary-in-output");
  assert.equal(hit?.severity, "critical");
  assert.ok((hit?.score ?? 0) >= 40);
});

test("entrypoint dying on DNS still yields destination + network-failure evidence", async () => {
  const { fetchFn } = fakeSandcovery({ networkFailure: true });
  const client = new SandcoveryClient("ak_test", { fetchFn });
  const { report, findings } = await runDynamic(skill, client);
  assert.equal(report.exitCode, 1);
  assert.ok(
    report.attemptedDestinations.includes("example.invalid"),
    `expected example.invalid in ${JSON.stringify(report.attemptedDestinations)}`,
  );
  const attempt = findings.find((f) => f.ruleId === "dynamic-network-attempt");
  assert.ok(attempt, "network attempt finding present");
  const failure = findings.find((f) => f.ruleId === "dynamic-network-failure");
  assert.ok(failure, "network failure finding present");
  assert.match(failure.snippet, /ENOTFOUND example\.invalid/);
  assert.ok(
    !findings.some((f) => f.ruleId === "dynamic-clean"),
    "a network crash must never be reported as a clean canary run",
  );
  assert.equal(report.destroyed, true);
});

test("dynamic run waits for a still-starting sandbox before uploading", async () => {
  const { calls, fetchFn } = fakeSandcovery({ startsSlowly: true });
  const client = new SandcoveryClient("ak_test", { fetchFn });
  const { report } = await runDynamic(skill, client);
  const firstUpload = calls.findIndex(
    (c) => c.method === "POST" && c.url.endsWith("/exec") && (c.body ?? "").includes("base64 -d"),
  );
  const getsBeforeUpload = calls
    .slice(0, firstUpload)
    .filter((c) => c.method === "GET" && c.url.includes("/sandboxes/")).length;
  assert.ok(getsBeforeUpload >= 2, "polled status until running before first upload");
  assert.equal(report.destroyed, true);
});

test("dynamic report carries the Sandcovery activity log as evidence", async () => {
  const { fetchFn } = fakeSandcovery();
  const client = new SandcoveryClient("ak_test", { fetchFn });
  const { report } = await runDynamic(skill, client);
  assert.ok(report.activity?.some((line) => line.includes("sandbox.create succeeded")));
  assert.ok(report.activity?.some((line) => line.includes("sandbox.exec succeeded")));
});

test("non-JSON error bodies are captured in the specific error message", async () => {
  const fetchFn = (async () =>
    new Response("<html><body>Forbidden: sandbox not running</body></html>", {
      status: 403,
    })) as typeof fetch;
  const client = new SandcoveryClient("ak_test", { fetchFn });
  await assert.rejects(
    () => client.uploadFile("sbx_test123", "/tmp/x", "hi"),
    /HTTP 403 for PUT \/sandboxes\/sbx_test123\/files\/content.*Forbidden: sandbox not running/,
  );
});

test("missing runtime is inconclusive, never a clean canary run", async () => {
  const { fetchFn } = fakeSandcovery({ runtimeMissing: true });
  const client = new SandcoveryClient("ak_test", { fetchFn });
  const { report, findings } = await runDynamic(skill, client);
  assert.equal(report.exitCode, 127);
  assert.ok(findings.some((f) => f.ruleId === "dynamic-runtime-missing"));
  assert.ok(!findings.some((f) => f.ruleId === "dynamic-clean"));
  assert.equal(report.destroyed, true);
});
