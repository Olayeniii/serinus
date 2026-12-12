/**
 * Minimal Sandcovery REST client.
 * Docs: https://www.sandcovery.com/docs/sandboxes and /docs/quickstart
 * Base URL https://www.sandcovery.com/api/v1, Bearer API key (ak_...),
 * errors answer JSON {error, message}. Create takes an Idempotency-Key.
 */

export class SandcoveryError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export class MissingKeyError extends Error {
  constructor() {
    super(
      "Dynamic scan needs a Sandcovery API key: set SANDCOVERY_API_KEY (starts with ak_) in your environment. " +
        "Static scan results above are complete without it. SkillCanary never runs scanned code on your own machine.",
    );
  }
}

export interface Sandbox {
  id: string;
  status: string;
  provider: string | null;
  expires_at?: string;
  [key: string]: unknown;
}

export interface ExecResult {
  exit_code: number | null;
  stdout: string;
  stderr: string;
}

type FetchFn = typeof fetch;

export class SandcoveryClient {
  private baseUrl: string;
  private apiKey: string;
  private fetchFn: FetchFn;

  constructor(apiKey: string | undefined, options?: { baseUrl?: string; fetchFn?: FetchFn }) {
    if (!apiKey) throw new MissingKeyError();
    this.apiKey = apiKey;
    this.baseUrl = (options?.baseUrl ?? process.env.SANDCOVERY_BASE_URL ?? "https://www.sandcovery.com/api/v1").replace(/\/$/, "");
    this.fetchFn = options?.fetchFn ?? fetch;
  }

  static fromEnv(options?: { fetchFn?: FetchFn }): SandcoveryClient {
    return new SandcoveryClient(process.env.SANDCOVERY_API_KEY, options);
  }

  private async request(path: string, init: RequestInit): Promise<Response> {
    const response = await this.fetchFn(`${this.baseUrl}${path}`, {
      ...init,
      headers: {
        Authorization: `Bearer ${this.apiKey}`,
        ...(init.headers ?? {}),
      },
    });
    if (!response.ok) {
      let code = "unknown_error";
      let message = `Sandcovery answered HTTP ${response.status} for ${init.method ?? "GET"} ${path}`;
      const text = await response.text().catch(() => "");
      try {
        const body = JSON.parse(text) as { error?: string; message?: string };
        if (body.error) code = body.error;
        if (body.message) message = `${message}: ${body.message}`;
      } catch {
        const snippet = text.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 200);
        if (snippet) message = `${message}: ${snippet}`;
      }
      throw new SandcoveryError(response.status, code, message);
    }
    return response;
  }

  async createSandbox(body: Record<string, unknown>, idempotencyKey: string): Promise<Sandbox> {
    const response = await this.request("/sandboxes", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Idempotency-Key": idempotencyKey },
      body: JSON.stringify(body),
    });
    return (await response.json()) as Sandbox;
  }

  async uploadFile(sandboxId: string, path: string, content: string): Promise<void> {
    await this.request(`/sandboxes/${sandboxId}/files/content?path=${encodeURIComponent(path)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/octet-stream", "Content-Length": String(Buffer.byteLength(content)) },
      body: content,
    });
  }

  async exec(
    sandboxId: string,
    command: string,
    options?: { timeoutSeconds?: number; env?: Record<string, string>; cwd?: string },
  ): Promise<ExecResult> {
    const response = await this.request(`/sandboxes/${sandboxId}/exec`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        command,
        timeout_seconds: options?.timeoutSeconds ?? 60,
        env: options?.env,
        cwd: options?.cwd,
      }),
    });
    const body = (await response.json()) as Partial<ExecResult>;
    return {
      exit_code: body.exit_code ?? null,
      stdout: body.stdout ?? "",
      stderr: body.stderr ?? "",
    };
  }

  async destroySandbox(sandboxId: string): Promise<void> {
    await this.request(`/sandboxes/${sandboxId}`, { method: "DELETE" });
  }

  async getSandbox(sandboxId: string): Promise<Sandbox> {
    const response = await this.request(`/sandboxes/${sandboxId}`, { method: "GET" });
    return (await response.json()) as Sandbox;
  }

  /**
   * Create can answer before the provider finishes booting; file and
   * exec calls on a still-starting sandbox are refused. Poll until the
   * sandbox reports running (or a terminal state) before using it.
   */
  async waitForRunning(sandboxId: string, timeoutMs = 120_000): Promise<Sandbox> {
    const deadline = Date.now() + timeoutMs;
    let last: Sandbox | undefined;
    while (Date.now() < deadline) {
      last = await this.getSandbox(sandboxId);
      if (last.status === "running") return last;
      if (["destroyed", "expired", "failed", "error"].includes(last.status)) {
        throw new Error(
          `Sandbox ${sandboxId} reached status "${last.status}" before running; the dynamic scan cannot proceed.`,
        );
      }
      await new Promise((resolve) => setTimeout(resolve, 2_000));
    }
    throw new Error(
      `Sandbox ${sandboxId} did not reach running within ${Math.round(timeoutMs / 1000)}s ` +
        `(last status: ${last?.status ?? "unknown"}).`,
    );
  }

  /** Activity log lines for one sandbox: create/exec/destroy evidence. */
  async listActivity(sandboxId: string): Promise<string[]> {
    const response = await this.request(
      `/activity?sandbox_id=${encodeURIComponent(sandboxId)}&order=asc&limit=100`,
      { method: "GET" },
    );
    const body = (await response.json()) as {
      data?: { action: string; outcome: string; at: string; provider?: string | null }[];
    };
    return (body.data ?? []).map(
      (entry) =>
        `${entry.at} ${entry.action} ${entry.outcome}${entry.provider ? ` (${entry.provider})` : ""}`,
    );
  }
}
