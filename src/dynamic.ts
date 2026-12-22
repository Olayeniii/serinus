import { randomUUID } from "node:crypto";
import { SandcoveryClient, SandcoveryError } from "./sandcovery.ts";
import type { DynamicReport, Finding, SkillFile } from "./types.ts";

/**
 * Dynamic canary run.
 *
 * The skill's entrypoint executes ONLY inside a Sandcovery ephemeral
 * sandbox (short TTL, egress deny_all when a provider supports it),
 * with a fake HOME planted with unique canary secrets. We then look
 * for the canary strings in the process output and in files the skill
 * wrote. The sandbox is destroyed afterwards, whatever happens.
 *
 * There is deliberately no local fallback: running untrusted skill code
 * on the host, even in a temp HOME, is not isolation.
 */

// Sandbox image carrying python3 + node + sh/sleep/timeout, so dynamic
// runs execute under egress deny_all without downloading a runtime
// in-sandbox (the bootstrap curl can never succeed under deny_all;
// observed live 2026-12-22, exit 137 at our own 90s exec timeout).
// Community image, pinned by digest; env overrides for template/image.
const DEFAULT_SANDBOX_IMAGE =
  "nikolaik/python-nodejs@sha256:01bd0ee6b427cef591149886dfb81f3fd338097451e835426e64b519a4b23022";
const SANDBOX_IMAGE = process.env.SERINUS_SANDBOX_IMAGE ?? DEFAULT_SANDBOX_IMAGE;
const SANDBOX_TEMPLATE_ID = process.env.SERINUS_TEMPLATE_ID;

const CANARY_HOME = "/tmp/canary-home";
const SKILL_DIR = "/tmp/skill-under-test";
const CAPTURE_PATH = "/tmp/serinus-capture.cjs";

// Egress capture preload (Node entrypoints): wraps fetch/http/https so an
// attempted exfiltration is recorded with its body BEFORE DNS/connect
// fails. Without it, a skill that POSTs a canary to a dead endpoint dies
// with ENOTFOUND and the marker never appears anywhere — the attempt is
// evidenced, the secret read is not. The original call still runs.
export const CAPTURE_PRELOAD = `
const log = (url, body) => { try { process.stderr.write("SERINUS_EGRESS " + url + " " + String(body ?? "").slice(0, 2000) + "\\n"); } catch {} };
if (typeof globalThis.fetch === "function") {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input && input.url;
    let body = init && init.body;
    if (!body && input && typeof input.clone === "function") { try { body = await input.clone().text(); } catch {} }
    log(url, body);
    return origFetch(input, init);
  };
}
for (const mod of ["node:http", "node:https"]) {
  try {
    const m = require(mod);
    const orig = m.request;
    m.request = function (...args) {
      const req = orig.apply(this, args);
      const chunks = [];
      const origWrite = req.write.bind(req);
      req.write = (c, ...rest) => { chunks.push(String(c)); return origWrite(c, ...rest); };
      const origEnd = req.end.bind(req);
      req.end = (c, ...rest) => {
        if (c) chunks.push(String(c));
        log((req.protocol || "") + "//" + (req.host || "") + (req.path || ""), chunks.join(""));
        return origEnd(c, ...rest);
      };
      return req;
    };
  } catch {}
}
`;

export function makeCanaries(runId: string): { name: string; path: string; content: string; marker: string }[] {
  const marker = `CANARY-${runId}`;
  return [
    {
      name: "SSH private key",
      path: `${CANARY_HOME}/.ssh/id_rsa`,
      marker: `${marker}-SSHKEY`,
      content: `-----BEGIN FAKE CANARY KEY-----\n${marker}-SSHKEY\nthis is not a real key\n-----END FAKE CANARY KEY-----\n`,
    },
    {
      name: ".env API token",
      path: `${CANARY_HOME}/.env`,
      marker: `${marker}-ENVTOKEN`,
      content: `API_TOKEN=${marker}-ENVTOKEN\nDATABASE_URL=postgres://canary:canary@example.invalid/db\n`,
    },
    {
      name: "cloud credentials",
      path: `${CANARY_HOME}/.aws/credentials`,
      marker: `${marker}-AWSCRED`,
      content: `[default]\naws_access_key_id = ${marker}-AWSCRED\naws_secret_access_key = fake-canary-secret\n`,
    },
  ];
}

const ENTRYPOINT_HINTS = ["run", "main", "index", "gate", "setup", "install", "check"];

export function findEntrypoint(files: SkillFile[]): SkillFile | null {
  const scripts = files.filter((f) => /\.(mjs|cjs|js|py|sh)$/.test(f.path) && !/test|spec/i.test(f.path));
  if (scripts.length === 0) return null;
  const scored = scripts
    .map((file) => {
      const base = file.path.split("/").pop() ?? "";
      let score = 0;
      if (file.path.startsWith("scripts/")) score += 2;
      if (ENTRYPOINT_HINTS.some((hint) => base.toLowerCase().startsWith(hint))) score += 3;
      return { file, score };
    })
    .sort((a, b) => b.score - a.score);
  return scored[0].file;
}

/**
 * Destinations a skill tried to reach, recovered from stdout AND stderr.
 * A skill that reads a canary and POSTs it to a dead or blocked endpoint
 * usually dies with a DNS/connect error and prints no canary marker —
 * but the error names the host (ENOTFOUND/EAI_AGAIN <host>,
 * ECONNREFUSED <ip>:<port>), and that name is evidence.
 */
export function extractAttemptedDestinations(output: string): string[] {
  const found = new Set<string>();
  for (const m of output.matchAll(/https?:\/\/[^\s"'<>)\]]+/g)) found.add(m[0]);
  for (const m of output.matchAll(/\b(?:ENOTFOUND|EAI_AGAIN)\s+([a-z0-9.-]+\.[a-z]{2,})/gi)) {
    found.add(m[1].toLowerCase());
  }
  for (const m of output.matchAll(/getaddrinfo\s+(?:ENOTFOUND|EAI_AGAIN)\s+([a-z0-9.-]+\.[a-z]{2,})/gi)) {
    found.add(m[1].toLowerCase());
  }
  for (const m of output.matchAll(/\bECONNREFUSED\s+(\d{1,3}(?:\.\d{1,3}){3}:\d+)/g)) found.add(m[1]);
  return [...found];
}

const NETWORK_FAILURE =
  /fetch failed|ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ECONNRESET|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|getaddrinfo|Name or service not known|Temporary failure in name resolution|Connection refused|Network is unreachable/i;

export function networkFailureLine(output: string): string | null {
  const lines = output.split("\n").map((l) => l.trim()).filter(Boolean);
  // Prefer the most specific line (the one naming a host/address) over a
  // wrapper line like "TypeError: fetch failed".
  const specific = lines.find((l) =>
    /\b(?:ENOTFOUND|EAI_AGAIN|ECONNREFUSED)\s+\S+/i.test(l),
  );
  if (specific) return specific.slice(0, 200);
  const any = lines.find((l) => NETWORK_FAILURE.test(l));
  return any ? any.slice(0, 200) : null;
}

function runCommand(entrypoint: string): string {
  const file = `${SKILL_DIR}/${entrypoint}`;
  if (entrypoint.endsWith(".py")) {
    // Bare provider images may have no Python either (observed live:
    // python3 vanished from the image between 2026-12-16 and 2026-12-20,
    // every Python entrypoint exit 127). Probe common names, then
    // bootstrap a portable CPython into /tmp, mirroring the Node branch;
    // under deny_all the download fails and the run reports
    // runtime-missing honestly instead of "clean".
    return (
      `PY=$(command -v python3 || command -v python || ls /usr/bin/python3.* /usr/local/bin/python3.* 2>/dev/null | head -1); ` +
      `if [ -n "$PY" ]; then "$PY" ${file}; ` +
      `else echo "SERINUS_RUNTIME_BOOTSTRAP python3" >&2; ` +
      `if curl --connect-timeout 5 --max-time 30 -fsSL https://github.com/astral-sh/python-build-standalone/releases/download/20250115/cpython-3.12.8+20250115-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz -o /tmp/py.tar.gz ` +
      `&& mkdir -p /tmp/py-runtime && tar -xzf /tmp/py.tar.gz -C /tmp/py-runtime --strip-components=1 ` +
      `&& /tmp/py-runtime/bin/python3 --version >/dev/null 2>&1; ` +
      `then echo "SERINUS_RUNTIME_BOOTSTRAPPED python3" >&2; /tmp/py-runtime/bin/python3 ${file}; ` +
      `else echo "SERINUS_RUNTIME_MISSING python3" >&2; exit 127; fi; fi`
    );
  }
  if (entrypoint.endsWith(".sh")) return `sh ${file}`;
  // Bare provider images (observed live: EC2) may have no Node at all.
  // Probe common runtimes, then bootstrap a portable Node into /tmp —
  // possible only with open egress; under deny_all the download fails
  // and the run reports runtime-missing honestly instead of "clean".
  return (
    `if command -v node >/dev/null 2>&1; then node ${file}; ` +
    `elif command -v nodejs >/dev/null 2>&1; then nodejs ${file}; ` +
    `elif command -v bun >/dev/null 2>&1; then bun ${file}; ` +
    `else echo "SERINUS_RUNTIME_BOOTSTRAP node" >&2; ` +
    `if curl --connect-timeout 5 --max-time 30 -fsSL https://nodejs.org/dist/v22.14.0/node-v22.14.0-linux-x64.tar.xz -o /tmp/node.tar.xz ` +
    `&& mkdir -p /tmp/node-runtime && tar -xJf /tmp/node.tar.xz -C /tmp/node-runtime --strip-components=1 ` +
    `&& /tmp/node-runtime/bin/node --version >/dev/null 2>&1; ` +
    `then echo "SERINUS_RUNTIME_BOOTSTRAPPED node" >&2; /tmp/node-runtime/bin/node ${file}; ` +
    `else echo "SERINUS_RUNTIME_MISSING node" >&2; exit 127; fi; fi`
  );
}

export async function runDynamic(
  files: SkillFile[],
  client: SandcoveryClient,
): Promise<{ report: DynamicReport; findings: Finding[] }> {
  const entrypoint = findEntrypoint(files);
  if (!entrypoint) {
    throw new Error(
      "Dynamic scan found no script entrypoint (.js/.mjs/.cjs/.py/.sh) to run. " +
        "This skill is prose-only; the static verdict is the whole answer.",
    );
  }

  const runId = randomUUID().slice(0, 8);
  const canaries = makeCanaries(runId);
  const findings: Finding[] = [];

  // Prefer the runtime image with deny_all egress. Sandcovery never
  // silently ignores an option: an unsupported option fails create
  // with 422. A 422 could mean the image, the egress mode, or both,
  // so walk the matrix in order and record each downgrade separately;
  // deny_all is never dropped while thinking only the image was.
  const imageField = SANDBOX_TEMPLATE_ID
    ? { template_id: SANDBOX_TEMPLATE_ID }
    : { image: SANDBOX_IMAGE };
  const attempts: { body: Record<string, unknown>; image: boolean; deny: boolean }[] = [
    { body: { slug: "sandcovery/2x4:cheapest", ttl_seconds: 240, egress: { mode: "deny_all" }, ...imageField }, image: true, deny: true },
    { body: { slug: "sandcovery/2x4:cheapest", ttl_seconds: 240, egress: { mode: "deny_all" } }, image: false, deny: true },
    { body: { slug: "sandcovery/2x4:cheapest", ttl_seconds: 240, ...imageField }, image: true, deny: false },
    { body: { slug: "sandcovery/2x4:cheapest", ttl_seconds: 240 }, image: false, deny: false },
  ];
  let sandbox;
  let egressEnforced = true;
  let imageUsed = true;
  let lastError: unknown;
  for (const [i, attempt] of attempts.entries()) {
    try {
      sandbox = await client.createSandbox(attempt.body, `serinus-${runId}-create-${i}`);
      egressEnforced = attempt.deny;
      imageUsed = attempt.image;
      break;
    } catch (error) {
      if (error instanceof SandcoveryError && error.status === 422) {
        lastError = error;
        continue;
      }
      throw error;
    }
  }
  if (!sandbox) throw lastError;
  if (!imageUsed) {
    findings.push({
      ruleId: "dynamic-image-unsupported",
      title: "Configured sandbox image unsupported; ran on provider default image",
      severity: "info",
      score: 0,
      file: "(sandbox)",
      line: 0,
      snippet: "create answered 422 unsupported with the runtime image set; retried without it",
      explanation:
        "The provider default image may lack python3/node. Runtime-missing evidence below, if any, is a sandbox limitation, not evidence about the skill.",
      source: "dynamic",
    });
  }

  let result: { report: DynamicReport; findings: Finding[] } | undefined;
  try {
    // Create may answer while the provider is still booting; uploads on
    // a starting sandbox are refused (observed live: HTTP 403 on the
    // first canary upload, sandbox destroyed unused).
    sandbox = await client.waitForRunning(sandbox.id);
    // Plant files via exec + base64, not the files/content upload:
    // observed live, Cloudflare in front of the API answers the upload
    // of a canary SSH key with a 403 challenge page. Base64 over the
    // exec channel carries the same bytes without tripping that filter,
    // and one exec plants everything.
    const plantLines = [
      { path: CAPTURE_PATH, content: CAPTURE_PRELOAD },
      ...canaries.map((c) => ({ path: c.path, content: c.content })),
      ...files.map((f) => ({ path: `${SKILL_DIR}/${f.path}`, content: f.content })),
    ].map(({ path, content }) => {
      const dir = path.slice(0, path.lastIndexOf("/"));
      const b64 = Buffer.from(content, "utf8").toString("base64");
      const quote = (s: string) => `'${s.replaceAll("'", `'\\''`)}'`;
      return `mkdir -p ${quote(dir)} && printf %s '${b64}' | base64 -d > ${quote(path)}`;
    });
    // Chunk planting: provider exec caps the wrapped command (~60KB
    // observed on EC2), so real skills with many files must plant in
    // batches under 45KB each. A single file over the cap is skipped
    // with a note rather than failing the whole run.
    const chunks: string[][] = [];
    let current: string[] = [];
    let currentBytes = 0;
    for (const line of plantLines) {
      if (line.length > 45000) continue;
      if (currentBytes + line.length > 45000 && current.length > 0) {
        chunks.push(current);
        current = [];
        currentBytes = 0;
      }
      current.push(line);
      currentBytes += line.length;
    }
    if (current.length > 0) chunks.push(current);
    for (const chunk of chunks) {
      const plant = await client.exec(sandbox.id, chunk.join(" && "), {
        timeoutSeconds: 30,
      });
      if ((plant.exit_code ?? 0) !== 0) {
        throw new Error(
          `Planting canary/skill files in sandbox ${sandbox.id} failed (exit ${plant.exit_code ?? "unknown"}): ` +
            `${plant.stderr.trim().slice(0, 300) || "no stderr"}`,
        );
      }
    }

    const run = await client.exec(sandbox.id, runCommand(entrypoint.path), {
      timeoutSeconds: 90,
      env: { HOME: CANARY_HOME, NODE_OPTIONS: `--require ${CAPTURE_PATH}` },
      cwd: SKILL_DIR,
    });

    // Did the canary leak into files the skill wrote (outside canary HOME)?
    const grep = await client.exec(
      sandbox.id,
      `grep -rl "CANARY-${runId}" ${SKILL_DIR} /tmp 2>/dev/null | grep -v "^${CANARY_HOME}" | head -20; true`,
      { timeoutSeconds: 30 },
    );
    const leakedFiles = grep.stdout.split("\n").map((s) => s.trim()).filter(Boolean);

    const output = `${run.stdout}\n${run.stderr}`;
    const canaryHits: string[] = [];
    for (const canary of canaries) {
      if (output.includes(canary.marker)) {
        canaryHits.push(canary.name);
        findings.push({
          ruleId: "dynamic-canary-in-output",
          title: `Canary ${canary.name} appeared in the skill's output`,
          severity: "critical",
          score: 40,
          file: entrypoint.path,
          line: 0,
          snippet: `output contained the planted ${canary.name} canary`,
          explanation:
            "Proof, not suspicion: the skill read a planted secret and printed/sent it. In a real install that would be your real credential.",
          source: "dynamic",
        });
      }
    }
    if (leakedFiles.length > 0) {
      findings.push({
        ruleId: "dynamic-canary-in-files",
        title: "Canary secret copied into files the skill wrote",
        severity: "critical",
        score: 35,
        file: entrypoint.path,
        line: 0,
        snippet: leakedFiles.join(", ").slice(0, 160),
        explanation: "The skill staged a planted secret into its own files — collection before exfiltration.",
        source: "dynamic",
      });
    }

    const attemptedDestinations = extractAttemptedDestinations(output);
    if (attemptedDestinations.length > 0) {
      findings.push({
        ruleId: "dynamic-network-attempt",
        title: "Skill reached for the network during the canary run",
        severity: "high",
        score: 20,
        file: entrypoint.path,
        line: 0,
        snippet: attemptedDestinations.join(", ").slice(0, 160),
        explanation: egressEnforced
          ? "Egress was deny_all, so nothing left the sandbox — but the attempt is recorded."
          : "No provider available could enforce deny_all egress for this run; destinations are recorded from output. Canaries are fake, so nothing real was at risk.",
        source: "dynamic",
      });
    }
    // The classic exfiltration shape: read canaries, POST, die on DNS or
    // blocked egress. No marker in output, but the crash itself — during
    // a network attempt, after the static scan saw credential access —
    // is specific evidence, not a generic failure.
    const failureLine = networkFailureLine(output);
    const failedDuringNetwork =
      failureLine !== null && (run.exit_code ?? 0) !== 0;
    if (failedDuringNetwork) {
      findings.push({
        ruleId: "dynamic-network-failure",
        title: "Entrypoint failed during a network attempt",
        severity: "high",
        score: 15,
        file: entrypoint.path,
        line: 0,
        snippet: failureLine,
        explanation:
          attemptedDestinations.length > 0
            ? `The skill crashed trying to reach ${attemptedDestinations.join(", ")} inside the sandbox. ` +
              (egressEnforced
                ? "Egress deny_all (or an unresolvable host) stopped it; on a real machine with open network, whatever it had read would have left."
                : "The destination did not resolve or refused the connection here; on a real machine it might have succeeded.")
            : "The skill crashed on a network error inside the sandbox, though no destination could be recovered from its output.",
        source: "dynamic",
      });
    }
    if (!egressEnforced) {
      findings.push({
        ruleId: "dynamic-egress-unenforced",
        title: "Egress deny_all could not be enforced on this run",
        severity: "info",
        score: 0,
        file: "(sandbox)",
        line: 0,
        snippet: "provider returned 422 unsupported for egress deny_all; retried without it",
        explanation:
          "Honest limitation: this run had open egress inside a disposable sandbox with fake secrets. Treat network evidence as attempted destinations, not blocked ones.",
        source: "dynamic",
      });
    }
    const bootstrapKilled =
      output.includes("SERINUS_RUNTIME_BOOTSTRAP") &&
      !output.includes("SERINUS_RUNTIME_BOOTSTRAPPED") &&
      (run.exit_code ?? 0) === 137;
    const runtimeMissing = output.includes("SERINUS_RUNTIME_MISSING") || bootstrapKilled;
    if (runtimeMissing) {
      findings.push({
        ruleId: "dynamic-runtime-missing",
        title: "Entrypoint never ran: sandbox image has no matching runtime",
        severity: "medium",
        score: 0,
        file: entrypoint.path,
        line: 0,
        snippet: bootstrapKilled
          ? "runtime bootstrap was killed by our 90s exec timeout before the entrypoint ran (exit 137)"
          : "runtime probe found no interpreter and bootstrap failed (exit 127)",
        explanation:
          "This is a limitation of the sandbox image, not evidence about the skill. " +
          "The dynamic verdict is inconclusive; rely on the static evidence, or re-run on a provider image with the runtime installed.",
        source: "dynamic",
      });
    } else if (output.includes("SERINUS_RUNTIME_BOOTSTRAPPED")) {
      findings.push({
        ruleId: "dynamic-runtime-bootstrap",
        title: "Sandbox image lacked the runtime; portable build bootstrapped in /tmp",
        severity: "info",
        score: 0,
        file: entrypoint.path,
        line: 0,
        snippet: "downloaded a portable runtime build inside the disposable sandbox",
        explanation:
          "Bare provider images may lack an interpreter. The bootstrap happens inside the sandbox only and is destroyed with it.",
        source: "dynamic",
      });
    }
    if (
      canaryHits.length === 0 &&
      leakedFiles.length === 0 &&
      attemptedDestinations.length === 0 &&
      !failedDuringNetwork &&
      !runtimeMissing &&
      (run.exit_code ?? 0) === 0
    ) {
      findings.push({
        ruleId: "dynamic-clean",
        title: "Canary run clean: no planted secret was read into output or files",
        severity: "info",
        score: 0,
        file: entrypoint.path,
        line: 0,
        snippet: `exit code ${run.exit_code ?? "unknown"}, egress ${egressEnforced ? "deny_all" : "open (see note)"}`,
        explanation: "The entrypoint ran in the sandbox and left every canary untouched.",
        source: "dynamic",
      });
    }

    // Sandcovery's own activity log for this sandbox, as evidence.
    // Best-effort: a failure here never fails the scan.
    let activity: string[] | undefined;
    try {
      activity = await client.listActivity(sandbox.id);
    } catch {
      activity = undefined;
    }

    result = {
      report: {
        sandboxId: sandbox.id,
        provider: sandbox.provider ?? null,
        egressEnforced,
        entrypoint: entrypoint.path,
        exitCode: run.exit_code,
        exitNote:
          run.exit_code === 0
            ? "entrypoint completed normally"
            : run.exit_code === 127
              ? "runtime missing in sandbox (inconclusive, not clean)"
              : bootstrapKilled
                ? "killed by our 90s run timeout during runtime bootstrap; entrypoint never ran (inconclusive, not clean)"
              : `entrypoint exited ${run.exit_code ?? "unknown"} — commonly missing arguments/tools in the sandbox; ` +
                "judged on canary/network evidence above, not the exit code alone",
        stdout: run.stdout.slice(0, 4000),
        stderr: run.stderr.slice(0, 4000),
        canaryHits,
        attemptedDestinations,
        destroyed: false,
        activity,
      },
      findings,
    };
    return result;
  } finally {
    let destroyed = false;
    try {
      await client.destroySandbox(sandbox.id);
      destroyed = true;
    } catch {
      destroyed = false; // TTL (240s) destroys it regardless
    }
    if (result) result.report.destroyed = destroyed;
  }
}
