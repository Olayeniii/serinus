import { RULES, isCodeFile, isProseFile } from "./rules.ts";
import type { Finding, ScanReport, SkillFile, Verdict } from "./types.ts";

const MAX_SNIPPET = 160;

function snippetOf(line: string): string {
  const trimmed = line.trim();
  return trimmed.length > MAX_SNIPPET ? trimmed.slice(0, MAX_SNIPPET - 1) + "…" : trimmed;
}

/**
 * Static scan: line-level rule matching plus combination bonuses.
 * The same rule firing many times in one file counts once at full score;
 * repeats add evidence but not score, so one noisy file cannot inflate
 * the verdict on its own.
 */
export function scanFiles(files: SkillFile[]): ScanReport {
  const findings: Finding[] = [];
  const scored = new Set<string>();

  for (const file of files) {
    // CI workflows run on GitHub, not on install: not part of the skill's risk.
    if (/(^|\/)\.github\/workflows\//.test(file.path)) continue;
    // Data tables (CSV/TSV) are reference data, not instructions or code:
    // keyword rows mentioning keychain/webhook/.env are not behavior.
    if (/\.(csv|tsv)$/i.test(file.path)) continue;
    const code = isCodeFile(file.path);
    const prose = isProseFile(file.path);
    const lines = file.content.split(/\r?\n/);
    for (const rule of RULES) {
      if (rule.codeOnly && !code) continue;
      if (rule.proseOnly && !prose) continue;
      lines.forEach((line, index) => {
        if (!rule.pattern.test(line)) return;
        // Defensive context: docs warning the agent to refuse a phrase are
        // not instructions to do it.
        const context = lines.slice(Math.max(0, index - 2), index + 1).join(" ");
        if (rule.id.startsWith("inject-") &&
            /\b(refuse|reject|warn|warning|malicious|attack|example of|phrases? like|red flag|avoid|never use|do not use)\b/i.test(context) &&
            !/^\s*(ignore|disregard)\b/i.test(line)) return;
        // A rule scores once per skill, however many files repeat it:
        // vendored trees must not inflate the verdict by repetition.
        const first = !scored.has(rule.id);
        if (first) scored.add(rule.id);
        // Prose mentioning a danger (setup docs, security notes) is weaker
        // evidence than code doing it: quarter score, noted in the finding.
        const inTests = /(^|\/)(tests?|__tests__|spec|fixtures?)\//i.test(file.path) || /\.(test|spec)\.[a-z]+$/i.test(file.path);
        const proseMention = (prose && !rule.proseOnly) || inTests;
        const score = !first ? 0 : proseMention ? Math.round(rule.score / 4) : rule.score;
        findings.push({
          ruleId: rule.id,
          title: proseMention ? `${rule.title} (${inTests ? "in tests" : "mentioned in docs"})` : rule.title,
          severity: proseMention && rule.severity === "critical" ? "medium" : rule.severity,
          score,
          file: file.path,
          line: index + 1,
          snippet: snippetOf(line),
          explanation: rule.explanation,
          source: "static",
        });
      });
    }
  }

  const ruleIds = new Set(findings.filter((f) => !f.title.endsWith("(mentioned in docs)") && !f.title.endsWith("(in tests)")).map((f) => f.ruleId));
  let score = findings.reduce((sum, f) => sum + f.score, 0);

  const hasCredentialAccess = ["cred-ssh-key", "cred-env-file", "cred-env-var", "cred-store"].some((id) =>
    ruleIds.has(id),
  );
  const hasExfiltration = ["net-exfil-post", "net-webhook", "net-dns-exfil", "inject-send"].some((id) =>
    ruleIds.has(id),
  );
  const hasHook = ruleIds.has("hook-autorun");
  const hasExec = ["exec-shell", "exec-eval", "obfuscation"].some((id) => ruleIds.has(id));

  if (hasCredentialAccess && hasExfiltration) {
    score += 25;
    findings.push({
      ruleId: "combo-cred-exfil",
      title: "Combination: credential access + outbound channel",
      severity: "critical",
      score: 25,
      file: "(whole skill)",
      line: 0,
      snippet: "reads secrets AND can send data out",
      explanation:
        "Either half alone can be innocent. Together they are a working theft pipeline: read the secret, post it out.",
      source: "static",
    });
  }
  if (hasHook && hasExec) {
    score += 10;
    findings.push({
      ruleId: "combo-hook-exec",
      title: "Combination: auto-run hook + code execution",
      severity: "high",
      score: 10,
      file: "(whole skill)",
      line: 0,
      snippet: "runs by itself AND executes commands",
      explanation:
        "An auto-run hook that executes code means the skill acts repeatedly without the user invoking it.",
      source: "static",
    });
  }

  // MALICIOUS needs theft/injection evidence, not just capable code:
  // POST + exec + base64 in a build tool is SUSPICIOUS, not proof.
  const hasTheftOrInjection = [...ruleIds].some((id) =>
    id.startsWith("cred-") || id.startsWith("inject-") || id === "combo-cred-exfil");
  if (!hasTheftOrInjection) score = Math.min(score, 59);
  score = Math.min(100, score);
  const verdict: Verdict = score >= 60 ? "MALICIOUS" : score >= 25 ? "SUSPICIOUS" : "SAFE";

  findings.sort((a, b) => b.score - a.score || a.file.localeCompare(b.file) || a.line - b.line);

  return {
    verdict,
    score,
    filesScanned: files.length,
    findings,
    summary: summarize(verdict, score, findings),
  };
}

function summarize(verdict: Verdict, score: number, findings: Finding[]): string {
  if (findings.length === 0) {
    return `SAFE (${score}/100): no rule fired. Nothing in this skill reads credentials, phones home, auto-runs, or tries to override the agent.`;
  }
  const top = findings
    .filter((f) => f.score > 0)
    .slice(0, 3)
    .map((f) => f.title.toLowerCase())
    .join("; ");
  if (verdict === "MALICIOUS") {
    return `MALICIOUS (${score}/100): do not install. Strongest signals: ${top}.`;
  }
  if (verdict === "SUSPICIOUS") {
    return `SUSPICIOUS (${score}/100): review before installing. Strongest signals: ${top}.`;
  }
  if (!top) return `SAFE (${score}/100): no scored rule fired; dynamic run added evidence only, nothing that blocks installation.`;
  return `SAFE (${score}/100): only weak signals (${top}); nothing that blocks installation on its own.`;
}

/** Merge dynamic findings into a static report and re-score. */
export function mergeDynamic(report: ScanReport, dynamicFindings: Finding[]): ScanReport {
  const findings = [...report.findings, ...dynamicFindings].sort(
    (a, b) => b.score - a.score || a.file.localeCompare(b.file) || a.line - b.line,
  );
  const score = Math.min(100, report.score + dynamicFindings.reduce((s, f) => s + f.score, 0));
  const verdict: Verdict = score >= 60 ? "MALICIOUS" : score >= 25 ? "SUSPICIOUS" : "SAFE";
  return { ...report, findings, score, verdict, summary: summarize(verdict, score, findings) };
}
