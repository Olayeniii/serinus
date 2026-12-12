#!/usr/bin/env node
import { loadSkillPath } from "./load.ts";
import { scanFiles, mergeDynamic } from "./scanner.ts";
import { runDynamic } from "./dynamic.ts";
import { SandcoveryClient, MissingKeyError } from "./sandcovery.ts";
import type { ScanReport } from "./types.ts";

const USAGE = `SkillCanary — don't install that skill.

Usage:
  skillcanary scan <path> [--dynamic] [--json]

  scan <path>    Static-scan a skill directory (or single file).
  --dynamic      Also run the skill's entrypoint in a Sandcovery sandbox
                 planted with canary secrets. Needs SANDCOVERY_API_KEY.
  --json         Machine-readable report.

Exit codes: 0 SAFE, 1 SUSPICIOUS, 2 MALICIOUS, 3 usage/dynamic error.
Scanned code is never executed on this machine.`;

function printReport(report: ScanReport): void {
  console.log(`\n${report.verdict}  ${report.score}/100  (${report.filesScanned} files scanned)`);
  console.log(report.summary);
  if (report.findings.length > 0) {
    console.log("\nEvidence:");
    for (const finding of report.findings) {
      const where = finding.line > 0 ? `${finding.file}:${finding.line}` : finding.file;
      console.log(
        `  [${finding.severity.toUpperCase()}] ${finding.title} (+${finding.score}) — ${where}`,
      );
      console.log(`      ${finding.snippet}`);
      console.log(`      ${finding.explanation}`);
    }
  }
  if (report.dynamic) {
    const d = report.dynamic;
    console.log(
      `\nDynamic run: sandbox ${d.sandboxId} (${d.provider ?? "provider unknown"}), ` +
        `entrypoint ${d.entrypoint}, exit ${d.exitCode ?? "unknown"}, ` +
        `egress ${d.egressEnforced ? "deny_all enforced" : "NOT enforced (provider unsupported)"}, ` +
        `destroyed: ${d.destroyed ? "yes" : "by TTL"}.`,
    );
    if (d.canaryHits.length > 0) console.log(`  Canary hits: ${d.canaryHits.join(", ")}`);
    if (d.attemptedDestinations.length > 0) {
      console.log(`  Attempted destinations: ${d.attemptedDestinations.join(", ")}`);
    }
    if (d.activity && d.activity.length > 0) {
      console.log("  Sandcovery activity log:");
      for (const line of d.activity) console.log(`    ${line}`);
    }
  }
}

async function main(argv: string[]): Promise<number> {
  const [command, target, ...flags] = argv;
  if (command !== "scan" || !target) {
    console.error(USAGE);
    return 3;
  }
  const dynamic = flags.includes("--dynamic");
  const json = flags.includes("--json");

  let files;
  try {
    files = loadSkillPath(target);
  } catch (error) {
    console.error(`Cannot read ${target}: ${error instanceof Error ? error.message : String(error)}`);
    return 3;
  }
  if (files.length === 0) {
    console.error(`No readable text files under ${target}. Nothing to scan.`);
    return 3;
  }

  let report = scanFiles(files);
  let dynamicFailed = false;

  if (dynamic) {
    try {
      const client = SandcoveryClient.fromEnv();
      const { report: dynamicReport, findings } = await runDynamic(files, client);
      report = mergeDynamic(report, findings);
      report.dynamic = dynamicReport;
    } catch (error) {
      dynamicFailed = true;
      report.dynamicError =
        error instanceof MissingKeyError
          ? error.message
          : `Dynamic scan failed: ${error instanceof Error ? error.message : String(error)}`;
    }
  }

  if (json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printReport(report);
    if (report.dynamicError) console.error(`\n${report.dynamicError}`);
  }

  if (dynamicFailed) return 3;
  return report.verdict === "MALICIOUS" ? 2 : report.verdict === "SUSPICIOUS" ? 1 : 0;
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(3);
  },
);
