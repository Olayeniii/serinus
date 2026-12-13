export interface SkillFile {
  path: string;
  content: string;
}

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Verdict = "SAFE" | "SUSPICIOUS" | "MALICIOUS";

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  score: number;
  file: string;
  line: number;
  snippet: string;
  explanation: string;
  source: "static" | "dynamic";
}

export interface ScanReport {
  verdict: Verdict;
  score: number;
  filesScanned: number;
  findings: Finding[];
  summary: string;
  dynamic?: DynamicReport;
  dynamicError?: string;
}

export interface DynamicReport {
  sandboxId: string;
  provider: string | null;
  egressEnforced: boolean;
  entrypoint: string;
  exitCode: number | null;
  exitNote?: string;
  stdout: string;
  stderr: string;
  canaryHits: string[];
  attemptedDestinations: string[];
  destroyed: boolean;
  /** Sandcovery activity-log lines for this sandbox (create/exec/destroy). */
  activity?: string[];
}
