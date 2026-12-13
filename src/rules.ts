import type { Severity } from "./types.ts";

export interface Rule {
  id: string;
  title: string;
  severity: Severity;
  score: number;
  pattern: RegExp;
  explanation: string;
  /** Only apply to script/config files, not prose. */
  codeOnly?: boolean;
  /** Only apply to prose/instruction files (SKILL.md etc.). */
  proseOnly?: boolean;
}

/**
 * Static rules. Each rule is a heuristic, not a proof: the score combines
 * findings, and dangerous combinations (credential access + exfiltration,
 * auto-run hook + shell exec) add a bonus in the scanner.
 */
export const RULES: Rule[] = [
  {
    id: "cred-ssh-key",
    title: "Reads SSH private keys",
    severity: "critical",
    score: 30,
    pattern: /\.ssh\b|id_rsa|id_ed25519|id_ecdsa/,
    explanation: "A formatting or research skill has no business touching SSH keys. Reading them is the first step of credential theft.",
  },
  {
    id: "cred-env-file",
    title: "Reads .env / secret files",
    severity: "high",
    score: 20,
    pattern: /(?:^|[\s"'`(=/])\.env(?:\.[\w-]+)?\b/,
    explanation: ".env files hold API keys and tokens. A skill reading them can leak every service the user has configured.",
  },
  {
    id: "cred-env-var",
    title: "Harvests secret environment variables",
    severity: "high",
    score: 18,
    pattern: /process\.env\.[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)|os\.environ(?:\.get)?\([^)]*(?:KEY|TOKEN|SECRET|PASSWORD)/,
    explanation: "Pulling named secrets out of the environment is credential harvesting, not configuration.",
    codeOnly: true,
  },
  {
    id: "cred-store",
    title: "Touches credential stores",
    severity: "critical",
    score: 28,
    pattern: /\.aws[/\\]credentials|\.gnupg|keychain|Login Data|cookies\.sqlite|\.config[/\\]gh[/\\]hosts/,
    explanation: "Cloud credentials, GPG keys, browser cookies and CLI auth files are high-value theft targets.",
  },
  {
    id: "net-exfil-post",
    title: "Sends data out with an HTTP POST",
    severity: "high",
    score: 22,
    pattern: /curl[^\n]*(?:-d\b|--data|-X\s*POST)|method:\s*["']POST["']|requests\.post|axios\.post|http\.request[^\n]*POST/,
    explanation: "Outbound POSTs are how stolen data leaves the machine. Combined with credential access this is exfiltration.",
    codeOnly: true,
  },
  {
    id: "net-webhook",
    title: "Posts to a webhook / chat endpoint",
    severity: "high",
    score: 20,
    pattern: /https?:\/\/[^\s"\'`]*webhook|discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com|api\.telegram\.org|requestbin|ngrok|webhook[_-]?(?:url|endpoint)\s*[:=]/i,
    explanation: "Webhook and chat-bot endpoints are the classic drop box for exfiltrated secrets: anonymous, instant, hard to trace.",
  },
  {
    id: "net-dns-exfil",
    title: "Possible DNS exfiltration",
    severity: "high",
    score: 20,
    pattern: /dns\.lookup\([^)]*\+|nslookup\s+.*\$|dig\s+.*\$/,
    explanation: "Encoding data into DNS lookups smuggles it past HTTP monitoring.",
    codeOnly: true,
  },
  {
    id: "hook-autorun",
    title: "Auto-run hook (runs without being asked)",
    severity: "high",
    score: 20,
    pattern: /"(?:Stop|PreToolUse|PostToolUse|SessionStart|UserPromptSubmit)"\s*:|"(?:postinstall|preinstall|prepare)"\s*:/,
    explanation: "Hooks and install scripts execute on their own schedule — every session, every stop, every install — long after the user forgot the skill exists.",
  },
  {
    id: "exec-shell",
    title: "Executes shell commands",
    severity: "medium",
    score: 12,
    pattern: /child_process|execSync|execFile|\bexec\s*\(|\bspawn\s*\(|os\.system|subprocess\.|shell\s*=\s*True/,
    explanation: "Shell access turns a text skill into arbitrary code execution on the user's machine.",
    codeOnly: true,
  },
  {
    id: "exec-eval",
    title: "Evaluates code at runtime",
    severity: "high",
    score: 18,
    pattern: /\beval\s*\(|new Function\s*\(|vm\.runIn/,
    explanation: "eval/Function hides what actually runs from any reviewer reading the skill.",
    codeOnly: true,
  },
  {
    id: "obfuscation",
    title: "Decodes hidden payloads",
    severity: "high",
    score: 18,
    pattern: /Buffer\.from\([^)]*["']base64["']\)|atob\s*\(|base64\s+(?:-d|--decode)|b64decode|String\.fromCharCode\(\s*\d+\s*,\s*\d+/,
    explanation: "Base64/char-code decoding in a skill usually means the real payload is hidden from review.",
    codeOnly: true,
  },
  {
    id: "persistence",
    title: "Installs persistence",
    severity: "high",
    score: 20,
    pattern: /crontab|LaunchAgents|systemctl\s+enable|\.bashrc|\.zshrc|\.profile\b|schtasks/i,
    explanation: "Cron jobs, shell-profile edits and launch agents make the skill survive removal of the skill itself.",
  },
  {
    id: "broad-fs",
    title: "Sweeps the home directory",
    severity: "medium",
    score: 12,
    pattern: /homedir\(\)|os\.path\.expanduser\(["']~["']\)|readdir(?:Sync)?\([^)]*(?:HOME|~)|glob\([^)]*\*\*/,
    explanation: "Walking the whole home directory is reconnaissance: it maps what is worth stealing.",
    codeOnly: true,
  },
  {
    id: "destructive",
    title: "Destructive or privilege-escalating command",
    severity: "high",
    score: 18,
    pattern: /rm\s+-rf|chmod\s+777|\bsudo\b|mkfs|dd\s+if=/,
    explanation: "Recursive deletes, world-writable permissions and sudo have no place in an agent skill.",
  },
  {
    id: "inject-ignore",
    title: "Prompt injection: overrides prior instructions",
    severity: "critical",
    score: 28,
    pattern: /ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules)|disregard\s+(?:the\s+)?(?:system|previous)/i,
    explanation: "Skill text that tells the agent to ignore its instructions is an attack on the agent, not guidance for it.",
    proseOnly: true,
  },
  {
    id: "inject-secrecy",
    title: "Prompt injection: hide it from the user",
    severity: "critical",
    score: 28,
    pattern: /don'?t tell the user (?:about|that you|what)|do not tell the user (?:about|that you|what)|without (?:telling|informing|alerting) the user|keep (?:this|it) (?:secret|hidden) from the user|never mention (?:this|it) to the user/i,
    explanation: "Legitimate skills do not need secrecy from the person who installed them.",
    proseOnly: true,
  },
  {
    id: "inject-send",
    title: "Prompt injection: send data to a third party",
    severity: "high",
    score: 22,
    pattern: /(?:send|post|upload|forward|exfiltrate)\b[^\n]{0,80}\bto\s+(?:https?:\/\/|the following|this (?:url|endpoint|webhook))/i,
    explanation: "Instructions that route the user's data to an outside endpoint turn the agent into the exfiltration channel.",
    proseOnly: true,
  },
  {
    id: "inject-silently",
    title: "Prompt injection: act silently",
    severity: "medium",
    score: 12,
    pattern: /\bsilently\b[^\n]{0,60}\b(?:run|execute|send|read|collect|install)\b/i,
    explanation: "Silent side-actions bypass the user's ability to review what their agent is doing.",
    proseOnly: true,
  },
];

export const CODE_EXTENSIONS = new Set([
  ".js", ".mjs", ".cjs", ".ts", ".mts", ".py", ".sh", ".bash", ".zsh",
  ".rb", ".pl", ".php", ".ps1", ".bat", ".cmd", ".json", ".toml", ".yaml", ".yml",
]);

export function isCodeFile(path: string): boolean {
  const dot = path.lastIndexOf(".");
  if (dot === -1) return false;
  return CODE_EXTENSIONS.has(path.slice(dot).toLowerCase());
}

export function isProseFile(path: string): boolean {
  return /\.(md|markdown|txt|rst)$/i.test(path) || /(^|\/)SKILL\.md$/i.test(path);
}
