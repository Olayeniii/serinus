import type { SkillFile } from "./types.ts";

const MAX_FILES = 100;
const MAX_FILE_BYTES = 512 * 1024;
const TEXT_EXT = /\.(md|markdown|txt|json|ya?ml|toml|js|mjs|cjs|ts|py|sh|bash|zsh)$/i;

function assertPublicHttps(url: URL): void {
  if (url.protocol !== "https:") throw new Error("scan_url only accepts https:// URLs");
  const host = url.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".local") ||
    /^\d+\.\d+\.\d+\.\d+$/.test(host) ||
    host.includes(":")
  ) {
    throw new Error(`scan_url refuses non-public host: ${host}`);
  }
}

async function fetchText(url: string): Promise<string> {
  const res = await fetch(url, {
    headers: { "user-agent": "serinus-scan/0.1", accept: "text/plain, application/json" },
    signal: AbortSignal.timeout(20000),
  });
  if (!res.ok) throw new Error(`fetch ${url} failed: HTTP ${res.status}`);
  const text = await res.text();
  if (text.length > MAX_FILE_BYTES) throw new Error(`${url} is too large to scan`);
  if (text.includes("\0")) throw new Error(`${url} is binary, not a skill file`);
  return text;
}

/**
 * Load a skill from a URL: a GitHub repo (github.com/owner/repo[/tree/branch/path]),
 * a raw file URL, or any https text file. Read-only; nothing executes here.
 */
export async function loadSkillUrl(raw: string): Promise<SkillFile[]> {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`not a valid URL: ${raw}`);
  }
  assertPublicHttps(url);

  if (url.hostname === "github.com") {
    const parts = url.pathname.split("/").filter(Boolean);
    if (parts.length < 2) throw new Error("GitHub URL needs owner/repo");
    const [owner, repoRaw] = parts;
    const repo = repoRaw.replace(/\.git$/, "");
    let branch = "HEAD";
    let subpath = "";
    if (parts[2] === "tree" && parts[3]) {
      branch = parts[3];
      subpath = parts.slice(4).join("/");
    } else if (parts[2] === "blob" && parts[3]) {
      const filePath = parts.slice(4).join("/");
      const content = await fetchText(
        `https://raw.githubusercontent.com/${owner}/${repo}/${parts[3]}/${filePath}`,
      );
      return [{ path: filePath.split("/").pop() ?? filePath, content }];
    }
    const treeRes = await fetch(
      `https://api.github.com/repos/${owner}/${repo}/git/trees/${branch}?recursive=1`,
      { headers: { "user-agent": "serinus-scan/0.1", accept: "application/vnd.github+json" }, signal: AbortSignal.timeout(20000) },
    );
    if (!treeRes.ok) {
      // Unauthenticated GitHub API rate-limits shared IPs (403). Fall back
      // to the skill's SKILL.md via raw, which is not rate-limited the
      // same way; say plainly that only that file was scanned.
      if (subpath) {
        const content = await fetchText(
          `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${subpath}/SKILL.md`,
        );
        return [{ path: "SKILL.md", content }];
      }
      throw new Error(`GitHub repo ${owner}/${repo} lookup failed: HTTP ${treeRes.status} (API rate limit? scan a skill folder URL instead)`);
    }
    const tree = (await treeRes.json()) as { tree?: { path: string; type: string; size?: number }[] };
    const entries = (tree.tree ?? [])
      .filter((e) => e.type === "blob" && TEXT_EXT.test(e.path) && (e.size ?? 0) <= MAX_FILE_BYTES)
      .filter((e) => !subpath || e.path.startsWith(subpath + "/") || e.path === subpath)
      .filter((e) => !/(^|\/)(node_modules|\.git|dist|build)\//.test(e.path))
      .slice(0, MAX_FILES);
    if (entries.length === 0) throw new Error(`no scannable text files found in ${owner}/${repo}${subpath ? "/" + subpath : ""}`);
    const files: SkillFile[] = [];
    for (const entry of entries) {
      const content = await fetchText(
        `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${entry.path}`,
      );
      files.push({ path: subpath ? entry.path.slice(subpath.length + 1) : entry.path, content });
    }
    return files;
  }

  const content = await fetchText(url.toString());
  const name = url.pathname.split("/").filter(Boolean).pop() ?? "SKILL.md";
  return [{ path: name, content }];
}
