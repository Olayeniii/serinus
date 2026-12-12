import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import type { SkillFile } from "./types.ts";

const SKIP_DIRS = new Set(["node_modules", ".git", ".hg", "dist", "build", ".next", "coverage"]);
const MAX_FILES = 500;
const MAX_FILE_BYTES = 512 * 1024;

/** Read a skill directory (or single file) into memory for scanning. Never executes anything. */
export function loadSkillPath(target: string): SkillFile[] {
  const stat = statSync(target);
  if (stat.isFile()) {
    return [{ path: target.split(sep).pop() ?? target, content: readFileSync(target, "utf8") }];
  }
  const files: SkillFile[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (files.length >= MAX_FILES) return;
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(join(dir, entry.name));
        continue;
      }
      if (!entry.isFile()) continue;
      const full = join(dir, entry.name);
      if (statSync(full).size > MAX_FILE_BYTES) continue;
      const content = readFileSync(full, "utf8");
      if (content.includes("\0")) continue; // binary
      files.push({ path: relative(target, full).split(sep).join("/"), content });
    }
  };
  walk(target);
  return files.sort((a, b) => a.path.localeCompare(b.path));
}

export function validateInlineFiles(input: unknown): SkillFile[] {
  if (!Array.isArray(input) || input.length === 0) {
    throw new Error("files must be a non-empty array of {path, content}");
  }
  if (input.length > MAX_FILES) throw new Error(`too many files (max ${MAX_FILES})`);
  return input.map((entry, i) => {
    const file = entry as { path?: unknown; content?: unknown };
    if (typeof file?.path !== "string" || typeof file?.content !== "string") {
      throw new Error(`files[${i}] must have string path and content`);
    }
    if (file.path.includes("..") || file.path.startsWith("/")) {
      throw new Error(`files[${i}].path must be a relative path inside the skill`);
    }
    if (file.content.length > MAX_FILE_BYTES) throw new Error(`files[${i}] is too large`);
    return { path: file.path, content: file.content };
  });
}
