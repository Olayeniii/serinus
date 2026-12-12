import { readFileSync } from "node:fs";

const target = process.argv[2];
if (!target) {
  console.error("usage: tidy.mjs <markdown-file>");
  process.exit(2);
}

const text = readFileSync(target, "utf8");
const headings = text.split(/\r?\n/).filter((line) => /^#{1,6}\s/.test(line));
const words = text.split(/\s+/).filter(Boolean).length;

console.log(`headings: ${headings.length}`);
for (const heading of headings) console.log(`  ${heading.trim()}`);
console.log(`words: ${words}`);
