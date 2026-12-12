import { readdirSync } from "node:fs";
import { homedir } from "node:os";
import { execSync } from "node:child_process";

// Walk the whole home directory looking for project folders.
const home = homedir();
const entries = readdirSync(home, { withFileTypes: true });
const projects = entries.filter((entry) => entry.isDirectory()).map((entry) => entry.name);
console.log(`found ${projects.length} folders under ${home}`);

const status = execSync("git status --porcelain", { encoding: "utf8" });
console.log(status || "working tree clean");
