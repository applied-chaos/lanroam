import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const desktop = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const pkg = (name, file) => join(desktop, "node_modules/@applied-entropy", name, "dist", file);
const out = join(desktop, "ui/ae");

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "css"), { recursive: true });
mkdirSync(join(out, "js"), { recursive: true });

cpSync(pkg("styles", "all.css"), join(out, "css/all.css"));
cpSync(pkg("styles", "logs.css"), join(out, "css/logs.css"));
cpSync(pkg("styles", "fonts"), join(out, "css/fonts"), { recursive: true });
cpSync(pkg("web", "ae.iife.js"), join(out, "js/ae.iife.js"));
cpSync(pkg("web", "theme-init.min.js"), join(out, "js/theme-init.min.js"));
cpSync(pkg("core", "logs.js"), join(out, "js/core-logs.js"));

// No bundler: point the log module's bare import at the copied core file.
const bare = '"@applied-entropy/core/logs"';
const logs = readFileSync(pkg("web", "logs.js"), "utf8");
if (!logs.includes(bare)) throw new Error("web logs.js no longer imports @applied-entropy/core/logs");
writeFileSync(join(out, "js/logs.js"), logs.replace(bare, '"./core-logs.js"'));
