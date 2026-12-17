import { cpSync, mkdirSync, rmSync } from "node:fs";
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
cpSync(pkg("web", "logs.js"), join(out, "js/logs.js"));
// web logs.js imports this bare; index.html maps the specifier
cpSync(pkg("core", "logs.js"), join(out, "js/core-logs.js"));
