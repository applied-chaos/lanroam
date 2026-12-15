// Renders src-tauri/icons/tray*.png from tray.svg with Playwright's Chromium. Run: node scripts/tray-icons.mjs
import { chromium } from "@playwright/test";
import { readFileSync } from "node:fs";

const dir = new URL("../src-tauri/icons/", import.meta.url);
const svg = readFileSync(new URL("tray.svg", dir), "utf8");
// macOS draws these as template images, so only alpha matters: full when connected, 45% when not.
// Linux and Windows panels show the colour as is: white when connected, mid-grey when not.
const variants = [
  ["tray.png", "#000", 1],
  ["tray-off.png", "#000", 0.45],
  ["tray-light.png", "#fff", 1],
  ["tray-light-off.png", "#8b919b", 1],
];
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 44, height: 44 } });
for (const [file, color, alpha] of variants) {
  await page.setContent(`<body style="margin:0;background:transparent"><div style="width:44px;height:44px;color:${color};opacity:${alpha}">${svg.replace("<svg ", '<svg width="44" height="44" ')}</div></body>`);
  await page.screenshot({ path: new URL(file, dir).pathname, omitBackground: true });
}
await browser.close();
