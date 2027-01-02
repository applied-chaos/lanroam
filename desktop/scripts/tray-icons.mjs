// Renders src-tauri/icons/tray*.png from tray.svg with Playwright's Chromium. Run: node scripts/tray-icons.mjs
import { chromium } from "@playwright/test";
import { readFileSync } from "node:fs";

const dir = new URL("../src-tauri/icons/", import.meta.url);
const svg = readFileSync(new URL("tray.svg", dir), "utf8");
// macOS draws these as template images, so only alpha matters: full when connected, 45% when not.
// Linux and Windows panels show the colour as is: white when connected, mid-grey when not.
// Each connecting frame lights one part of the mark and dims the rest, so a still one reads as neither.
const variants = [
  { suffix: "", lit: { color: "#000", alpha: 1 }, dim: { color: "#000", alpha: 0.45 } },
  { suffix: "-light", lit: { color: "#fff", alpha: 1 }, dim: { color: "#8b919b", alpha: 1 } },
];
const parts = ["roof", "walls", "net"];
const sized = svg.replace("<svg ", '<svg width="44" height="44" style="display:block" ');
const layer = (cls, { color, alpha }) => `<div class="${cls}" style="position:absolute;inset:0;color:${color};opacity:${alpha}">${sized}</div>`;
const browser = await chromium.launch();
try {
  const page = await browser.newPage({ viewport: { width: 44, height: 44 } });
  // The dim layer fades as one group, so overlapping strokes do not darken where they cross.
  const render = async (file, layers, part) => {
    const css = part ? parts.filter((p) => p !== part).map((p) => `.lit #${p}{display:none}`).join("") : "";
    await page.setContent(`<style>${css}</style><body style="margin:0;background:transparent">${layers}`);
    await page.screenshot({ path: new URL(file, dir).pathname, omitBackground: true });
  };
  for (const { suffix, lit, dim } of variants) {
    await render(`tray${suffix}.png`, layer("lit", lit));
    await render(`tray${suffix}-off.png`, layer("dim", dim));
    for (const [i, part] of parts.entries()) {
      await render(`tray${suffix}-connecting-${i + 1}.png`, layer("dim", dim) + layer("lit", lit), part);
    }
  }
} finally {
  await browser.close();
}
