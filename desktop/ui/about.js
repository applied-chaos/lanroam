import { call } from "./ipc.js";

const LOGO = `<svg width="64" height="64" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.085 11.085l-8.085 -8.085l-9 9h2v7a2 2 0 0 0 2 2h4.5" /><path d="M9 21v-6a2 2 0 0 1 2 -2h2a2 2 0 0 1 1.807 1.143" /><path d="M20 21a1 1 0 1 0 2 0a1 1 0 1 0 -2 0" /><path d="M20 16a1 1 0 1 0 2 0a1 1 0 1 0 -2 0" /><path d="M15 19a1 1 0 1 0 2 0a1 1 0 1 0 -2 0" /><path d="M21 16l-5 3l5 2" /></svg>`;
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

const { version } = await call("get_about");
document.getElementById("app").innerHTML = `<div class="lr-about__band"><span class="ae-brand">${LOGO}</span><h1>LANRoam</h1><p>Version ${esc(version)}</p></div>
<hr class="ae-spectrum-rule">
<div class="lr-about__panel"><span><a class="ae-footer__credit" href="https://appliedentropy.dev"><img class="ae-logo--light" src="ae/assets/mark-small.svg" alt="" width="20" height="24"><img class="ae-logo--dark" src="ae/assets/mark-small-reversed.svg" alt="" width="20" height="24">An Applied Entropy project</a></span><span><a href="https://github.com/applied-chaos/lanroam/blob/main/LICENSE">Licence MPL-2.0</a> · <a href="https://github.com/applied-chaos/lanroam">Source</a></span></div>`;

document.addEventListener("click", (e) => {
  const a = e.target.closest("a[href^='https://']");
  if (!a) return;
  e.preventDefault();
  call("open_link", { url: a.getAttribute("href") });
});
