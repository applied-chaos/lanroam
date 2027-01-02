import { call } from "./ipc.js";
import { esc, logo } from "./shared.js";

const { version } = await call("get_about").catch(() => ({}));
document.getElementById("app").innerHTML = `<div class="lr-about__band"><span class="ae-brand">${logo(64)}</span><h1>LANRoam</h1>${version ? `<p>Version ${esc(version)}</p>` : ""}</div>
<hr class="ae-spectrum-rule">
<div class="lr-about__panel"><span><a class="ae-footer__credit" href="https://appliedentropy.dev"><img class="ae-logo--light" src="assets/mark-small.svg" alt="" width="20" height="24"><img class="ae-logo--dark" src="assets/mark-small-reversed.svg" alt="" width="20" height="24">An Applied Entropy project</a></span><span><a href="https://github.com/applied-chaos/lanroam/blob/main/LICENSE">Licence MPL-2.0</a> · <a href="https://github.com/applied-chaos/lanroam">Source</a></span></div>`;

document.addEventListener("click", (e) => {
  const a = e.target.closest("a[href^='https://']");
  if (!a) return;
  e.preventDefault();
  call("open_link", { url: a.getAttribute("href") }).catch((err) => console.error(err));
});
