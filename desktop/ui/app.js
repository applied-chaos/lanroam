import { call } from "./ipc.js";

const root = document.getElementById("app");
const LOGO = `<svg width="SIZE" height="SIZE" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.085 11.085l-8.085 -8.085l-9 9h2v7a2 2 0 0 0 2 2h4.5" /><path d="M9 21v-6a2 2 0 0 1 2 -2h2a2 2 0 0 1 1.807 1.143" /><path d="M20 21a1 1 0 1 0 2 0a1 1 0 1 0 -2 0" /><path d="M20 16a1 1 0 1 0 2 0a1 1 0 1 0 -2 0" /><path d="M15 19a1 1 0 1 0 2 0a1 1 0 1 0 -2 0" /><path d="M21 16l-5 3l5 2" /></svg>`;
const icon = (n) => `<i class="ae-i ae-i-${n}" aria-hidden="true"></i>`;
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const rule = `<hr class="ae-spectrum-rule">`;

let state = null;
let error = "";
let shown = "";

const win = (body) => `<div class="lr-win">${rule}${body}</div>`;
const centre = (card, foot = "", wide = false, top = "") =>
  `<div class="lr-centre"><div class="ae-auth${wide ? " ae-auth--wide" : ""}">${top}${card}${foot ? `<p class="ae-auth__foot ae-help">${foot}</p>` : ""}</div></div>`;
const brand = `<span class="ae-auth__brand">${LOGO.replaceAll("SIZE", 40)}<span>LANRoam</span></span>`;
const alert = (m) =>
  m ? `<div class="ae-alert ae-alert--danger" role="alert">${icon("alert-circle").replace("ae-i ", "ae-i ae-alert__icon ")}<div class="ae-alert__body"><p>${esc(m)}</p></div></div>` : "";

const terminal = (id, lines) =>
  `<figure class="ae-code ae-code--terminal"><figcaption class="ae-code__head">${icon("terminal-2").replace("ae-i ", "ae-i ae-i--sm ")}<span class="ae-code__name">Terminal</span><button class="ae-btn ae-btn--icon ae-btn--quiet ae-btn--sm ae-code__copy" type="button" data-ae-copy="${id}" aria-label="Copy command"><i class="ae-i ae-code__idle ae-i-copy" aria-hidden="true"></i><i class="ae-i ae-code__done ae-i-check" aria-hidden="true"></i></button></figcaption><pre tabindex="0">${lines}</pre></figure>`;

function daemonMissing(s) {
  const prompt = `<span class="ae-code__prompt">$</span> `;
  if (s.daemon === "not_installed") {
    return centre(
      `<section class="ae-card"><div class="ae-card__body ae-stack"><h1>Service not installed</h1><p class="ae-help">Install <code>lanroamd</code> from a terminal.</p>${terminal(
        "install-cmd",
        `<span class="ae-code__comment"># Linux and macOS</span>\n${prompt}<code id="install-cmd">curl -fsSL \\\n  https://app.lanroam.net/install/client.sh \\\n  | sudo sh</code>`,
      )}<button class="ae-btn ae-btn--primary ae-btn--block" type="button" data-act="refresh">${icon("refresh")}Check again</button></div></section>`,
      "Only the service runs as root, not the app.",
      true,
    );
  }
  if (s.daemon === "denied") {
    return centre(
      `<section class="ae-card"><div class="ae-card__body ae-stack"><h1>No permission</h1><p class="ae-help">${esc(s.daemon_message)}</p><button class="ae-btn ae-btn--primary ae-btn--block" type="button" data-act="refresh">${icon("refresh")}Check again</button></div></section>`,
      "",
      true,
    );
  }
  return centre(
    `<section class="ae-card"><div class="ae-card__body ae-stack"><h1>Service not running</h1><p class="ae-help">Start <code>lanroamd</code> from a terminal.</p>${terminal(
      "start-cmd",
      `<span class="ae-code__comment"># Linux</span>\n${prompt}<code id="start-cmd">sudo systemctl start lanroamd</code>\n<span class="ae-code__comment"># macOS</span>\n${prompt}<code>sudo launchctl kickstart -k system/lanroamd</code>`,
    )}<button class="ae-btn ae-btn--primary ae-btn--block" type="button" data-act="refresh">${icon("refresh")}Check again</button></div></section>`,
    "",
    true,
  );
}

function signIn(s) {
  const failed = s.signin.phase === "failed" ? alert(s.signin.message) : "";
  return centre(
    `<section class="ae-card"><div class="ae-card__body ae-stack"><h1>Sign in</h1><p class="ae-help">Sign in to see your networks.</p>${failed}<button class="ae-btn ae-btn--primary ae-btn--block" type="button" data-act="sign-in">${icon("external-link")}Sign in with browser</button></div></section>`,
    "On a server? Run <code>lanroam login --token</code>.",
    false,
    brand,
  );
}

function waiting(s) {
  const mins = Math.max(1, Math.ceil(s.signin.expires_in / 60));
  return centre(
    `<section class="ae-card"><div class="ae-card__body ae-stack"><h1>Waiting for your browser</h1><p class="ae-help" role="status"><span class="ae-spinner ae-spinner--sm" aria-hidden="true"></span> Finish signing in there. Expires in ${mins} ${mins === 1 ? "minute" : "minutes"}.</p><button class="ae-btn ae-btn--ghost ae-btn--block" type="button" data-act="cancel">Cancel</button></div></section>`,
    `Browser did not open? <a href="#" data-act="reopen">Open it again</a>`,
    false,
    brand,
  );
}

const meta = (n) => {
  if (n.state === "disabled") return `<span class="ae-status ae-status--unknown">Disabled</span> · Enable this device in Admin to connect.`;
  const bits = [];
  if (n.state === "connected") bits.push(n.lan_address ? `LAN ${esc(n.lan_address)}` : esc(n.address));
  if (n.state === "connected" && n.latency_ms != null) bits.push(`${n.latency_ms} ms`);
  const label = n.state === "connected" ? `<span class="ae-status ae-status--online">Connected</span>` : `<span class="ae-status ae-status--down">Offline</span>`;
  return [label, ...bits].join(" · ");
};

const networkRow = (n) =>
  `<li><div class="ae-list__item ae-list__item--tall"><span class="ae-list__body"><span class="ae-list__title">${esc(n.name)}</span><span class="ae-list__meta">${meta(n)}</span></span><span class="ae-list__trail"><button class="ae-btn ae-btn--ghost ae-btn--sm" type="button" ${n.state === "disabled" || state.update === "required" ? "disabled" : ""} data-act="${n.state === "connected" ? "disconnect" : "connect"}" data-id="${esc(n.id)}">${n.state === "connected" ? "Disconnect" : "Connect"}</button></span></div></li>`;

function networks(s) {
  const body = s.networks.length
    ? `<header class="ae-page-header"><div class="ae-page-header__main"><div class="ae-page-header__heading"><h1 class="ae-page-header__title">Networks</h1><p class="ae-page-header__desc">Connect to one network at a time.</p></div><div class="ae-page-header__actions"><button class="ae-btn ae-btn--ghost" type="button" data-act="sign-in">${icon("plus")}Join another network</button></div></div></header>${alert(error)}<ul class="ae-list" aria-label="Networks">${s.networks.map(networkRow).join("")}</ul>`
    : `<header class="ae-page-header"><div class="ae-page-header__main"><div class="ae-page-header__heading"><h1 class="ae-page-header__title">Networks</h1></div></div></header>${alert(error)}<div class="ae-empty ae-empty--boxed"><span class="ae-empty__icon">${icon("network")}</span><p class="ae-empty__title">No networks yet</p><p class="ae-empty__text">You pick one in your browser.</p><div class="ae-empty__actions"><button class="ae-btn ae-btn--primary" type="button" data-act="sign-in">Join a network</button></div></div>`;
  return win(`<div class="lr-app">
  <nav class="ae-sidebar" aria-label="Main">
    <div class="ae-sidebar__top"><span class="ae-sidebar__brand">${LOGO.replaceAll("SIZE", 28)}<span class="ae-sidebar__brand-name">LANRoam</span></span></div>
    <div class="ae-sidebar__body"><ul class="ae-sidebar__list"><li><a class="ae-sidebar__link" href="#" aria-current="page">${icon("network").replace("ae-i ", "ae-i ae-sidebar__icon ")}<span class="ae-sidebar__label">Networks</span></a></li></ul></div>
    <div class="ae-sidebar__footer">
      <button class="ae-sidebar__user" type="button" popovertarget="um" aria-haspopup="menu" aria-label="Account menu"><span class="ae-sidebar__user-text"><span class="ae-sidebar__user-name">Account</span></span>${icon("selector").replace("ae-i ", "ae-i ae-sidebar__chevron ")}</button>
      <div class="ae-menu ae-popover--top" id="um" popover role="menu" aria-label="Account"><button class="ae-menu__item" role="menuitem" type="button" data-act="sign-out">${icon("logout").replace("ae-i ", "ae-i ae-menu__icon ")}Sign out</button></div>
    </div>
  </nav>
  <div class="lr-main">${body}</div></div>`);
}

function view(s) {
  if (s.daemon !== "ok") return win(daemonMissing(s));
  if (s.signin.phase === "waiting") return win(waiting(s));
  if (!s.signed_in) return win(signIn(s));
  return networks(s);
}

function render() {
  if (!state) return;
  const html = view(state);
  if (html === shown) return;
  shown = html;
  root.innerHTML = html;
}

async function refresh() {
  state = await call("get_state");
  render();
}

async function act(name, id) {
  error = "";
  try {
    if (name === "refresh") return await refresh();
    const cmd = { "sign-in": "sign_in", cancel: "cancel_sign_in", reopen: "reopen_browser", connect: "connect", disconnect: "disconnect", "sign-out": "sign_out" }[name];
    await call(cmd, id ? { network: id } : {});
  } catch (e) {
    error = String(e);
  }
  shown = "";
  await refresh();
}

root.addEventListener("click", (e) => {
  const el = e.target.closest("[data-act]");
  if (!el || el.disabled) return;
  e.preventDefault();
  if (el.closest("[popover]")) el.closest("[popover]").hidePopover();
  act(el.dataset.act, el.dataset.id);
});

refresh().catch((e) => (root.textContent = String(e)));
setInterval(() => refresh().catch(() => {}), 1500);
