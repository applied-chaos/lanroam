import { call } from "./ipc.js";
import { esc, logo } from "./shared.js";
import { initLogs } from "./ae/js/logs.js";

const root = document.getElementById("app");
const icon = (n, cls = "") => `<i class="ae-i${cls ? ` ${cls}` : ""} ae-i-${n}" aria-hidden="true"></i>`;
const rule = `<hr class="ae-spectrum-rule">`;

let state = null;
let error = "";
let shown = "";
let page = "networks";
let settings = null;
let logs = [];
let notice = "";
let serverError = "";
let checked = "";
let routingNetId = "";
const LEVELS = ["debug", "info", "warn", "error"];
const DEGRADED_HINT = "Cleanup pending from an earlier connection.";

const current = (s) =>
  s.networks.find((n) => n.id === routingNetId) ??
  s.networks.find((n) => n.state === "connected") ??
  s.networks[0];
const when = (sec) => new Date(sec * 1000).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });

const alertBanner = (tone, lead, role, body, action = "") =>
  `<div class="ae-alert ae-alert--${tone}" role="${role}">${lead}<div class="ae-alert__body">${body}</div>${action}</div>`;
const note = (m) => (m ? alertBanner("success", icon("circle-check", "ae-alert__icon"), "status", `<p>${esc(m)}</p>`) : "");
const alert = (m) => (m ? alertBanner("danger", icon("alert-circle", "ae-alert__icon"), "alert", `<p>${esc(m)}</p>`) : "");

const win = (body) => `<div class="lr-win">${rule}${body}</div>`;
const centre = (card, foot = "", wide = false, top = "") =>
  `<div class="lr-centre"><div class="ae-auth${wide ? " ae-auth--wide" : ""}">${top}${card}${foot ? `<p class="ae-auth__foot ae-help">${foot}</p>` : ""}</div></div>`;
const brand = `<span class="ae-auth__brand">${logo(40)}<span>LANRoam</span></span>`;

const installBtn = (label, ic) =>
  `<button class="ae-btn ae-btn--primary ae-btn--block" type="button" data-act="install-service">${icon(ic)}${label}</button>`;
const checkBtn = `<button class="ae-btn ae-btn--ghost ae-btn--block" type="button" data-act="refresh">${icon("refresh")}Check again</button>`;
const rootNote = (s) => (s.os === "windows" ? "Only the service runs with administrator rights, not the app." : "Only the service runs as root, not the app.");
const adminWait = (s) => (s.os === "windows" ? "administrator approval" : "your administrator password");

function daemonMissing(s) {
  const card = (body) => `<section class="ae-card"><div class="ae-card__body ae-stack">${body}</div></section>`;
  if (s.install.phase === "installing") {
    return centre(
      card(`<h1>Installing the service</h1><p class="ae-help" role="status"><span class="ae-spinner ae-spinner--sm" aria-hidden="true"></span> Waiting for ${adminWait(s)}, then starting the service.</p>`),
      rootNote(s),
      true,
    );
  }
  if (s.install.phase === "reboot_required") {
    return centre(
      card(
        `<h1>Restart required</h1>${alertBanner("info", icon("info-circle", "ae-alert__icon"), "status", `<p>${esc(s.install.message || "Restart Windows to finish installing the service.")}</p>`)}<button class="ae-btn ae-btn--primary ae-btn--block" type="button" data-act="refresh">${icon("refresh")}Check again</button>`,
      ),
      rootNote(s),
      true,
    );
  }
  const failed = s.install.phase === "failed" ? alert(s.install.message) : "";
  if (s.daemon === "not_installed" && s.os === "linux") {
    return centre(card(`<h1>Service not installed</h1><p class="ae-help">Install the LANRoam .deb or .rpm package.</p>${checkBtn}`), "", true);
  }
  if (s.daemon === "not_installed") {
    return centre(
      card(
        `<h1>Service not installed</h1>${failed || `<p class="ae-help">LANRoam needs its background service. Install it here and ${s.os === "windows" ? "approve the administrator prompt" : "enter your administrator password when asked"}.</p>`}${installBtn(failed ? "Try again" : "Install service", "download")}${checkBtn}`,
      ),
      rootNote(s),
      true,
    );
  }
  if (s.daemon === "denied") {
    return centre(
      card(`<h1>No permission</h1><p class="ae-help">${esc(s.daemon_message)}</p><button class="ae-btn ae-btn--primary ae-btn--block" type="button" data-act="refresh">${icon("refresh")}Check again</button>`),
      "",
      true,
    );
  }
  if (s.daemon === "not_running") {
    return centre(
      card(
        `<h1>Service not running</h1>${failed || `<p class="ae-help">The service is installed but stopped. Repair it here.</p>`}${installBtn(failed ? "Try again" : "Repair service", "refresh")}${checkBtn}`,
      ),
      "",
      true,
    );
  }
  return centre(
    card(
      `<h1>Service error</h1>${alert(s.daemon_message || "Could not reach the LANRoam service.")}<button class="ae-btn ae-btn--primary ae-btn--block" type="button" data-act="refresh">${icon("refresh")}Check again</button>`,
    ),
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

// Control and bidirectional characters could rewrite what a line appears to say.
const printable = (v) => esc(v.replace(/[\p{Cc}\p{Zl}\p{Zp}\p{Bidi_Control}]/gu, "").trim());

function confirmSignIn(s) {
  const n = printable(s.signin.network);
  const a = printable(s.signin.account);
  const email = printable(s.signin.approver_email);
  const approver = email ? `Approved by <strong><bdi>${email}</bdi></strong>.` : "The server did not name the approver.";
  return centre(
    `<section class="ae-card"><div class="ae-card__body ae-stack"><h1>Join this network?</h1><p class="ae-help">Your browser sign-in joined this computer to <strong><bdi>${n}</bdi></strong>, owned by <strong><bdi>${a}</bdi></strong>. Only continue if you chose that network and trust that account.</p><p class="ae-help">${approver}</p>${alert(error)}<button class="ae-btn ae-btn--primary ae-btn--block" type="button" data-act="confirm-sign-in">Join ${n}</button><button class="ae-btn ae-btn--ghost ae-btn--block" type="button" data-act="decline-sign-in">Cancel</button></div></section>`,
    "",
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

const sep = `<span aria-hidden="true">·</span>`;
const clock = (iso) => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
};

const NET_STATUS = {
  connected: { cls: "online", label: "Connected", blocked: false },
  connecting: { cls: "degraded", label: "Connecting", blocked: false },
  disabled: { cls: "unknown", label: "Disabled", blocked: true, hint: "Enable this device in Admin to connect." },
  suspended: { cls: "degraded", label: "Suspended", blocked: true, hint: "Suspended by Admin. Check your account or plan in Admin." },
  revoked: { cls: "down", label: "Signed out", blocked: true, hint: "Sign in again to connect." },
  offline: { cls: "down", label: "Offline", blocked: false },
};
const DEGRADED_STATUS = { cls: "degraded", label: "Degraded", blocked: false, hint: DEGRADED_HINT };
const HELD_HINT = { update: "Update to connect", sign_in: "Sign in to connect" };
const heldStatus = (n) => ({ cls: "down", label: "Offline", blocked: true, hint: n.traffic_blocked ? "Traffic blocked" : HELD_HINT[n.held] });
const netStatus = (n) => (n.held ? heldStatus(n) : n.state === "offline" && n.degraded ? DEGRADED_STATUS : NET_STATUS[n.state] ?? NET_STATUS.offline);
const statusBadge = (st) => `<span class="ae-status ae-status--${st.cls}">${st.label}</span>`;
const connectingLabel = (n) => `Connecting${n.connect_phase ? `: ${n.connect_phase}` : ""}`;

const meta = (n) => {
  if (n.state === "connecting" && !n.held) {
    return `<span class="ae-spinner ae-spinner--sm" aria-hidden="true"></span><span>${esc(connectingLabel(n))}</span>`;
  }
  const st = netStatus(n);
  if (n.state === "connected") {
    return [statusBadge(st), n.lan_ipv4 && `<span>LAN ${esc(n.lan_ipv4)}</span>`, n.latency_ms != null && `<span>${n.latency_ms} ms</span>`]
      .filter(Boolean)
      .join(sep);
  }
  return [statusBadge(st), st.hint && `<span>${st.hint}</span>`, st === NET_STATUS.offline && "<span>LAN –</span>", n.degraded && n.state !== "offline" && `<span>${DEGRADED_HINT}</span>`]
    .filter(Boolean)
    .join(sep);
};

const attempt = (n) => {
  if (!n.last_error || n.state === "connected" || n.held) return "";
  const at = n.next_attempt ? clock(n.next_attempt) : "";
  return `<span class="ae-list__meta lr-net-meta__error">Last attempt failed: ${esc(n.last_error)}${at ? ` · Next attempt at ${at}` : ""}</span>`;
};

const connectBtn = (n) => {
  if (n.traffic_blocked || n.state === "connected") return askButton("disconnect", "Disconnect");
  if (n.state === "revoked") return `<button class="ae-btn ae-btn--primary ae-btn--sm" type="button" data-act="sign-in">Sign in</button>`;
  if (n.state === "connecting" && !n.held) return `<button class="ae-btn ae-btn--ghost ae-btn--sm" type="button" disabled>Connecting…</button>`;
  const off = netStatus(n).blocked || state.update === "required";
  return `<button class="ae-btn ae-btn--ghost ae-btn--sm" type="button"${off ? " disabled" : ""} data-act="connect" data-id="${esc(n.id)}">Connect</button>`;
};

const networkRow = (n) =>
  `<li><div class="ae-list__item ae-list__item--tall"><span class="ae-list__body"><span class="ae-list__title"><bdi>${esc(n.name)}</bdi></span><span class="ae-list__meta lr-net-meta"${n.state === "connecting" ? ` role="status"` : ""}>${meta(n)}</span>${attempt(n)}</span><span class="ae-list__trail">${connectBtn(n)}</span></div></li>`;

const PAGES = [
  ["networks", "Networks", "network"],
  ["settings", "Settings", "settings"],
  ["diagnostics", "Diagnostics", "terminal-2"],
];

const initials = (name, email) => {
  const parts = name ? name.trim().split(/\s+/).filter(Boolean) : (email || "").split("@")[0].split(/[._\-\s]+/).filter(Boolean);
  if (!parts.length) return "";
  const first = [...parts[0]][0] ?? "";
  const last = parts.length > 1 ? [...parts.at(-1)][0] ?? "" : "";
  return (first + last).toUpperCase();
};

const sidebarUser = (s) => {
  const name = (s.user_name || "").trim();
  const email = (s.user_email || "").trim();
  const primary = name || email;
  const ini = primary ? initials(name, email) : "";
  const avatar = ini ? `<span class="ae-avatar ae-avatar--sm" aria-hidden="true">${esc(ini)}</span>` : "";
  const metaText = name && email ? `<span class="ae-sidebar__user-meta">${esc(email)}</span>` : "";
  const label = primary ? `${primary}, account menu` : "Account menu";
  return `<button class="ae-sidebar__user" type="button" popovertarget="um" aria-haspopup="menu" aria-label="${esc(label)}">${avatar}<span class="ae-sidebar__user-text"><span class="ae-sidebar__user-name">${esc(primary || "Account")}</span>${metaText}</span>${icon("selector", "ae-sidebar__chevron")}</button>`;
};

function shell(s, body) {
  const links = PAGES.map(
    ([id, label, ic]) =>
      `<li><a class="ae-sidebar__link" href="#" data-act="page" data-id="${id}"${page === id ? ` aria-current="page"` : ""}>${icon(ic, "ae-sidebar__icon")}<span class="ae-sidebar__label">${label}</span></a></li>`,
  ).join("");
  return win(`<div class="lr-app">
  <nav class="ae-sidebar" aria-label="Main">
    <div class="ae-sidebar__top"><span class="ae-sidebar__brand">${logo(28)}<span class="ae-sidebar__brand-name">LANRoam</span></span></div>
    <div class="ae-sidebar__body"><ul class="ae-sidebar__list">${links}</ul></div>
    <div class="ae-sidebar__footer">
      ${sidebarUser(s)}
      <div class="ae-menu ae-popover--top" id="um" popover role="menu" aria-label="Account"><button class="ae-menu__item" role="menuitem" type="button" data-act="sign-out">${icon("logout", "ae-menu__icon")}Sign out</button></div>
    </div>
  </nav>
  <div class="lr-main">${body}</div></div>`);
}

const header = (title, desc = "", actions = "") =>
  `<header class="ae-page-header"><div class="ae-page-header__main"><div class="ae-page-header__heading"><h1 class="ae-page-header__title">${title}</h1>${desc ? `<p class="ae-page-header__desc">${desc}</p>` : ""}</div>${actions ? `<div class="ae-page-header__actions">${actions}</div>` : ""}</div></header>`;

const isBlocked = (s) => s.networks.some((n) => n.traffic_blocked);

const updateRequired = (s) => {
  if (s.update !== "required") return "";
  const again = s.networks.some((n) => n.state === "connected");
  const blocked = isBlocked(s);
  return alertBanner(
    "warning",
    icon("alert-triangle", "ae-alert__icon"),
    "alert",
    `<strong>Update required to ${again ? "reconnect" : "connect"}</strong><p>LANRoam needs ${esc(s.min_version)} or later. You have ${esc(s.version)}.${blocked ? " Disconnect before you update." : ""}</p>`,
    `<button class="ae-btn ae-btn--ghost ae-btn--sm" type="button"${blocked ? " disabled" : ""} data-act="install-update">Update LANRoam…</button>`,
  );
};

const serviceOutdated = (s) => {
  if (!s.service_outdated) return "";
  if (s.install.phase === "installing") {
    return alertBanner(
      "info",
      `<span class="ae-spinner ae-spinner--sm" aria-hidden="true"></span>`,
      "status",
      `<strong>Updating the service</strong><p>Waiting for ${adminWait(s)}, then restarting the service.</p>`,
    );
  }
  if (s.install.phase === "reboot_required") {
    return alertBanner(
      "info",
      icon("info-circle", "ae-alert__icon"),
      "status",
      `<strong>Restart required</strong><p>${esc(s.install.message || "Restart Windows to finish installing the service.")}</p>`,
      `<button class="ae-btn ae-btn--ghost ae-btn--sm" type="button" data-act="refresh">Check again</button>`,
    );
  }
  const failed = s.install.phase === "failed";
  return alertBanner(
    "warning",
    icon("alert-triangle", "ae-alert__icon"),
    "alert",
    `<strong>Service update needed</strong><p>The service is ${esc(s.version)} and this app is ${esc(s.app_version)}.${failed ? ` ${esc(s.install.message)}` : ""}</p>`,
    `<button class="ae-btn ae-btn--ghost ae-btn--sm" type="button" data-act="install-service">${failed ? "Try again" : "Update service"}</button>`,
  );
};

const refusedDomain = (s) => {
  const n = s.networks.find((n) => n.state === "connected" && n.refused_domain);
  return n
    ? alertBanner("warning", icon("alert-triangle", "ae-alert__icon"), "status", `<strong>Home names may not resolve</strong><p>The home network uses the public domain ${esc(n.refused_domain)}. Change it on the home router.</p>`)
    : "";
};

const noHomeDNS = (s) =>
  s.networks.some((n) => n.state === "connected" && n.local_dns)
    ? alertBanner("warning", icon("alert-triangle", "ae-alert__icon"), "status", `<strong>No home DNS server</strong><p>Lookups use this computer's usual DNS.</p>`)
    : "";

const contestedDNS = (s) =>
  s.networks.some((n) => n.state === "connected" && n.dns_contested)
    ? alertBanner("warning", icon("alert-triangle", "ae-alert__icon"), "status", `<strong>DNS settings keep changing</strong><p>Another program is changing them, so names may not resolve.</p>`)
    : "";

const trafficBlocked = (s) =>
  isBlocked(s)
    ? alertBanner("warning", icon("alert-triangle", "ae-alert__icon"), "status", `<strong>Traffic is blocked</strong><p>Disconnect to go online without LANRoam.</p>`)
    : "";

const askButton = (act, label, id = "", ic = "") =>
  `<button class="ae-btn ae-btn--ghost ae-btn--sm" type="button" data-act="${act}"${id ? ` data-id="${esc(id)}"` : ""}>${ic ? icon(ic) : ""}${label}</button>`;

const askText = (s, a) => {
  const blocked = isBlocked(s);
  const account = `<bdi>${esc(a.account)}</bdi>`;
  if (a.kind === "update") {
    const needs = `${account} needs ${esc(a.minimum)}.`;
    const button = blocked ? askButton("disconnect-update", "Disconnect and update…") : askButton("install-update", "Update LANRoam…");
    if (!a.dropped) return [`Update by ${esc(a.when)}`, `After that, you can't connect to ${account}.${blocked ? " Disconnect to download it." : ""}`, button];
    if (blocked) return ["Traffic is blocked until you update", `${needs} Disconnect to download it.`, button];
    return ["Update required to connect", `${needs} You have ${esc(s.version.replace(/^v/, ""))}.`, button];
  }
  const button = !a.network_id
    ? ""
    : blocked
      ? askButton("disconnect-sign-in", "Disconnect and sign in", a.network_id)
      : askButton("sign-in-again", "Sign in", a.network_id, "external-link");
  if (!a.dropped) return [`Sign in by ${esc(a.when)}`, `After that, ${account} disconnects.${blocked ? " Disconnect to sign in." : ""}`, button];
  if (blocked) return ["Traffic is blocked until you sign in", `Disconnect from ${account}, then sign in.`, button];
  return [`Sign in to ${account}`, a.connects_again ? "Its networks reconnect when you sign in." : "Connect again after you sign in.", button];
};

const hasUpdateBanner = (s) => s.service_outdated || s.update === "required";
const shownAsks = (s) => (s.asks ?? []).filter((a) => a.kind !== "update" || !hasUpdateBanner(s));

const askBanners = (s) =>
  shownAsks(s)
    .map((a) => {
      const [lead, text, button] = askText(s, a);
      return `<div class="ae-alert ae-alert--warning ae-alert--stacked" role="alert">${icon("alert-triangle", "ae-alert__icon")}<div class="ae-alert__body"><strong>${lead}</strong><p>${text}</p></div>${button ? `<div class="ae-alert__actions">${button}</div>` : ""}</div>`;
    })
    .join("");

// One banner per subject, most urgent first. An outdated service may be all that "update required" is about.
const banners = (s) => (shownAsks(s).some((a) => a.dropped) ? "" : trafficBlocked(s)) + askBanners(s) + (serviceOutdated(s) || updateRequired(s)) + (refusedDomain(s) || noHomeDNS(s) || contestedDNS(s));

const addrRow = (term, value) => (value ? `<div><dt>${term}</dt><dd><code>${esc(value)}</code></dd></div>` : "");

const connection = (n) => {
  const routes = n.active_routes?.length
    ? `<div><dt>Routes</dt><dd>${n.active_routes.map((r) => `<code>${esc(r.dest)} ${r.pending ? "pending: no IPv6 router on the home LAN yet" : `via ${/[.:]/.test(r.via) ? "" : "interface "}${esc(r.via)}`}</code>`).join("<br>")}</dd></div>`
    : "";
  return `<section class="ae-card" aria-labelledby="conn-${esc(n.id)}"><header class="ae-card__header"><h2 class="ae-card__title" id="conn-${esc(n.id)}">${esc(n.name)} connection</h2></header><div class="ae-card__body"><dl class="ae-dl ae-dl--cols">${addrRow("LAN IPv4", n.lan_ipv4)}${addrRow("LAN IPv6", n.lan_ipv6)}${addrRow("MAC address", n.mac_address)}${routes}</dl></div></section>`;
};

const networkList = (nets) => {
  const groups = [];
  for (const n of nets) {
    const g = groups.at(-1);
    if (g && g.id === n.account_id) g.nets.push(n);
    else groups.push({ id: n.account_id, name: n.account, nets: [n] });
  }
  if (groups.length < 2) return `<ul class="ae-list" aria-label="Networks">${nets.map(networkRow).join("")}</ul>`;
  return `<div class="ae-stack">${groups.map((g, i) => `<section aria-labelledby="g${i}"><h2 class="ae-card__title" id="g${i}"><bdi>${esc(g.name)}</bdi></h2><ul class="ae-list" aria-label="${esc(g.name)} networks">${g.nets.map(networkRow).join("")}</ul></section>`).join("")}</div>`;
};

function networks(s) {
  const body = s.networks.length
    ? `${header("Networks", "Connect to one network at a time.", `<button class="ae-btn ae-btn--ghost" type="button" data-act="sign-in">${icon("plus")}Join another network</button>`)}${banners(s)}${alert(error)}${networkList(s.networks)}${s.networks.filter((n) => n.state === "connected").map(connection).join("")}`
    : `${header("Networks")}${banners(s)}${alert(error)}<div class="ae-empty ae-empty--boxed"><span class="ae-empty__icon">${icon("network")}</span><p class="ae-empty__title">No networks yet</p><p class="ae-empty__text">You pick one in your browser.</p><div class="ae-empty__actions"><button class="ae-btn ae-btn--primary" type="button" data-act="sign-in">Join a network</button></div></div>`;
  return shell(s, body);
}

const route = (c, netId) =>
  `<li><div class="ae-list__item"><span class="ae-list__body"><code>${esc(c)}</code></span><span class="ae-list__trail"><button class="ae-btn ae-btn--quiet ae-btn--sm ae-btn--icon" type="button" data-act="remove-route" data-id="${esc(c)}" data-network-id="${esc(netId)}" aria-label="Remove ${esc(c)}">${icon("trash")}</button></span></div></li>`;

const toggle = (key, label, on, help = "") =>
  `<label class="ae-switch ae-switch--spread"><input type="checkbox" role="switch" data-setting="${key}"${on ? " checked" : ""}><span class="ae-switch__text">${label}${help ? `<span class="ae-help">${help}</span>` : ""}</span></label>`;

function updateStatus(st) {
  if (checked) return esc(checked);
  if (st.app_update) return "An update is available.";
  return st.last_checked ? `Up to date, checked ${when(st.last_checked)}.` : "Not checked yet.";
}

const onOff = (on) => (on ? "On" : "Off");

const managedSettings = (n) => {
  const managed = new Set(n?.managed ?? []);
  const full = n?.mode === "full";
  const rows = [
    managed.has("route_mode") && ["Routing mode", full ? "Full" : "Subnet"],
    managed.has("route_mode") && !full && n.routes.length && ["Extra routes", n.routes.map((r) => `<code>${esc(r)}</code>`).join("<br>")],
    full && managed.has("local_ipv6") && ["Block local IPv6", onOff(n.local_ipv6 !== "allow")],
    full && managed.has("block_reconnecting") && ["Block traffic while reconnecting", onOff(n.block_reconnecting)],
    full && managed.has("local_lan_access") && ["Local network access", n.local_lan_blocked ? "Off. Printers and other devices near you can't be reached while connected." : "On"],
  ].filter(Boolean);
  if (!rows.length) return "";
  return `<section class="ae-stack" aria-labelledby="managed"><h3 class="ae-label" id="managed">${icon("lock", "ae-i--sm")} Managed by your organisation</h3><p class="ae-help">You can't change these. They apply while you're connected.</p><dl class="ae-dl ae-dl--cols">${rows.map(([t, v]) => `<div><dt>${t}</dt><dd>${v}</dd></div>`).join("")}</dl></section>`;
};

function settingsPage(s) {
  const n = current(s);
  const st = settings;
  const subnet = n?.mode === "subnet";
  const off = !n || !subnet ? " disabled" : "";
  const netAttr = n ? ` data-network-id="${esc(n.id)}"` : "";
  const byAccount = s.networks.some((x) => x.account_id !== s.networks[0].account_id);
  const netLabel = (x) => (byAccount && x.account ? `${x.name} (${x.account})` : x.name);
  const picker =
    s.networks.length > 1
      ? `<div class="ae-field"><label class="ae-label" for="routing-network">Network</label><select class="ae-select" id="routing-network" name="routing-network">${s.networks.map((x) => `<option value="${esc(x.id)}"${x.id === n?.id ? " selected" : ""}>${esc(netLabel(x))}</option>`).join("")}</select></div>`
      : "";
  const mode = (v, label) => `<label><input type="radio" name="mode" value="${v}"${netAttr}${n?.mode === v || (!n && v === "full") ? " checked" : ""}${n ? "" : " disabled"}> ${label}</label>`;
  const managed = new Set(n?.managed ?? []);
  const modeField = managed.has("route_mode")
    ? ""
    : `<div class="ae-field"><span class="ae-label" id="mode-l">Routing mode</span>
      <div class="ae-segmented" role="radiogroup" aria-labelledby="mode-l">${mode("full", "Full")}${mode("subnet", "Subnet")}</div>
      <span class="ae-help">${n ? "Full sends all traffic through the network. Subnet sends only the network's LAN and your extra routes." : "Join a network to change its routing."}</span></div>`;
  const blockIPv6 =
    n && !subnet && !managed.has("local_ipv6")
      ? `<label class="ae-switch ae-switch--spread"><input type="checkbox" role="switch" name="ipv6-block"${netAttr}${n.local_ipv6 !== "allow" ? " checked" : ""}><span class="ae-switch__text">Block local IPv6<span class="ae-help">When ${esc(n.name)} has none.</span></span></label>`
      : "";
  const blockReconnecting =
    n && !subnet && !managed.has("block_reconnecting")
      ? `<label class="ae-switch ae-switch--spread"><input type="checkbox" role="switch" name="reconnect-block"${netAttr}${n.block_reconnecting ? " checked" : ""}><span class="ae-switch__text">Block traffic while reconnecting<span class="ae-help">Nothing gets online until the connection is back.</span></span></label>`
      : "";
  const routes = n?.routes ?? [];
  const routesField = `<div class="ae-field"><label class="ae-label" for="route">Extra routes</label>
      ${routes.length ? `<ul class="ae-list" aria-label="Extra routes">${routes.map((c) => route(c, n.id)).join("")}</ul>` : ""}
      <form class="ae-input-group" id="add-route"${netAttr}><input class="ae-input ae-input--mono" id="route" name="route" placeholder="192.168.50.0/24" required aria-describedby="route-h"${off}><button class="ae-btn ae-btn--ghost" type="submit"${off}>Add route</button></form>
      <span class="ae-help" id="route-h">${n && !subnet ? "Switch to Subnet mode to add routes." : "Used in Subnet mode, as an IPv4 or IPv6 CIDR."}</span></div>`;
  const routing = `<section class="ae-card" aria-labelledby="c-routing">
  <header class="ae-card__header"><h2 class="ae-card__title" id="c-routing">Routing</h2></header>
  <div class="ae-card__body ae-stack">
    ${alert(error)}
    ${picker}
    ${managedSettings(n)}
    ${modeField}
    ${blockIPv6}
    ${blockReconnecting}
    ${managed.has("route_mode") ? "" : routesField}
  </div>
</section>`;
  const start = `<section class="ae-card" aria-labelledby="c-start"><header class="ae-card__header"><h2 class="ae-card__title" id="c-start">Startup</h2></header><div class="ae-card__body">${toggle("launch", "Launch at login", st?.launch_at_login)}</div></section>`;
  const install = st?.app_update ? `<button class="ae-btn ae-btn--primary ae-btn--sm" type="button" data-act="install-update">Install update</button>` : "";
  const updates = `<section class="ae-card" aria-labelledby="c-upd"><header class="ae-card__header"><h2 class="ae-card__title" id="c-upd">Updates</h2></header>
  <div class="ae-card__body">${toggle("auto", "Check for updates automatically", st?.auto_update_check, "Once a day.")}${st?.release_candidates == null ? "" : toggle("rc", "Get release candidates", st.release_candidates, "Test versions before they are released.")}</div>
  <footer class="ae-card__footer"><p>Version ${esc(st?.version ?? "")}. <span id="upd" role="status">${updateStatus(st ?? {})}</span></p><div class="ae-card__actions">${install}<button class="ae-btn ae-btn--ghost ae-btn--sm" type="button" data-act="check-update">${icon("refresh")}Check now</button></div></footer></section>`;
  const advanced = `<section class="ae-card" aria-labelledby="c-adv"><header class="ae-card__header"><h2 class="ae-card__title" id="c-adv">Advanced</h2></header>
  <div class="ae-card__body ae-stack">
    ${alert(serverError)}
    <div class="ae-field"><label class="ae-label" for="server">Admin server</label>
      <form class="ae-input-group" id="set-server"><input class="ae-input ae-input--mono" id="server" name="server" type="url" value="${esc(s.admin_url)}" required aria-describedby="server-h"><button class="ae-btn ae-btn--ghost" type="submit">Save</button></form>
      <span class="ae-help" id="server-h">Where LANRoam signs in. Change it only if you were given another address. Sign out of your networks first.</span></div>
  </div>
</section>`;
  return shell(s, `${header("Settings", "Changes apply straight away.")}${routing}${start}${updates}${advanced}`);
}

const formatAttr = ([k, v]) => `${k}=${v === "" || /[\s"=]/.test(v) ? JSON.stringify(v) : v}`;
const logMsg = (l) => {
  const attrs = l.attrs ? Object.entries(l.attrs).map(formatAttr).join(" ") : "";
  return attrs ? `${l.msg} ${attrs}` : l.msg;
};
const logLine = (l, i) =>
  `<div class="ae-log-viewer__line" data-level="${esc(l.level)}" data-n="${i + 1}"><span class="ae-log-viewer__time">${esc(l.time)}</span><span class="ae-log-viewer__level">${esc(l.level)}</span><span class="ae-log-viewer__src">lanroamd</span><span class="ae-log-viewer__msg">${esc(logMsg(l))}</span></div>`;

const diagMeta = (n) => {
  const parts = [];
  if (n.state === "connecting") parts.push(connectingLabel(n));
  else if (n.lan_ipv4 || n.lan_ipv6) parts.push(`LAN ${n.lan_ipv4 || n.lan_ipv6}`);
  else if (n.degraded) parts.push("Cleanup pending");
  else if (n.state !== "connected") parts.push("Not connected");
  if (n.mac_address) parts.push(`MAC ${n.mac_address}`);
  if (n.address) parts.push(`WireGuard ${n.address}`);
  return parts.map(esc).join(" · ");
};

function diagnostics(s) {
  const chips = LEVELS.map((l) => `<button class="ae-log-viewer__chip" type="button" data-level="${l}" data-ae-log-level="${l}" aria-pressed="true">${l[0].toUpperCase()}${l.slice(1)}</button>`).join("");
  const rows = [
    `<li><div class="ae-list__item"><span class="ae-list__body"><span class="ae-list__title">Daemon</span><span class="ae-list__meta">lanroamd ${esc(s.version)} · ${esc(s.socket)}</span></span><span class="ae-list__trail"><span class="ae-status ae-status--online">Running</span></span></div></li>`,
    ...s.networks.map(
      (n) =>
        `<li><div class="ae-list__item"><span class="ae-list__body"><span class="ae-list__title">${esc(n.name)}</span><span class="ae-list__meta">${diagMeta(n)}</span></span><span class="ae-list__trail">${statusBadge(netStatus(n))}</span></div></li>`,
    ),
  ].join("");
  const log = `<div class="ae-log-viewer" data-ae-log-viewer data-wrap="true" style="--ae-log-height:340px" role="region" aria-label="Log viewer">
  <div class="ae-log-viewer__bar"><div class="ae-log-viewer__filters" role="group" aria-label="Levels">${chips}</div>
  <input class="ae-input ae-input--sm ae-log-viewer__search" type="search" placeholder="Search logs" aria-label="Search logs" data-ae-log-search>
  <div class="ae-log-viewer__tools"><button class="ae-btn ae-btn--ghost ae-btn--sm" type="button" aria-pressed="true" data-ae-log-wrap>Wrap</button></div></div>
  <div class="ae-log-viewer__body" tabindex="0" role="log" aria-label="Log lines">${logs.map(logLine).join("")}</div></div>`;
  return shell(s, `${header("Diagnostics", "", `<button class="ae-btn ae-btn--ghost" type="button" data-act="export-diag">${icon("download")}Export diagnostics</button>`)}${note(notice)}${alert(error)}<ul class="ae-list" aria-label="Status">${rows}</ul>${log}`);
}

function view(s) {
  if (s.daemon !== "ok") return win(daemonMissing(s));
  if (s.signin.phase === "waiting") return win(waiting(s));
  if (s.signin.phase === "confirm") return win(confirmSignIn(s));
  if (!s.signed_in) return win(signIn(s));
  if (page === "settings") return settingsPage(s);
  if (page === "diagnostics") return diagnostics(s);
  return networks(s);
}

// What the person has typed or filtered lives in the DOM, so a re-render carries it over.
const FIELDS = ["#server", "#route", "[data-ae-log-search]"];
let shownPage = "";

const fields = () =>
  FIELDS.flatMap((selector) => {
    const el = root.querySelector(selector);
    if (!el) return [];
    return [{ selector, el, network: el.form?.dataset.networkId, focused: el === document.activeElement, selection: [el.selectionStart, el.selectionEnd, el.selectionDirection] }];
  });

function restoreFields(before) {
  for (const now of fields()) {
    const old = before.find((f) => f.selector === now.selector && f.network === now.network);
    if (!old || now.el.disabled) continue;
    if (old.el.value !== old.el.defaultValue) now.el.value = old.el.value;
    if (!old.focused) continue;
    now.el.focus({ preventScroll: true });
    now.el.setSelectionRange(...old.selection);
  }
}

const logFilters = () => {
  const log = root.querySelector("[data-ae-log-viewer]");
  return log && { log, wrap: log.querySelector("[data-ae-log-wrap]"), levels: [...log.querySelectorAll("[data-ae-log-level]")] };
};

function restoreLogFilters(before) {
  const now = logFilters();
  if (!before || !now) return;
  now.levels.forEach((chip, i) => chip.setAttribute("aria-pressed", before.levels[i].getAttribute("aria-pressed")));
  now.log.dataset.wrap = before.wrap.getAttribute("aria-pressed");
}

// Once its text is saved, a field shows what the service reports again.
function settle(id, sent) {
  const el = document.getElementById(id);
  if (el?.value === sent) el.defaultValue = sent;
}

function render() {
  if (!state) return;
  const html = view(state);
  if (html === shown) return;
  const before = fields();
  const filters = logFilters();
  const top = shownPage === page ? root.querySelector(".lr-main")?.scrollTop : 0;
  shown = html;
  shownPage = page;
  root.innerHTML = html;
  const main = root.querySelector(".lr-main");
  if (main && top) main.scrollTop = top;
  restoreFields(before);
  restoreLogFilters(filters);
  window.AE?.init?.();
  initLogs();
}

let generation = 0;
let refreshing = 0;

async function refresh() {
  refreshing++;
  try {
    await load();
  } finally {
    refreshing--;
  }
}

async function load() {
  const mine = ++generation;
  const next = await call("get_state");
  const want = await call("take_page");
  if (want) {
    page = want;
    routingNetId = "";
    // The request is taken only once, so a refresh that was overtaken still has to show it.
    if (mine !== generation) return load();
  }
  const on = next.daemon === "ok" ? page : "";
  const nextSettings = on === "settings" ? await call("get_settings") : settings;
  const nextLogs = on === "diagnostics" ? await call("get_logs") : logs;
  if (mine !== generation) return;
  state = next;
  settings = nextSettings;
  logs = nextLogs;
  render();
}

const SETTING_CMDS = { launch: "set_launch_at_login", auto: "set_auto_update", rc: "set_release_candidates" };

const SIMPLE_CMDS = {
  "sign-in": "sign_in",
  cancel: "cancel_sign_in",
  "confirm-sign-in": "confirm_sign_in",
  "decline-sign-in": "decline_sign_in",
  reopen: "reopen_browser",
  "sign-in-again": "sign_in_again",
  connect: "connect",
  disconnect: "disconnect",
  "sign-out": "sign_out",
  "install-update": "install_update",
  "install-service": "install_service",
};

const AFTER_DISCONNECT = { "disconnect-update": "install_update", "disconnect-sign-in": "sign_in_again" };
// Actions that share a value here run one at a time.
const ONCE = {
  "sign-in": "sign-in",
  "sign-in-again": "sign-in",
  "disconnect-sign-in": "sign-in",
  "confirm-sign-in": "answer",
  "decline-sign-in": "answer",
  "install-update": "update",
  "disconnect-update": "update",
};
const busy = new Set();

async function act(name, id) {
  const group = ONCE[name];
  if (!group) return run(name, id);
  if (busy.has(group)) return;
  busy.add(group);
  try {
    await run(name, id);
  } finally {
    busy.delete(group);
  }
}

async function run(name, id) {
  generation++;
  error = "";
  try {
    if (name === "refresh") return await refresh();
    if (name === "page") {
      page = id;
      notice = checked = routingNetId = "";
      return await refresh();
    }
    if (name === "set-mode") {
      const payload = { network_id: id.network_id, mode: id.mode, routes: id.routes };
      if (id.local_ipv6 != null) payload.local_ipv6 = id.local_ipv6;
      if (id.block_reconnecting != null) payload.block_reconnecting = id.block_reconnecting;
      await call("set_mode", payload);
      if (id.typed) settle("route", id.typed);
    } else if (name === "remove-route") {
      const net = state.networks.find((n) => n.id === id.network_id);
      if (net) await call("set_mode", { network_id: net.id, mode: "subnet", routes: net.routes.filter((r) => r !== id.route) });
    } else if (name === "set-setting") {
      await call(SETTING_CMDS[id.key], { enabled: id.enabled });
      if (id.key === "rc") checked = "";
    } else if (name === "check-update") {
      const v = await call("check_update");
      checked = v ? "An update is available." : "";
    } else if (name === "export-diag") {
      notice = `Saved to ${await call("export_diag")}`;
    } else if (AFTER_DISCONNECT[name]) {
      await call("disconnect", {});
      await call(AFTER_DISCONNECT[name], id ? { network: id } : {});
    } else if (SIMPLE_CMDS[name]) {
      const target = name === "connect" && state.networks.find((n) => n.id === id);
      if (target) {
        target.state = "connecting";
        render();
      }
      await call(SIMPLE_CMDS[name], id ? { network: id } : {});
    }
  } catch (e) {
    error = String(e);
  }
  shown = "";
  await refresh();
}

root.addEventListener("change", (e) => {
  const el = e.target;
  if (el.name === "routing-network") {
    routingNetId = el.value;
    error = "";
    render();
  } else if (el.name === "mode" && el.dataset.networkId) {
    act("set-mode", { network_id: el.dataset.networkId, mode: el.value, routes: [] });
  } else if (el.name === "reconnect-block" && el.dataset.networkId) {
    act("set-mode", { network_id: el.dataset.networkId, mode: "full", routes: [], block_reconnecting: el.checked });
  } else if (el.name === "ipv6-block" && el.dataset.networkId) {
    act("set-mode", { network_id: el.dataset.networkId, mode: "full", routes: [], local_ipv6: el.checked ? "block" : "allow" });
  } else if (el.dataset.setting) {
    act("set-setting", { key: el.dataset.setting, enabled: el.checked });
  }
});

root.addEventListener("submit", async (e) => {
  if (e.target.id === "set-server") {
    e.preventDefault();
    const url = e.target.server.value;
    try {
      await call("set_admin_server", { url });
      settle("server", url);
      serverError = "";
    } catch (err) {
      serverError = String(err);
    }
    shown = "";
    return refresh();
  }
  if (e.target.id !== "add-route") return;
  e.preventDefault();
  const typed = e.target.route.value;
  const v = typed.trim();
  const net = state.networks.find((n) => n.id === e.target.dataset.networkId);
  if (v && net) act("set-mode", { network_id: net.id, mode: "subnet", routes: [...net.routes, v], typed });
});

root.addEventListener("click", (e) => {
  const el = e.target.closest("[data-act]");
  if (!el || el.disabled) return;
  e.preventDefault();
  if (el.closest("[popover]")) el.closest("[popover]").hidePopover();
  const payload = el.dataset.act === "remove-route" ? { network_id: el.dataset.networkId, route: el.dataset.id } : el.dataset.id;
  act(el.dataset.act, payload);
});

// A poll gives way to an action's refresh: overtaking it would let a second click through before the result shows.
const poll = () => setTimeout(() => (refreshing ? poll() : refresh().catch(() => {}).finally(poll)), 1500);
refresh()
  .catch((e) => (root.textContent = String(e)))
  .finally(poll);
