/* Applied Entropy behaviour. Optional, no dependencies. Menus, modals, drawers, accordions and tooltips
   work without it; this adds keyboard support, anchoring fallback and the data-ae-* hooks below. */
(() => {
  const root = document.documentElement;
  const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];
  const flip = (el, attr) => el.setAttribute(attr, String(el.getAttribute(attr) !== "true"));
  const lang = () => (!root.lang || root.lang === "en" ? "en-GB" : root.lang);
  const nf = n => n.toLocaleString(lang());
  const smooth = () => matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";
  const once = (el, key) => { if (el.dataset[key]) return false; el.dataset[key] = "1"; return true; };
  const registry = [];

  // Theme: <button data-ae-theme-toggle>; persists to localStorage("ae-theme").
  const isDark = () => root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  // Pressed state only on plain buttons; a menu or palette item that switches theme is an action.
  const syncTheme = () => $$("button[data-ae-theme-toggle]:not([role], .ae-command__item)").forEach(b => b.setAttribute("aria-pressed", String(isDark())));
  try { const t = localStorage.getItem("ae-theme"); if (t) root.dataset.theme = t; } catch {}
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", syncTheme);

  const anchors = CSS.supports("anchor-name: --a");
  let anchorId = 0;
  const place = (pop, invoker) => {
    const r = invoker.getBoundingClientRect(), p = pop.getBoundingClientRect();
    const end = pop.matches(".ae-menu--end, .ae-popover--end");
    let left = end ? r.right - p.width : r.left;
    left = Math.max(8, Math.min(left, innerWidth - p.width - 8));
    let top = r.bottom + 6;
    if (top + p.height > innerHeight - 8 && r.top - p.height - 6 > 8) top = r.top - p.height - 6;
    Object.assign(pop.style, { position: "fixed", margin: "0", inset: "auto", top: `${top}px`, left: `${left}px` });
  };
  const wire = invoker => {
    const pop = document.getElementById(invoker.getAttribute("popovertarget"));
    if (!pop || pop.dataset.aeWired || pop.matches("dialog, .ae-toasts, .ae-context-menu")) return;
    pop.dataset.aeWired = "1";
    if (anchors) {
      const name = `--ae-anchor-${++anchorId}`;
      invoker.style.anchorName = name;
      pop.style.positionAnchor = name;
    }
    pop.addEventListener("toggle", e => {
      invoker.setAttribute("aria-expanded", String(e.newState === "open"));
      if (e.newState !== "open") return;
      if (!anchors) place(pop, invoker);
      pop.querySelector('[role^="menuitem"]:not([aria-disabled="true"]), [autofocus]')?.focus();
    });
  };

  const wireLatePopover = e => { const i = e.target.closest?.("[popovertarget]"); if (i) wire(i); };
  document.addEventListener("click", wireLatePopover, true);

  // Menus: arrow keys, Home/End and type-ahead inside [role=menu].
  const menuKeys = e => {
    const menu = e.target.closest('[role="menu"]');
    if (!menu) return;
    const items = $$('[role^="menuitem"]:not([aria-disabled="true"]):not([hidden])', menu);
    const i = items.indexOf(document.activeElement);
    const go = n => { e.preventDefault(); items[(n + items.length) % items.length]?.focus(); };
    if (e.key === "ArrowDown") go(i + 1);
    else if (e.key === "ArrowUp") go(i - 1);
    else if (e.key === "Home") go(0);
    else if (e.key === "End") go(items.length - 1);
    else if (e.key.length === 1 && /\S/.test(e.key)) {
      const hit = items.findIndex((el, j) => j > i && el.textContent.trim().toLowerCase().startsWith(e.key.toLowerCase()));
      if (hit >= 0) go(hit);
    }
  };

  // Tabs: [role=tablist] > [role=tab][aria-controls]; automatic activation.
  const selectTab = tab => {
    const list = tab.closest('[role="tablist"]');
    if (!list) return;
    $$('[role="tab"]', list).forEach(t => {
      const on = t === tab;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;
      const panel = document.getElementById(t.getAttribute("aria-controls"));
      if (panel) panel.hidden = !on;
    });
  };
  const tabKeys = e => {
    const tab = e.target.closest('[role="tab"]');
    if (!tab) return;
    const list = tab.closest('[role="tablist"]');
    const tabs = $$('[role="tab"]:not([aria-disabled="true"])', list);
    const vertical = list.getAttribute("aria-orientation") === "vertical";
    const keys = vertical ? ["ArrowUp", "ArrowDown"] : ["ArrowLeft", "ArrowRight"];
    let i = tabs.indexOf(tab);
    if (e.key === keys[0]) i--; else if (e.key === keys[1]) i++;
    else if (e.key === "Home") i = 0; else if (e.key === "End") i = tabs.length - 1;
    else return;
    e.preventDefault();
    const next = tabs[(i + tabs.length) % tabs.length];
    next.focus();
    selectTab(next);
  };

  // Toasts: AE.toast({ title, message, tone: "success"|"warning"|"danger"|"info", timeout }).
  const MAX_TOASTS = 4;
  const toast = ({ title = "", message = "", tone = "info", timeout = 5000 } = {}) => {
    let region = document.querySelector(".ae-toasts");
    if (!region) {
      region = Object.assign(document.createElement("div"), { className: "ae-toasts" });
      region.setAttribute("role", "status");
      region.setAttribute("aria-live", "polite");
      region.popover = "manual";
      document.body.append(region);
    }
    // Re-show to rise above any open modal in the top layer.
    if (region.popover) { if (region.matches(":popover-open")) region.hidePopover(); region.showPopover(); }
    const icons = { success: "circle-check", warning: "alert-triangle", danger: "alert-circle", info: "info-circle" };
    if (!(tone in icons)) tone = "info";
    const icon = icons[tone];
    while (region.children.length >= MAX_TOASTS) region.firstElementChild.remove();
    const el = document.createElement("div");
    el.className = `ae-toast ae-toast--${tone}`;
    el.innerHTML = `<i class="ae-i ae-i-${icon}" aria-hidden="true"></i><div class="ae-toast__body"><strong></strong><p></p></div>` +
      `<button class="ae-btn ae-btn--icon ae-btn--sm ae-btn--quiet" type="button" aria-label="Dismiss"><i class="ae-i ae-i-x" aria-hidden="true"></i></button>`;
    el.querySelector("strong").textContent = title;
    el.querySelector("p").textContent = message;
    if (!message) el.querySelector("p").remove();
    const close = () => {
      el.dataset.leaving = "";
      setTimeout(() => { el.remove(); if (!region.children.length && region.popover) region.hidePopover(); }, 200);
    };
    el.querySelector("button").addEventListener("click", close);
    region.append(el);
    let timer;
    const arm = () => { clearTimeout(timer); if (timeout) timer = setTimeout(close, timeout); };
    el.addEventListener("pointerenter", () => clearTimeout(timer));
    el.addEventListener("focusin", () => clearTimeout(timer));
    el.addEventListener("pointerleave", arm);
    el.addEventListener("focusout", arm);
    arm();
    return close;
  };

  // Filter: <input data-ae-filter="list-id"> hides [data-ae-filter-item] children that don't match.
  const filter = input => {
    const list = document.getElementById(input.dataset.aeFilter);
    if (!list) return;
    const q = input.value.trim().toLowerCase();
    let shown = 0;
    $$("[data-ae-filter-item]", list).forEach(item => {
      const hit = item.textContent.toLowerCase().includes(q);
      item.hidden = !hit;
      shown += hit;
    });
    const empty = list.querySelector("[data-ae-filter-empty]");
    if (empty) empty.hidden = shown > 0;
  };

  // Counter: <textarea data-ae-counter="out-id" data-max="280">.
  const count = el => {
    const out = document.getElementById(el.dataset.aeCounter), max = +el.dataset.max, n = [...el.value].length, over = max > 0 && n > max;
    if (out) {
      out.textContent = !(max > 0) ? nf(n) : over ? `${nf(n - max)} over` : `${nf(n)} / ${nf(max)}`;
      out.toggleAttribute("data-over", over);
    }
    el.setAttribute("aria-invalid", String(over));
  };
  // Range: paints the fill and updates <output for="id">.
  const range = r => {
    const span = (r.max || 100) - (r.min || 0);
    r.style.setProperty("--ae-range-pos", `${span > 0 ? ((r.value - (r.min || 0)) / span) * 100 : 0}%`);
    const out = document.querySelector(`output[for="${r.id}"]`);
    if (out) out.textContent = `${r.value} ${r.dataset.unit ?? ""}`.trim();
  };
  // Check all: <input type=checkbox data-ae-check-all="group-id">; indeterminate when some are checked.
  const syncAll = all => {
    const group = document.getElementById(all.dataset.aeCheckAll);
    const kids = group ? $$("input[type=checkbox]:not([data-ae-check-all])", group) : [];
    const on = kids.filter(k => k.checked).length;
    all.checked = kids.length > 0 && on === kids.length;
    all.indeterminate = on > 0 && on < kids.length;
  };
  // Bulk table: <table data-ae-bulk="bar-id"> with a header checkbox and one per row; bar shows [data-count].
  const syncBulk = table => {
    const bar = document.getElementById(table.dataset.aeBulk), all = table.querySelector("thead input[type=checkbox]");
    const rows = $$("tbody input[type=checkbox]", table), n = rows.filter(r => r.checked).length;
    if (all) {
      all.checked = rows.length > 0 && n === rows.length;
      all.indeterminate = n > 0 && n < rows.length;
    }
    if (!bar) return;
    bar.hidden = n === 0;
    const label = bar.querySelector("[data-count]");
    if (label) label.textContent = `${nf(n)} selected`;
  };
  // Sort: <table data-ae-sortable>, th[aria-sort] > button.ae-table__sort; cells may carry data-sort.
  const sort = th => {
    const table = th.closest("table"), col = th.cellIndex;
    const dir = th.getAttribute("aria-sort") === "ascending" ? "descending" : "ascending";
    $$("th[aria-sort]", table).forEach(h => {
      h.setAttribute("aria-sort", "none");
      const i = h.querySelector(".ae-i"); if (i) i.className = "ae-i ae-i--sm ae-i-arrows-sort";
    });
    th.setAttribute("aria-sort", dir);
    const icon = th.querySelector(".ae-i"); if (icon) icon.className = `ae-i ae-i--sm ae-i-sort-${dir}`;
    const value = row => { const c = row.cells[col]; return c ? c.dataset.sort ?? c.textContent.trim() : ""; };
    const wholeCellNumber = v => (/^[-+]?[\d,]*\.?\d+$/.test(v) ? Number(v.replace(/,/g, "")) : NaN);
    const body = table.tBodies[0];
    if (!body) return;
    body.append(...[...body.rows].sort((a, b) => {
      const x = value(a), y = value(b), n = wholeCellNumber(x), m = wholeCellNumber(y);
      const order = isNaN(n) || isNaN(m) ? x.localeCompare(y, lang(), { numeric: true }) : n - m;
      return dir === "ascending" ? order : -order;
    }));
  };

  document.addEventListener("click", e => {
    const t = e.target;
    if (t.closest("[data-ae-theme-toggle]")) {
      root.dataset.theme = isDark() ? "light" : "dark";
      try { localStorage.setItem("ae-theme", root.dataset.theme); } catch {}
      syncTheme();
    }
    const tab = t.closest('[role="tab"]');
    if (tab && tab.getAttribute("aria-disabled") !== "true") selectTab(tab);
    // Toggle: <button data-ae-toggle="id" aria-expanded="false"> sets [data-open] on the target.
    const toggle = t.closest("[data-ae-toggle]");
    if (toggle) {
      const open = toggle.getAttribute("aria-expanded") !== "true";
      toggle.setAttribute("aria-expanded", String(open));
      document.getElementById(toggle.dataset.aeToggle)?.toggleAttribute("data-open", open);
    }
    // Press: <button data-ae-press aria-pressed="false">; exclusive inside [data-ae-press-group].
    const press = t.closest("[data-ae-press]:not(:disabled)");
    if (press) {
      const group = press.closest("[data-ae-press-group]");
      if (group) $$("[data-ae-press]", group).forEach(b => b.setAttribute("aria-pressed", String(b === press)));
      else flip(press, "aria-pressed");
    }
    const check = t.closest('[role="menuitemcheckbox"], [role="menuitemradio"]');
    if (check && check.getAttribute("aria-disabled") !== "true") {
      if (check.getAttribute("role") === "menuitemradio")
        $$('[role="menuitemradio"]', check.parentElement).forEach(r => r.setAttribute("aria-checked", String(r === check)));
      else flip(check, "aria-checked");
    }
    // Reveal: <button data-ae-reveal="input-id" aria-pressed="false"> shows or hides a password.
    const reveal = t.closest("[data-ae-reveal]");
    if (reveal) {
      const input = document.getElementById(reveal.dataset.aeReveal), show = input?.type === "password";
      if (input) {
        input.type = show ? "text" : "password";
        reveal.setAttribute("aria-pressed", String(show));
        reveal.setAttribute("aria-label", show ? "Hide password" : "Show password");
      }
    }
    // Dismiss: <button data-ae-dismiss=".ae-alert"> hides its nearest matching ancestor.
    const dis = t.closest("[data-ae-dismiss]");
    if (dis) { const el = dis.closest(dis.dataset.aeDismiss); if (el) el.hidden = true; }
    const copy = t.closest("[data-ae-copy]");
    if (copy) {
      const src = document.getElementById(copy.dataset.aeCopy);
      // Clipboard access can be denied (insecure context, no permission); the button then stays unchanged.
      navigator.clipboard?.writeText(src ? src.textContent : copy.dataset.aeCopy).then(() => {
        if (copy.dataset.copied !== undefined) return;
        const label = copy.getAttribute("aria-label");
        copy.setAttribute("aria-label", "Copied");
        copy.dataset.copied = "";
        setTimeout(() => { copy.setAttribute("aria-label", label ?? "Copy"); delete copy.dataset.copied; }, 1500);
      }, () => {});
    }
    const sorter = t.closest("table[data-ae-sortable] th[aria-sort] .ae-table__sort");
    if (sorter) sort(sorter.closest("th"));
    // Close a <dialog> on backdrop click when it opts in.
    if (t instanceof HTMLDialogElement && t.matches("[data-ae-light-dismiss]")) t.close();
    // Invoker commands fallback for browsers without command/commandfor.
    const cmd = t.closest("button[commandfor]");
    if (cmd && !("command" in HTMLButtonElement.prototype)) {
      const d = document.getElementById(cmd.getAttribute("commandfor"));
      const c = cmd.getAttribute("command");
      if (c === "show-modal") d?.showModal(); else if (c === "close") d?.close(); else if (c === "request-close") d?.requestClose?.() ?? d?.close();
    }
    const tm = t.closest("[data-ae-toast]");
    if (tm) { try { toast(JSON.parse(tm.dataset.aeToast)); } catch { toast({ title: tm.dataset.aeToast }); } }
    // Menu items close their popover when chosen; checkable ones stay open.
    const item = t.closest('[role="menuitem"]');
    if (item && item.getAttribute("aria-disabled") !== "true") item.closest("[popover]")?.hidePopover();
  });

  document.addEventListener("keydown", e => {
    if (!e.key) return; // autofill dispatches keydown without a key
    menuKeys(e);
    tabKeys(e);
    // Escape closes whatever a data-ae-toggle opened, and returns focus to the toggle.
    if (e.key === "Escape") {
      $$('[data-ae-toggle][aria-expanded="true"]').forEach(b => { b.click(); b.focus(); });
      $$(".ae-tooltip-host:hover, .ae-tooltip-host:focus-within").forEach(h => h.setAttribute("data-ae-dismissed", ""));
    }
    // Hotkey: <dialog data-ae-hotkey="k"> opens with Cmd/Ctrl + that key.
    if ((e.metaKey || e.ctrlKey) && !e.altKey) {
      const d = document.querySelector(`dialog[data-ae-hotkey="${CSS.escape(e.key.toLowerCase())}"]`);
      if (d) { e.preventDefault(); d.open ? d.close() : d.showModal(); }
    }
    // Command palette: arrow keys move between the search box and visible results; Enter in the box runs the first.
    const palette = e.target.closest(".ae-command");
    if (palette && e.key === "Enter" && e.target.matches(".ae-command__input")) {
      const first = palette.querySelector(".ae-command__item:not([hidden])");
      if (first) { e.preventDefault(); first.click(); }
    }
    if (palette && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
      const els = [palette.querySelector(".ae-command__input"), ...$$(".ae-command__item:not([hidden])", palette)];
      const i = els.indexOf(document.activeElement) + (e.key === "ArrowDown" ? 1 : -1);
      e.preventDefault();
      els[Math.max(0, Math.min(els.length - 1, i))]?.focus();
    }
  });

  // Escape-dismissed tooltips come back once the pointer and focus have left.
  for (const type of ["pointerout", "focusout"]) document.addEventListener(type, e => {
    const host = e.target.closest?.(".ae-tooltip-host[data-ae-dismissed]");
    if (host) requestAnimationFrame(() => { if (!host.matches(":hover, :focus-within")) host.removeAttribute("data-ae-dismissed"); });
  });

  document.addEventListener("input", e => {
    const t = e.target;
    if (t.matches("[data-ae-filter]")) filter(t);
    if (t.matches("[data-ae-counter]")) count(t);
    if (t.matches("input[type=range]")) range(t);
    // Typed confirmation: <input data-ae-confirm="lancache-01"> enables its dialog's [data-ae-confirm-action].
    if (t.matches("[data-ae-confirm]")) { const go = t.closest("dialog, form")?.querySelector("[data-ae-confirm-action]"); if (go) go.disabled = t.value !== t.dataset.aeConfirm; }
  });

  document.addEventListener("change", e => {
    const t = e.target;
    if (t.matches("[data-ae-check-all]")) {
      const group = document.getElementById(t.dataset.aeCheckAll);
      if (group) $$("input[type=checkbox]:not([data-ae-check-all])", group).forEach(k => { k.checked = t.checked; });
      t.indeterminate = false;
    }
    $$("[data-ae-check-all]").forEach(all => { if (document.getElementById(all.dataset.aeCheckAll)?.contains(t)) syncAll(all); });
    const bulk = t.closest("table[data-ae-bulk]");
    if (bulk) {
      if (t.closest("thead")) $$("tbody input[type=checkbox]", bulk).forEach(r => { r.checked = t.checked; });
      syncBulk(bulk);
    }
    const zone = t.closest(".ae-dropzone");
    const status = zone?.querySelector(".ae-dropzone__status");
    if (zone && t.files) {
      const problem = fileProblem(t);
      zone.querySelector(".ae-error")?.remove();
      t.removeAttribute("aria-invalid");
      if (problem) {
        t.value = "";
        t.setAttribute("aria-invalid", "true");
        const err = document.createElement("span");
        err.className = "ae-error";
        err.setAttribute("role", "alert");
        err.innerHTML = '<i class="ae-i ae-i-alert-circle" aria-hidden="true"></i>';
        err.append(problem);
        zone.append(err);
      }
      if (status) status.textContent = problem ? "" : [...t.files].map(f => `${f.name} (${nf(Math.ceil(f.size / 1024))} KB)`).join(", ");
    }
  });

  // Dropzone limits on the file input: accept (checked on drop too), data-max-size="8 MB", data-max-files="3".
  const bytes = str => {
    const m = /^([\d.]+)\s*(b|kb|mb|gb)?$/i.exec((str ?? "").trim());
    return m ? +m[1] * 1024 ** ["b", "kb", "mb", "gb"].indexOf((m[2] ?? "b").toLowerCase()) : Infinity;
  };
  const acceptable = (file, accept) => {
    const tokens = accept.toLowerCase().split(",").map(x => x.trim()).filter(Boolean);
    return !tokens.length || tokens.some(x => x.startsWith(".") ? file.name.toLowerCase().endsWith(x) : x.endsWith("/*") ? file.type.startsWith(x.slice(0, -1)) : file.type === x);
  };
  const fileProblem = input => {
    const files = [...input.files];
    const max = +input.dataset.maxFiles;
    if (max && files.length > max) return `Choose up to ${max} ${max === 1 ? "file" : "files"}. You chose ${files.length}.`;
    const bad = files.find(f => !acceptable(f, input.accept));
    if (bad) return `${bad.name} is not an accepted file type. Use ${input.accept.split(",").map(x => x.trim()).join(", ")}.`;
    const big = files.find(f => f.size > bytes(input.dataset.maxSize));
    if (big) return `${big.name} is over the ${input.dataset.maxSize} limit. Choose a smaller file.`;
    return "";
  };

  // Dropzone highlight while a file is dragged over it.
  for (const [type, on] of [["dragenter", true], ["dragover", true], ["dragleave", false], ["drop", false]])
    document.addEventListener(type, e => e.target.closest?.(".ae-dropzone")?.toggleAttribute("data-dragover", on));

  // Drop target: <div class="ae-drop-target" data-ae-drop="dropzone-id" data-drop-label="Drop to upload"> forwards dropped files.
  const hasFiles = e => [...(e.dataTransfer?.types ?? [])].includes("Files");
  const dropTarget = e => e.target.closest?.("[data-ae-drop]");
  document.addEventListener("dragover", e => {
    const t = dropTarget(e);
    if (!t || !hasFiles(e) || e.target.closest(".ae-dropzone")) return;
    e.preventDefault();
    t.setAttribute("data-dragover", "");
  });
  document.addEventListener("dragleave", e => {
    const t = dropTarget(e);
    if (t && !t.contains(e.relatedTarget)) t.removeAttribute("data-dragover");
  });
  document.addEventListener("drop", e => {
    const t = dropTarget(e);
    if (!t) return;
    t.removeAttribute("data-dragover");
    if (e.target.closest(".ae-dropzone") || !hasFiles(e)) return;
    e.preventDefault();
    const input = document.getElementById(t.dataset.aeDrop)?.querySelector("input[type=file]");
    if (!input) return;
    input.files = e.dataTransfer.files;
    input.dispatchEvent(new Event("change", { bubbles: true }));
  });

  // Context menu: <div data-ae-context-menu="menu-id"> opens that popover at the pointer.
  document.addEventListener("contextmenu", e => {
    const area = e.target.closest("[data-ae-context-menu]");
    if (!area) return;
    const menu = document.getElementById(area.dataset.aeContextMenu);
    if (!menu) return;
    e.preventDefault();
    const prev = document.activeElement;
    if (menu.matches(":popover-open")) menu.hidePopover();
    // Manual popover: an auto one is light-dismissed by the release of the same right-click that opened it.
    menu.popover = "manual";
    menu.showPopover();
    const outside = ev => { if (!menu.contains(ev.target)) menu.hidePopover(); };
    const esc = ev => { if (ev.key === "Escape") { menu.hidePopover(); area.focus(); } };
    setTimeout(() => { document.addEventListener("pointerdown", outside); document.addEventListener("keydown", esc); });
    addEventListener("scroll", () => menu.hidePopover(), { once: true, capture: true });
    const cleanup = ev => {
      if (ev.newState !== "closed") return;
      document.removeEventListener("pointerdown", outside);
      document.removeEventListener("keydown", esc);
      menu.removeEventListener("toggle", cleanup);
      if (menu.contains(document.activeElement) || document.activeElement === document.body) prev?.isConnected && prev.focus?.();
    };
    menu.addEventListener("toggle", cleanup);
    const { width, height } = menu.getBoundingClientRect();
    // Keyboard-opened (Shift+F10, menu key) events have no pointer position: open at the area's corner.
    const r = area.getBoundingClientRect(), keyboard = e.clientX === 0 && e.clientY === 0;
    const x = keyboard ? r.left + 16 : e.clientX, y = keyboard ? r.top + 16 : e.clientY;
    menu.style.left = `${Math.max(8, Math.min(x, innerWidth - width - 8))}px`;
    menu.style.top = `${Math.max(8, Math.min(y, innerHeight - height - 8))}px`;
    menu.querySelector('[role="menuitem"]')?.focus();
  });

  // Reset filters and typed confirmations when their dialog closes.
  document.addEventListener("close", e => {
    $$("[data-ae-filter], [data-ae-confirm]", e.target).forEach(i => { i.value = ""; i.dispatchEvent(new Event("input", { bubbles: true })); });
  }, true);

  // Scrollspy: <nav data-ae-spy="scroller-id"> (or data-ae-spy="" for the page) marks the visible section's link.
  const spy = nav => {
    if (!once(nav, "aeSpyInit")) return;
    const pane = nav.dataset.aeSpy ? document.getElementById(nav.dataset.aeSpy) : null;
    const links = $$("a[href^='#']", nav);
    const io = new IntersectionObserver(es => es.forEach(en => {
      if (!en.isIntersecting) return;
      links.forEach(l => l.toggleAttribute("aria-current", l.hash === "#" + en.target.id));
      links.find(l => l.hasAttribute("aria-current"))?.setAttribute("aria-current", "location");
    }), { root: pane, rootMargin: "0px 0px -70% 0px" });
    links.forEach(l => { const s = document.getElementById(l.hash.slice(1)); if (s) io.observe(s); });
  };

  // Collapsible sidebar: <div class="ae-app" data-ae-rail-key="app-name"> with a [data-ae-rail-toggle] button. The "[" key
  // toggles, hovering or keyboard-focusing the rail peeks it open over the content, Esc closes it. The choice is
  // remembered in localStorage("ae-rail:<key>"). The CSS decides what is collapsed; --ae-rail-on on the sidebar reports it.
  const railSide = app => app.querySelector(".ae-app__sidebar");
  const railOn = app => getComputedStyle(railSide(app)).getPropertyValue("--ae-rail-on").trim() === "1";
  const peekable = app => !app.classList.contains("ae-app--rail-nopeek");
  const peekTimers = new WeakMap();
  const later = (app, ms, fn) => { clearTimeout(peekTimers.get(app)); peekTimers.set(app, setTimeout(fn, ms)); };
  const RAIL_AUTO_MIN = 860, RAIL_AUTO_MAX = 1280;
  const syncRail = app => {
    if (app.classList.contains("ae-app--rail-auto")) {
      const w = app.clientWidth;
      app.toggleAttribute("data-rail-auto", w > RAIL_AUTO_MIN && w <= RAIL_AUTO_MAX && app.dataset.rail !== "off");
    }
    const on = railOn(app);
    if (!on) app.removeAttribute("data-peek");
    $$("[data-ae-rail-toggle]", app).forEach(b => {
      // The flipping label names the action, so no aria-expanded (screen readers would announce both).
      b.removeAttribute("aria-expanded");
      const label = b.querySelector(".ae-sidebar__label") ?? b;
      label.textContent = on ? "Expand sidebar" : "Collapse sidebar";
      b.querySelector(".ae-i")?.classList.replace(`ae-i-layout-sidebar-left-${on ? "collapse" : "expand"}`, `ae-i-layout-sidebar-left-${on ? "expand" : "collapse"}`);
    });
    const needsTooltips = on && !peekable(app);
    $$(".ae-sidebar__link, .ae-sidebar__user, .ae-sidebar__switcher", app).forEach(el => {
      const name = el.querySelector(".ae-sidebar__label, .ae-sidebar__user-name, .ae-sidebar__product-name")?.textContent.trim();
      if (needsTooltips && name && !el.title) { el.title = name; el.dataset.aeRailTitle = ""; }
      else if (!needsTooltips && "aeRailTitle" in el.dataset) { el.removeAttribute("title"); delete el.dataset.aeRailTitle; }
    });
  };
  const setRail = (app, collapse) => {
    app.dataset.rail = collapse ? "on" : "off";
    app.removeAttribute("data-peek");
    try { const k = app.dataset.aeRailKey; if (k) localStorage.setItem(`ae-rail:${k}`, app.dataset.rail); } catch {}
    syncRail(app);
  };
  const railApp = el => el.closest?.(".ae-app__sidebar")?.closest(".ae-app");
  const peekOpen = (app, ms, openedBy) => {
    if (!peekable(app) || "aePeekHeldUntilLeave" in app.dataset || app.hasAttribute("data-peek") || !railOn(app)) return;
    later(app, ms, () => { if (railOn(app)) app.setAttribute("data-peek", openedBy); });
  };
  const peekClose = (app, openedBy) => later(app, 120, () => {
    const s = railSide(app);
    if (app.dataset.peek !== openedBy || s.querySelector(":popover-open") || (openedBy === "pointer" ? s.matches(":hover") : s.querySelector(":focus-visible"))) return;
    app.removeAttribute("data-peek");
  });
  const afterFirstPaint = fn => requestAnimationFrame(() => requestAnimationFrame(fn));
  const initRail = app => {
    if (!railSide(app) || !once(app, "aeRailInit")) return;
    try { const v = localStorage.getItem(`ae-rail:${app.dataset.aeRailKey}`); if (v && !app.dataset.rail) app.dataset.rail = v; } catch {}
    syncRail(app);
    new ResizeObserver(() => syncRail(app)).observe(app);
    new MutationObserver(() => syncRail(app)).observe(app, { attributes: true, attributeFilter: ["class"] });
    afterFirstPaint(() => app.setAttribute("data-rail-animate", ""));
  };
  document.addEventListener("click", e => {
    const b = e.target.closest?.("[data-ae-rail-toggle]"), app = b?.closest(".ae-app");
    if (app) setRail(app, !railOn(app));
  });
  document.addEventListener("keydown", e => {
    if (e.key === "Escape") {
      $$(".ae-app[data-peek]").forEach(app => {
        if (railSide(app).querySelector(":popover-open")) return;
        app.removeAttribute("data-peek");
        app.dataset.aePeekHeldUntilLeave = "";
      });
    } else if (e.key === "[" && !e.ctrlKey && !e.metaKey && !e.altKey && !e.defaultPrevented && !e.target.closest?.("input, textarea, select, [contenteditable]:not([contenteditable=false])")) {
      const app = e.target.closest?.(".ae-app:has([data-ae-rail-toggle])") ?? document.querySelector(".ae-app:has([data-ae-rail-toggle])");
      const b = app?.querySelector("[data-ae-rail-toggle]");
      if (b?.offsetParent) { e.preventDefault(); setRail(app, !railOn(app)); }
    }
  });
  document.addEventListener("pointerover", e => {
    const app = e.pointerType !== "touch" && railApp(e.target);
    if (app && !railSide(app).contains(e.relatedTarget)) peekOpen(app, 150, "pointer");
  });
  const leave = openedBy => e => {
    const app = railApp(e.target);
    if (!app || railSide(app).contains(e.relatedTarget)) return;
    delete app.dataset.aePeekHeldUntilLeave;
    peekClose(app, openedBy);
  };
  document.addEventListener("pointerout", leave("pointer"));
  document.addEventListener("focusin", e => { const app = railApp(e.target); if (app && e.target.matches(":focus-visible")) peekOpen(app, 0, "focus"); });
  document.addEventListener("focusout", leave("focus"));
  document.addEventListener("toggle", e => { const app = e.newState === "closed" && railApp(e.target); if (app) peekClose(app, app.dataset.peek); }, true);

  const init = () => {
    syncTheme();
    $$(".ae-app").forEach(initRail);
    $$("[popovertarget]").forEach(wire);
    $$('[role="tablist"]').forEach(list => {
      const sel = list.querySelector('[role="tab"][aria-selected="true"]') ?? list.querySelector('[role="tab"]');
      if (sel) selectTab(sel);
    });
    $$("input[data-ae-indeterminate]").forEach(i => { i.indeterminate = true; });
    $$("[data-ae-counter]").forEach(count);
    $$("input[type=range]").forEach(range);
    $$("[data-ae-check-all]").forEach(syncAll);
    $$("table[data-ae-bulk]").forEach(syncBulk);
    $$("[data-ae-spy]").forEach(spy);
  };
  registry.push(init);
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();

  // AE.init() re-runs every module's setup and is safe to call again after adding markup.
  window.AE = { toast, init: () => registry.forEach(f => f()), register: f => registry.push(f), smooth, nf, lang };
})();

/* Form controls: stepper, tag input, colour, date range, combobox, one-time code, unsaved-changes bar.
   Opt-in data-ae-* hooks, delegated listeners, no dependencies. */
(() => {
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const fire = (el, type) => el.dispatchEvent(new Event(type, { bubbles: true }));
  const nf = n => n.toLocaleString(window.AE.lang());

  // Stepper: <div class="ae-stepper"> <button data-ae-step="down"> <input type=number> <button data-ae-step="up">.
  const syncStepper = box => {
    const input = box.querySelector("input");
    if (!input) return;
    const v = input.valueAsNumber;
    const down = box.querySelector('[data-ae-step="down"]'), up = box.querySelector('[data-ae-step="up"]');
    if (down) down.disabled = input.disabled || (input.min !== "" && v <= +input.min);
    if (up) up.disabled = input.disabled || (input.max !== "" && v >= +input.max);
  };

  // Tags: <div class="ae-tags-input" data-ae-tags="field-name"> chips + <input class="ae-tags-input__field">.
  const announce = (box, text) => {
    let live = box.querySelector(".ae-tags-input__live");
    if (!live) {
      live = document.createElement("span");
      live.className = "ae-visually-hidden ae-tags-input__live";
      live.setAttribute("aria-live", "polite");
      box.append(live);
    }
    live.textContent = text;
  };
  // Limits: data-max-tags and data-max-length on the box. The message sits under the box until the next edit.
  const tagError = (box, text) => {
    const field = box.querySelector(".ae-tags-input__field");
    let err = box.nextElementSibling?.classList.contains("ae-tags-input__error") ? box.nextElementSibling : null;
    if (!err) {
      err = document.createElement("p");
      err.className = "ae-error ae-tags-input__error";
      err.id = `${field.id || `tags-${Math.random().toString(36).slice(2, 7)}`}-err`;
      err.setAttribute("role", "alert");
      box.after(err);
      field.setAttribute("aria-describedby", `${field.getAttribute("aria-describedby") ?? ""} ${err.id}`.trim());
    }
    err.innerHTML = '<i class="ae-i ae-i-alert-circle" aria-hidden="true"></i>';
    err.append(text);
    box.setAttribute("data-invalid", "");
    return false;
  };
  const clearTagError = box => {
    if (!box.hasAttribute("data-invalid")) return;
    const err = box.nextElementSibling;
    box.removeAttribute("data-invalid");
    if (err?.classList.contains("ae-tags-input__error")) err.remove();
    const field = box.querySelector(".ae-tags-input__field");
    field.setAttribute("aria-describedby", (field.getAttribute("aria-describedby") ?? "").split(" ").filter(x => x && x !== err?.id).join(" "));
    if (!field.getAttribute("aria-describedby")) field.removeAttribute("aria-describedby");
  };
  const chipValues = box => $$(".ae-tag", box).map(t => t.dataset.value);
  const addTag = (box, raw) => {
    const value = raw.trim().replace(/\s+/g, " ");
    if (!value || chipValues(box).some(v => v.toLowerCase() === value.toLowerCase())) return false;
    const maxTags = +box.dataset.maxTags, maxLen = +box.dataset.maxLength;
    if (maxTags && chipValues(box).length >= maxTags) return tagError(box, `Up to ${maxTags} ${maxTags === 1 ? "tag" : "tags"}. Remove one to add another.`);
    if (maxLen && value.length > maxLen) return tagError(box, `That tag is ${value.length} characters. The limit is ${maxLen}.`);
    const chip = document.createElement("span");
    chip.className = "ae-tag";
    chip.dataset.value = value;
    const text = document.createElement("span");
    text.className = "ae-tag__text";
    text.textContent = value;
    chip.title = value;
    chip.append(text);
    const x = document.createElement("button");
    x.className = "ae-tag__remove"; x.type = "button"; x.setAttribute("aria-label", `Remove ${value}`);
    x.innerHTML = '<i class="ae-i ae-i-x" aria-hidden="true"></i>';
    chip.append(x);
    if (box.dataset.aeTags) {
      const h = document.createElement("input");
      h.type = "hidden"; h.setAttribute("name", box.dataset.aeTags); h.setAttribute("value", value);
      chip.append(h);
    }
    const field = box.querySelector(".ae-tags-input__field");
    if (!field) return false;
    field.before(chip);
    announce(box, `${value} added`);
    fire(box, "change");
    return true;
  };
  const removeTag = (box, chip) => {
    const value = chip.dataset.value;
    chip.remove();
    clearTagError(box);
    announce(box, `${value} removed`);
    box.querySelector(".ae-tags-input__field")?.focus();
    fire(box, "change");
  };

  // Combobox: <div class="ae-combo" data-ae-combobox> <input role=combobox> <ul role=listbox class="ae-combo__list"> options.
  const options = box => $$('[role="option"]', box).filter(o => !o.hidden);
  const setActive = (box, o) => {
    const input = box.querySelector('[role="combobox"]');
    $$('[role="option"]', box).forEach(x => x.setAttribute("aria-selected", String(x === o)));
    if (o) { input.setAttribute("aria-activedescendant", o.id); o.scrollIntoView({ block: "nearest" }); }
    else input.removeAttribute("aria-activedescendant");
  };
  const openList = (box, open) => {
    const input = box.querySelector('[role="combobox"]');
    box.querySelector('[role="listbox"]').hidden = !open;
    input.setAttribute("aria-expanded", String(open));
    if (!open) setActive(box, null);
  };
  const markText = (el, text, q) => {
    el.textContent = "";
    const i = q ? text.toLowerCase().indexOf(q) : -1;
    if (i < 0) { el.append(text); return; }
    const m = document.createElement("mark");
    m.textContent = text.slice(i, i + q.length);
    el.append(text.slice(0, i), m, text.slice(i + q.length));
  };
  const filterCombo = box => {
    const q = box.querySelector('[role="combobox"]').value.trim().toLowerCase();
    let n = 0;
    $$('[role="option"]', box).forEach(o => {
      const label = o.querySelector(".ae-combo__label") ?? o;
      label.dataset.text ??= label.textContent.trim();
      const hit = !q || (label.dataset.text + " " + (o.dataset.keywords ?? "")).toLowerCase().includes(q);
      o.hidden = !hit; n += hit;
      if (label !== o) markText(label, label.dataset.text, q);
    });
    const empty = box.querySelector(".ae-combo__empty");
    if (empty) empty.hidden = n > 0;
    setActive(box, null);
    openList(box, true);
    let live = box.querySelector(".ae-combo__status");
    if (!live) {
      live = document.createElement("span");
      live.className = "ae-visually-hidden ae-combo__status";
      live.setAttribute("aria-live", "polite");
      box.append(live);
    }
    live.textContent = n ? `${nf(n)} result${n === 1 ? "" : "s"}` : "No results";
  };
  const pick = (box, o) => {
    const input = box.querySelector('[role="combobox"]');
    input.value = o.dataset.value ?? o.querySelector(".ae-combo__label")?.dataset.text ?? o.textContent.trim();
    openList(box, false);
    input.focus();
    box.dispatchEvent(new CustomEvent("ae:combobox-select", { bubbles: true, detail: { option: o, value: input.value } }));
  };

  // One-time code: <div class="ae-otp" data-ae-otp> six <input class="ae-otp__digit" placeholder=" ">.
  const otpFill = (box, digits, from = 0) => {
    const ins = $$(".ae-otp__digit", box);
    [...digits].slice(0, ins.length - from).forEach((d, i) => { ins[from + i].value = d; });
    ins[Math.min(from + digits.length, ins.length - 1)].focus();
    otpSync(box);
  };
  const otpSync = box => {
    const ins = $$(".ae-otp__digit", box), code = ins.map(i => i.value).join(""), done = code.length === ins.length;
    box.toggleAttribute("data-complete", done);
    box.dataset.value = code;
    if (done) box.dispatchEvent(new CustomEvent("ae:otp-complete", { bubbles: true, detail: { code } }));
  };

  // Unsaved changes: <form data-ae-dirty="savebar-id"> shows the bar while any control differs from its default.
  const dirtyCount = form => {
    const seen = new Set();
    let n = 0;
    for (const el of form.elements) {
      if (!el.name && !el.id || el.type === "button" || el.type === "submit" || el.type === "reset" || el.type === "hidden" || el.type === "file" || el.hasAttribute("data-ae-ignore-dirty")) continue;
      let changed;
      if (el.type === "checkbox" || el.type === "radio") {
        const key = el.type === "radio" ? "r:" + el.name : el;
        if (seen.has(key)) continue;
        seen.add(key);
        changed = el.type === "radio" ? [...form.elements[el.name]].some(r => r.checked !== r.defaultChecked) : el.checked !== el.defaultChecked;
      } else if (el.tagName === "SELECT") { const d = [...el.options].findIndex(o => o.defaultSelected); changed = [...el.options].some((o, k) => o.selected !== (el.multiple ? o.defaultSelected : k === Math.max(d, 0))); }
      else changed = el.value !== el.defaultValue;
      n += changed;
    }
    return n;
  };
  const syncDirty = form => {
    const bar = document.getElementById(form.dataset.aeDirty), n = dirtyCount(form);
    if (!bar) return;
    bar.hidden = n === 0;
    const label = bar.querySelector("[data-count]");
    if (label) label.textContent = `${nf(n)} unsaved change${n === 1 ? "" : "s"}`;
  };

  document.addEventListener("click", e => {
    const t = e.target;
    const step = t.closest("[data-ae-step]");
    if (step) {
      const box = step.closest(".ae-stepper"), input = box?.querySelector("input");
      if (input && !input.disabled) {
        if (step.dataset.aeStep === "up") input.stepUp(); else input.stepDown();
        syncStepper(box); fire(input, "input"); fire(input, "change");
      }
    }
    const remove = t.closest(".ae-tags-input .ae-tag__remove");
    if (remove) removeTag(remove.closest("[data-ae-tags]"), remove.closest(".ae-tag"));
    else { const box = t.closest("[data-ae-tags]"); if (box && t === box) box.querySelector(".ae-tags-input__field").focus(); }
    const opt = t.closest('[data-ae-combobox] [role="option"]');
    if (opt) pick(opt.closest("[data-ae-combobox]"), opt);
    else $$("[data-ae-combobox]").forEach(b => { if (!b.contains(t)) openList(b, false); });
    const discard = t.closest("[data-ae-discard]");
    if (discard) document.querySelector(`form[data-ae-dirty="${CSS.escape(discard.closest(".ae-savebar")?.id ?? "")}"]`)?.reset();
  });

  // Mousedown on an option must not blur the input before the click lands.
  document.addEventListener("mousedown", e => { if (e.target.closest('[data-ae-combobox] [role="option"]')) e.preventDefault(); });

  document.addEventListener("keydown", e => {
    const t = e.target;
    if (!e.key || !t.matches) return;
    if (t.matches(".ae-tags-input__field")) {
      const box = t.closest("[data-ae-tags]");
      if (e.key === "Enter" || e.key === ",") {
        e.preventDefault();
        clearTagError(box);
        if (addTag(box, t.value) || !box.hasAttribute("data-invalid")) t.value = "";
      } else if (e.key === "Backspace" && !t.value) {
        const last = $$(".ae-tag", box).pop();
        if (last) removeTag(box, last);
      }
    }
    const combo = t.closest("[data-ae-combobox]");
    if (combo && t.matches('[role="combobox"]')) {
      const list = combo.querySelector('[role="listbox"]'), opts = options(combo);
      const i = opts.findIndex(o => o.getAttribute("aria-selected") === "true");
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        if (list.hidden) { filterCombo(combo); setActive(combo, options(combo)[0]); return; }
        const next = e.key === "ArrowDown" ? (i + 1) % opts.length : (i <= 0 ? opts.length - 1 : i - 1);
        if (opts.length) setActive(combo, opts[next]);
      } else if (e.key === "Home" || e.key === "End") {
        if (!list.hidden && opts.length) { e.preventDefault(); setActive(combo, opts[e.key === "Home" ? 0 : opts.length - 1]); }
      } else if (e.key === "Enter" && !list.hidden && i >= 0) {
        e.preventDefault(); pick(combo, opts[i]);
      } else if (e.key === "Escape" && !list.hidden) {
        e.stopPropagation(); openList(combo, false);
      } else if (e.key === "Tab") openList(combo, false);
    }
    if (t.matches(".ae-otp__digit")) {
      const ins = $$(".ae-otp__digit", t.closest("[data-ae-otp]")), i = ins.indexOf(t);
      if (e.key === "Backspace" && !t.value && i > 0) { e.preventDefault(); ins[i - 1].value = ""; ins[i - 1].focus(); otpSync(t.closest("[data-ae-otp]")); }
      else if (e.key === "ArrowLeft" && i > 0) { e.preventDefault(); ins[i - 1].focus(); }
      else if (e.key === "ArrowRight" && i < ins.length - 1) { e.preventDefault(); ins[i + 1].focus(); }
    }
  });

  document.addEventListener("input", e => {
    const t = e.target;
    const stepper = t.closest(".ae-stepper");
    if (stepper) syncStepper(stepper);
    const combo = t.closest("[data-ae-combobox]");
    if (combo && t.matches('[role="combobox"]')) filterCombo(combo);
    const color = t.closest("[data-ae-color]");
    if (color) {
      const swatch = color.querySelector('input[type="color"]'), text = color.querySelector('input:not([type="color"])');
      if (t === swatch) text.value = swatch.value.toUpperCase();
      else {
        let v = text.value.trim();
        if (/^#[0-9a-f]{3}$/i.test(v)) v = "#" + [...v.slice(1)].map(c => c + c).join("");
        const ok = /^#[0-9a-f]{6}$/i.test(v);
        if (ok) swatch.value = v.toLowerCase();
        text.setAttribute("aria-invalid", String(!ok && v !== ""));
      }
    }
    const otp = t.closest("[data-ae-otp]");
    if (otp && t.matches(".ae-otp__digit")) {
      const ins = $$(".ae-otp__digit", otp), i = ins.indexOf(t), digits = t.value.replace(/\D/g, "");
      t.value = "";
      if (digits) otpFill(otp, digits, i); else otpSync(otp);
    }
    const form = t.closest("form[data-ae-dirty]");
    if (form) syncDirty(form);
  });

  document.addEventListener("change", e => {
    const t = e.target;
    const range = t.closest("[data-ae-date-range]");
    if (range) {
      const [from, to] = $$('input[type="date"]', range);
      to.min = from.value; from.max = to.value;
      if (from.value && to.value && to.value < from.value) to.value = from.value;
    }
    const form = t.closest("form[data-ae-dirty]");
    if (form) syncDirty(form);
  });

  document.addEventListener("focusin", e => { if (e.target.matches(".ae-otp__digit")) e.target.select(); });

  document.addEventListener("paste", e => {
    const t = e.target;
    if (t.matches(".ae-otp__digit")) {
      e.preventDefault();
      otpFill(t.closest("[data-ae-otp]"), (e.clipboardData?.getData("text") ?? "").replace(/\D/g, ""), 0);
    }
    if (t.matches(".ae-tags-input__field")) {
      const parts = (e.clipboardData?.getData("text") ?? "").split(/[,\n]/);
      if (parts.length > 1) { e.preventDefault(); const box = t.closest("[data-ae-tags]"); clearTagError(box); parts.forEach(p => addTag(box, p)); }
    }
  });

  document.addEventListener("reset", e => {
    const form = e.target;
    if (!form.matches?.("form")) return;
    setTimeout(() => {
      $$("input[type=range], [data-ae-counter], .ae-stepper input", form).forEach(i => fire(i, "input"));
      if (form.matches("[data-ae-dirty]")) syncDirty(form);
    });
  });

  const init = () => {
    $$(".ae-stepper").forEach(syncStepper);
    $$("form[data-ae-dirty]").forEach(syncDirty);
    $$("[data-ae-otp]").forEach(otpSync);
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
  window.AE = Object.assign(window.AE ?? {}, { initControls: init });
  window.AE.register?.(init);
})();

/* Media behaviours: lightbox, carousel, track queue. Opt-in via data-ae-lightbox, .ae-carousel, data-ae-queue. */
(() => {
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const icon = n => `<i class="ae-i ae-i-${n}" aria-hidden="true"></i>`;
  const smooth = () => matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";

  // Lightbox: <a href="full.jpg" data-ae-lightbox="group" data-caption="..."><img alt="..."></a>
  let box, items = [], idx = 0, opener = null;
  function build() {
    box = document.createElement("dialog");
    box.className = "ae-lightbox";
    box.setAttribute("aria-label", "Image viewer");
    box.innerHTML = `<div class="ae-lightbox__bar"><span class="ae-lightbox__count" aria-live="polite"></span>
      <button class="ae-btn ae-btn--icon" type="button" data-lb="close" aria-label="Close">${icon("x")}</button></div>
      <button class="ae-btn ae-btn--icon ae-lightbox__nav ae-lightbox__nav--prev" type="button" data-lb="prev" aria-label="Previous image">${icon("chevron-left")}</button>
      <div class="ae-lightbox__stage"><img class="ae-lightbox__img" alt=""><p class="ae-lightbox__status" role="status"></p></div>
      <button class="ae-btn ae-btn--icon ae-lightbox__nav ae-lightbox__nav--next" type="button" data-lb="next" aria-label="Next image">${icon("chevron-right")}</button>
      <p class="ae-lightbox__caption"></p>`;
    document.body.append(box);
    box.addEventListener("click", e => {
      const b = e.target.closest("[data-lb]");
      if (b) return b.dataset.lb === "close" ? box.close() : go(b.dataset.lb === "next" ? 1 : -1);
      if (e.target === box || e.target.classList.contains("ae-lightbox__stage")) box.close();
    });
    box.addEventListener("keydown", e => {
      if (e.key === "ArrowRight") go(1); else if (e.key === "ArrowLeft") go(-1);
    });
    box.addEventListener("close", () => opener?.focus());
    let x0 = null;
    box.addEventListener("pointerdown", e => { x0 = e.clientX; });
    box.addEventListener("pointerup", e => {
      if (x0 !== null && Math.abs(e.clientX - x0) > 50) go(e.clientX < x0 ? 1 : -1);
      x0 = null;
    });
  }
  function show() {
    const it = items[idx];
    if (!it) return;
    const img = box.querySelector(".ae-lightbox__img");
    const status = box.querySelector(".ae-lightbox__status");
    box.dataset.state = "loading";
    status.textContent = "Loading image";
    img.onload = () => { delete box.dataset.state; status.textContent = ""; };
    img.onerror = () => { box.dataset.state = "error"; status.textContent = "This image could not be loaded."; };
    img.src = it.src; img.alt = it.alt;
    box.querySelector(".ae-lightbox__caption").textContent = it.caption;
    box.querySelector(".ae-lightbox__count").textContent = `${idx + 1} of ${items.length}`;
    box.querySelector('[data-lb="prev"]').disabled = idx === 0;
    box.querySelector('[data-lb="next"]').disabled = idx === items.length - 1;
    box.toggleAttribute("data-single", items.length < 2);
  }
  function go(d) { const n = idx + d; if (n >= 0 && n < items.length) { idx = n; show(); } }

  document.addEventListener("click", e => {
    const a = e.target.closest("[data-ae-lightbox]");
    if (a) {
      e.preventDefault();
      box || build();
      opener = a;
      items = $$(`[data-ae-lightbox="${a.dataset.aeLightbox}"]`).map(el => {
        const img = el.querySelector("img");
        return { src: el.getAttribute("href") || img?.src, alt: img?.alt ?? "", caption: el.dataset.caption ?? el.closest(".ae-pic")?.querySelector(".ae-pic__caption")?.textContent.trim() ?? "" };
      });
      idx = $$(`[data-ae-lightbox="${a.dataset.aeLightbox}"]`).indexOf(a);
      show();
      box.showModal();
      return;
    }

    const nav = e.target.closest("[data-ae-carousel-prev], [data-ae-carousel-next], .ae-carousel__dot");
    if (nav) {
      const c = nav.closest(".ae-carousel"), t = c?.querySelector(".ae-carousel__track");
      const slides = t ? $$(".ae-carousel__slide", t) : [];
      if (!slides.length) return;
      if (nav.classList.contains("ae-carousel__dot")) slides[+nav.dataset.i]?.scrollIntoView({ behavior: smooth(), inline: "start", block: "nearest" });
      else t.scrollBy({ left: (nav.hasAttribute("data-ae-carousel-next") ? 1 : -1) * slides[0].offsetWidth, behavior: smooth() });
    }

    // Queue: choosing a row makes it the current track; choosing the current one toggles pause.
    const row = e.target.closest("[data-ae-queue] .ae-track__row");
    if (row) {
      const list = row.closest("[data-ae-queue]"), li = row.closest(".ae-track");
      if (li.getAttribute("aria-current") === "true") list.toggleAttribute("data-paused");
      else { $$(".ae-track", list).forEach(t => t.removeAttribute("aria-current")); li.setAttribute("aria-current", "true"); list.removeAttribute("data-paused"); }
    }
  });

  document.addEventListener("keydown", e => {
    const t = e.target.closest?.(".ae-carousel__track");
    const first = t?.querySelector(".ae-carousel__slide");
    if (first && (e.key === "ArrowRight" || e.key === "ArrowLeft")) {
      e.preventDefault();
      t.scrollBy({ left: (e.key === "ArrowRight" ? 1 : -1) * first.offsetWidth, behavior: smooth() });
    }
  });

  function initCarousel(c) {
    if (c.dataset.aeInit) return;
    const t = c.querySelector(".ae-carousel__track");
    if (!t) return;
    c.dataset.aeInit = "1";
    const slides = $$(".ae-carousel__slide", t), dots = c.querySelector(".ae-carousel__dots");
    if (dots) dots.innerHTML = slides.map((_, i) => `<li><button class="ae-carousel__dot" type="button" data-i="${i}" aria-label="Go to slide ${i + 1}"></button></li>`).join("");
    const update = () => {
      if (!slides.length) return;
      const max = t.scrollWidth - t.clientWidth;
      const i = t.scrollLeft >= max - 2 ? slides.length - 1 : slides.reduce((b, s, n) => Math.abs(s.offsetLeft - t.offsetLeft - t.scrollLeft) < Math.abs(slides[b].offsetLeft - t.offsetLeft - t.scrollLeft) ? n : b, 0);
      $$(".ae-carousel__dot", c).forEach((d, n) => d.setAttribute("aria-current", String(n === i)));
      const p = c.querySelector("[data-ae-carousel-prev]"), n = c.querySelector("[data-ae-carousel-next]");
      if (p) p.disabled = t.scrollLeft <= 2;
      if (n) n.disabled = t.scrollLeft >= max - 2;
    };
    t.addEventListener("scroll", () => requestAnimationFrame(update), { passive: true });
    new ResizeObserver(update).observe(t);
    update();
  }
  const init = () => $$(".ae-carousel").forEach(initCarousel);
  document.readyState === "loading" ? document.addEventListener("DOMContentLoaded", init) : init();
  window.AE?.register?.(init);
})();

/* Applied Entropy data viz: chart tooltips and log viewer. Opt-in data-ae-* hooks, no dependencies.
   Chart tooltip: any element with data-tip="Title;Name|Value|series;Name|Value|series" (series 1-8 optional).
     Line/area hit columns also set data-x to move the nearest .ae-chart__cursor in the same <svg>.
   Log viewer: .ae-log[data-ae-log]
     data-ae-log-level="debug|info|warn|error"  chip buttons (aria-pressed) filter lines by level
     data-ae-log-search                         <input> filters and highlights messages
     data-ae-log-wrap | data-ae-log-follow      toggle buttons (aria-pressed)
     data-ae-log-new                            "new lines" pill, shown while follow is off
     data-ae-log-live="1400"                    appends lines from <template data-ae-log-feed> every N ms */
(() => {
  const $ = (sel, el = document) => el.querySelector(sel);
  const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];

  let tip, cursor;
  const ensureTip = () => tip ||= Object.assign(document.createElement("div"), { className: "ae-chart-tip", role: "tooltip" });
  const show = (el, x, y) => {
    const [title, ...rows] = el.dataset.tip.split(";");
    const t = ensureTip();
    t.replaceChildren();
    const h = Object.assign(document.createElement("div"), { className: "ae-chart-tip__title", textContent: title });
    t.append(h);
    rows.forEach(r => {
      const [name, value, s] = r.split("|");
      const row = Object.assign(document.createElement("div"), { className: "ae-chart-tip__row" });
      if (s) row.style.setProperty("--s", `var(--ae-cat-${s})`);
      row.append(name, Object.assign(document.createElement("b"), { textContent: value }));
      t.append(row);
    });
    if (!t.isConnected) document.body.append(t);
    t.dataset.open = "";
    const w = t.offsetWidth, ht = t.offsetHeight;
    t.style.translate = `${Math.max(8, Math.min(x + 14, innerWidth - w - 8))}px ${Math.max(8, y - ht - 12 < 8 ? y + 18 : y - ht - 12)}px`;
    const svg = el.closest("svg");
    cursor = svg && $(".ae-chart__cursor", svg);
    if (cursor && el.dataset.x) { cursor.setAttribute("x1", el.dataset.x); cursor.setAttribute("x2", el.dataset.x); cursor.style.opacity = 1; }
  };
  const hide = () => { tip?.removeAttribute("data-open"); if (cursor) cursor.style.opacity = 0; };
  document.addEventListener("pointermove", e => {
    const el = e.target.closest?.("[data-tip]");
    el ? show(el, e.clientX, e.clientY) : hide();
  });
  document.addEventListener("pointerleave", hide);
  document.addEventListener("focusin", e => {
    const el = e.target.closest?.("[data-tip]");
    if (!el) return;
    const r = el.getBoundingClientRect();
    show(el, r.left + r.width / 2, r.top);
  });
  document.addEventListener("focusout", hide);
  document.addEventListener("keydown", e => e.key === "Escape" && hide());

  const initLog = log => {
    const body = $(".ae-log__body", log);
    if (!body || log.dataset.aeInit) return;
    log.dataset.aeInit = "1";
    const search = $("[data-ae-log-search]", log);
    const pill = $("[data-ae-log-new]", log);
    const wrapBtn = $("[data-ae-log-wrap]", log);
    const followBtn = $("[data-ae-log-follow]", log);
    const levels = new Set($$("[data-ae-log-level]", log).filter(b => b.getAttribute("aria-pressed") !== "false").map(b => b.dataset.aeLogLevel));
    const allLevels = !$$("[data-ae-log-level]", log).length;
    let n = $$(".ae-log__line", body).length;
    let follow = followBtn ? followBtn.getAttribute("aria-pressed") === "true" : true;
    let empty = null;

    const atEnd = () => body.scrollHeight - body.scrollTop - body.clientHeight < 8;
    const toEnd = () => { body.scrollTop = body.scrollHeight; };
    const setFollow = on => {
      follow = on;
      followBtn?.setAttribute("aria-pressed", String(on));
      if (on) { toEnd(); if (pill) pill.hidden = true; }
    };

    const highlight = (msg, q) => {
      if (!q && !msg.firstElementChild) return;
      const raw = msg.dataset.raw ??= msg.textContent;
      msg.textContent = raw;
      if (!q) return;
      const i = raw.toLowerCase().indexOf(q);
      if (i < 0) return;
      const m = document.createElement("mark");
      m.textContent = raw.slice(i, i + q.length);
      msg.replaceChildren(raw.slice(0, i), m, raw.slice(i + q.length));
    };
    const query = () => (search?.value || "").trim().toLowerCase();
    const filterLine = (line, q) => {
      const msg = $(".ae-log__msg", line);
      if (!msg) return false;
      const raw = (msg.dataset.raw ??= msg.textContent);
      const hit = (allLevels || levels.has(line.dataset.level)) && (!q || `${raw} ${$(".ae-log__src", line)?.textContent || ""}`.toLowerCase().includes(q));
      line.hidden = !hit;
      highlight(msg, hit ? q : "");
      return hit;
    };
    const syncEmpty = () => {
      const shown = !!body.querySelector(".ae-log__line:not([hidden])");
      if (!shown && !empty) {
        empty = Object.assign(document.createElement("div"), { className: "ae-log__empty", textContent: "No lines match the current filters." });
        body.append(empty);
      } else if (shown && empty) { empty.remove(); empty = null; }
    };
    const apply = () => {
      const q = query();
      $$(".ae-log__line", body).forEach(line => filterLine(line, q));
      syncEmpty();
      if (follow) toEnd();
    };

    log.addEventListener("click", e => {
      const chip = e.target.closest("[data-ae-log-level]");
      if (chip && log.contains(chip)) {
        const on = chip.getAttribute("aria-pressed") === "false";
        chip.setAttribute("aria-pressed", String(on));
        on ? levels.add(chip.dataset.aeLogLevel) : levels.delete(chip.dataset.aeLogLevel);
        apply();
      } else if (e.target.closest("[data-ae-log-wrap]")) {
        const on = log.dataset.wrap !== "true";
        log.dataset.wrap = String(on);
        wrapBtn.setAttribute("aria-pressed", String(on));
      } else if (e.target.closest("[data-ae-log-follow]")) setFollow(!follow);
      else if (e.target.closest("[data-ae-log-new]")) setFollow(true);
    });
    search?.addEventListener("input", apply);
    body.addEventListener("scroll", () => {
      if (follow && !atEnd()) setFollow(false);
      else if (!follow && atEnd()) setFollow(true);
    }, { passive: true });

    const append = src => {
      const line = src.cloneNode(true);
      line.dataset.n = ++n;
      empty?.remove(); empty = null;
      body.append(line);
      while (body.children.length > 500) body.firstElementChild.remove();
      const hit = filterLine(line, query());
      syncEmpty();
      if (follow) toEnd();
      if (!follow && pill && hit) pill.hidden = false;
    };
    const feed = $("template[data-ae-log-feed]", log);
    const every = +log.dataset.aeLogLive;
    if (feed && every) {
      const rows = [...feed.content.children];
      let i = 0;
      const timer = setInterval(() => {
        if (!log.isConnected) return clearInterval(timer);
        if (document.hidden) return;
        const row = rows[i++ % rows.length].cloneNode(true);
        const d = new Date();
        $(".ae-log__time", row).textContent = d.toTimeString().slice(0, 8) + "." + String(d.getMilliseconds()).padStart(3, "0");
        append(row);
      }, every);
    }
    apply();
    if (follow) toEnd();
  };
  const init = () => $$("[data-ae-log]").forEach(initLog);
  document.readyState === "loading" ? document.addEventListener("DOMContentLoaded", init) : init();
  window.AE?.register?.(init);
})();

/* Applied Entropy content behaviour. Hooks: data-ae-wizard, data-ae-print, data-ae-reaction, data-ae-chat. */
(() => {
  const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];

  // Print: <button data-ae-print>.
  // Reaction: <button class="ae-reaction" data-ae-reaction aria-pressed="false"> with a .ae-reaction__n count.
  document.addEventListener("click", e => {
    if (e.target.closest("[data-ae-print]")) print();
    const r = e.target.closest("[data-ae-reaction]");
    if (r) {
      const on = r.getAttribute("aria-pressed") !== "true", n = r.querySelector(".ae-reaction__n");
      r.setAttribute("aria-pressed", String(on));
      if (n) n.textContent = String(+n.textContent + (on ? 1 : -1));
    }
  });

  // Chat: <form data-ae-chat="thread-id"> with a textarea; Enter sends, Shift+Enter breaks the line.
  const time = () => new Date().toLocaleTimeString(window.AE.lang(), { hour: "2-digit", minute: "2-digit" });
  document.addEventListener("keydown", e => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing && e.target.matches("form[data-ae-chat] textarea")) {
      e.preventDefault();
      e.target.form.requestSubmit();
    }
  });
  document.addEventListener("submit", e => {
    const form = e.target.closest("form[data-ae-chat]");
    if (!form) return;
    e.preventDefault();
    const input = form.querySelector("textarea"), text = input?.value.trim();
    const thread = document.getElementById(form.dataset.aeChat);
    if (!text || !thread) return;
    const li = document.createElement("li");
    li.innerHTML = '<article class="ae-chat__msg ae-chat__msg--out"><p class="ae-chat__bubble"></p><span class="ae-chat__time"></span></article>';
    li.querySelector(".ae-chat__bubble").textContent = text;
    li.querySelector(".ae-chat__time").textContent = time();
    const typing = thread.querySelector(".ae-chat__typing")?.closest("li");
    thread.insertBefore(li, typing ?? null);
    input.value = "";
    thread.scrollTop = thread.scrollHeight;
  });

  // Wizard: <form class="ae-wizard" data-ae-wizard novalidate>. Rail items `.ae-wizard__step` map in order to
  // panels `[data-ae-wizard-step]`; one panel may be `[data-ae-wizard-review]` (summary built from the earlier
  // panels) and one `[data-ae-wizard-success]` (shown after the review step's Next). Buttons: [data-ae-wizard-back],
  // [data-ae-wizard-next] (data-final-label on the review step), [data-ae-wizard-goto="n"], [data-ae-wizard-reset].
  const initWizard = form => {
    if (form.dataset.aeInit) return;
    const next0 = form.querySelector("[data-ae-wizard-next]");
    if (!next0 || !form.querySelector("[data-ae-wizard-step]")) return;
    form.dataset.aeInit = "1";
    const steps = $$(".ae-wizard__step", form);
    const panels = $$("[data-ae-wizard-step]", form);
    const success = form.querySelector("[data-ae-wizard-success]");
    const back = form.querySelector("[data-ae-wizard-back]"), next = form.querySelector("[data-ae-wizard-next]");
    const footer = form.querySelector(".ae-wizard__footer"), count = form.querySelector("[data-ae-wizard-count]");
    const nextLabel = next.textContent;
    const state = { idx: 0, reached: 0, done: new Set(), failed: new Set() };
    let uid = 0;

    const fieldsOf = panel => $$("input, select, textarea", panel).filter(f => !f.disabled && f.type !== "hidden");
    const holder = f => f.closest(".ae-field, fieldset") ?? f.parentElement;

    const mark = (f, msg) => {
      const box = holder(f), err0 = box.querySelector(":scope > [data-ae-err]");
      const ctl = box.tagName === "FIELDSET" ? $$("input, select, textarea", box) : [f];
      if (!msg) {
        if (ctl.some(c => !c.checkValidity())) return;
        ctl.forEach(c => { c.removeAttribute("aria-invalid"); c.removeAttribute("aria-describedby"); });
        err0?.remove();
        return;
      }
      const err = err0 ?? Object.assign(document.createElement("p"), { className: "ae-error", id: `ae-wz-err-${++uid}` });
      err.dataset.aeErr = "";
      if (!err0) box.append(err);
      err.textContent = msg;
      ctl.forEach(c => { c.setAttribute("aria-invalid", "true"); c.setAttribute("aria-describedby", err.id); });
    };

    const msg = f => (f.validity.valueMissing || !f.dataset.error ? f.validationMessage : f.dataset.error);
    // Checkbox group needing one choice: <fieldset data-ae-require-one="message">.
    const groups = panel => $$("fieldset[data-ae-require-one]", panel).forEach(g => {
      const boxes = $$("input[type=checkbox]", g);
      boxes[0].setCustomValidity(boxes.some(b => b.checked) ? "" : g.dataset.aeRequireOne || "Choose at least one");
    });

    const validate = (panel, focus) => {
      groups(panel);
      let first = null;
      for (const f of fieldsOf(panel)) {
        const ok = f.checkValidity();
        mark(f, ok ? "" : msg(f));
        if (!ok && !first) first = f;
      }
      if (first && focus) first.focus();
      return !first;
    };

    const label = f => {
      if (f.dataset.reviewLabel) return f.dataset.reviewLabel;
      const grp = f.closest("fieldset");
      if (grp && (f.type === "radio" || f.type === "checkbox") && grp.querySelectorAll(`[name="${f.name}"]`).length > 1) return grp.querySelector("legend")?.textContent.trim();
      return form.querySelector(`label[for="${f.id}"]`)?.textContent.trim() || f.closest("label")?.textContent.trim() || f.name;
    };

    const rows = panel => {
      const seen = new Set(), out = [];
      for (const f of fieldsOf(panel)) {
        const key = f.type === "radio" || f.type === "checkbox" ? f.name || f.id : f.id || f.name;
        if (seen.has(key)) continue;
        seen.add(key);
        let value;
        if (f.type === "radio" || f.type === "checkbox") {
          const group = $$(`[name="${f.name}"]`, panel).filter(g => g.type === f.type);
          const text = c => (c.dataset.reviewValue || c.closest("label")?.querySelector(".ae-radio__text, .ae-check__text, .ae-choice-card__title")?.firstChild?.textContent || c.closest("label")?.textContent || c.value).trim();
          const on = group.filter(g => g.checked);
          value = group.length === 1 && f.type === "checkbox" ? (f.checked ? "Yes" : "No") : on.map(text).join(", ");
          if (group.length === 1 && f.type === "checkbox") {
            out.push([f.dataset.reviewLabel || text(f), value]);
            continue;
          }
        } else if (f.type === "password") value = f.value ? "Hidden" : "";
        else if (f.tagName === "SELECT") value = [...f.selectedOptions].map(o => o.textContent.trim()).join(", ");
        else value = f.value.trim() + (f.value && f.dataset.reviewSuffix ? ` ${f.dataset.reviewSuffix}` : "");
        out.push([label(f), value]);
      }
      return out;
    };

    const buildSummary = () => {
      const host = form.querySelector("[data-ae-wizard-summary]");
      host.replaceChildren();
      panels.forEach((panel, i) => {
        if (panel.matches("[data-ae-wizard-review]")) return;
        const title = steps[i].querySelector(".ae-wizard__label").textContent;
        const group = document.createElement("section");
        group.className = "ae-wizard__group";
        const head = document.createElement("div");
        head.className = "ae-wizard__group-head";
        const h = Object.assign(document.createElement("h4"), { textContent: title });
        const edit = Object.assign(document.createElement("button"), { type: "button", className: "ae-btn ae-btn--quiet ae-btn--sm", textContent: "Edit" });
        edit.dataset.aeWizardGoto = String(i);
        edit.setAttribute("aria-label", `Edit ${title.toLowerCase()}`);
        head.append(h, edit);
        const dl = document.createElement("dl");
        for (const [k, v] of rows(panel)) {
          const row = document.createElement("div"), dt = document.createElement("dt"), dd = document.createElement("dd");
          dt.textContent = k;
          dd.textContent = v || "Not set";
          if (!v) dd.dataset.empty = "";
          row.append(dt, dd);
          dl.append(row);
        }
        group.append(head, dl);
        host.append(group);
      });
    };

    const render = focus => {
      const last = state.idx === panels.length - 1;
      panels.forEach((p, i) => { p.hidden = i !== state.idx; });
      steps.forEach((s, i) => {
        const st = state.failed.has(i) && i === state.idx ? "error" : i === state.idx ? "current" : state.done.has(i) ? "complete" : state.failed.has(i) ? "error" : "upcoming";
        s.dataset.state = st;
        const tab = s.querySelector(".ae-wizard__tab"), icon = s.querySelector(".ae-wizard__marker .ae-i");
        if (i === state.idx) tab.setAttribute("aria-current", "step"); else tab.removeAttribute("aria-current");
        tab.disabled = i > state.reached;
        if (icon) icon.className = `ae-i ${st === "error" ? "ae-i-alert-circle" : "ae-i-check"}`;
      });
      back.hidden = state.idx === 0;
      next.textContent = last && next.dataset.finalLabel ? next.dataset.finalLabel : nextLabel;
      if (count) count.textContent = `Step ${state.idx + 1} of ${panels.length}: ${steps[state.idx].querySelector(".ae-wizard__label").textContent}`;
      if (panels[state.idx].matches("[data-ae-wizard-review]")) buildSummary();
      if (focus) panels[state.idx].querySelector(".ae-wizard__title")?.focus();
      form.dispatchEvent(new CustomEvent("ae-wizard:step", { bubbles: true, detail: { index: state.idx } }));
    };

    const go = (i, focus = true) => {
      state.idx = Math.max(0, Math.min(i, panels.length - 1));
      state.reached = Math.max(state.reached, state.idx);
      render(focus);
    };

    const advance = () => {
      const i = state.idx;
      if (!validate(panels[i], true)) { state.failed.add(i); render(false); return false; }
      state.failed.delete(i);
      state.done.add(i);
      if (i < panels.length - 1) { go(i + 1); return true; }
      // Final step: re-check everything, since an Edit may have invalidated an earlier step.
      for (let j = 0; j < panels.length - 1; j++) {
        if (!validate(panels[j], false)) { state.failed.add(j); state.done.delete(j); go(j); validate(panels[j], true); return false; }
      }
      panels.forEach(p => { p.hidden = true; });
      steps.forEach(s => { s.dataset.state = "complete"; s.querySelector(".ae-wizard__marker .ae-i").className = "ae-i ae-i-check"; });
      if (success) { success.hidden = false; success.querySelector(".ae-wizard__title")?.focus(); }
      footer.hidden = true;
      form.dispatchEvent(new CustomEvent("ae-wizard:done", { bubbles: true }));
      return true;
    };

    const jump = j => {
      if (j === state.idx || j > state.reached) return;
      if (j > state.idx && !checkCurrent()) return;
      go(j);
    };
    const checkCurrent = () => {
      const ok = validate(panels[state.idx], true);
      if (ok) { state.failed.delete(state.idx); state.done.add(state.idx); } else { state.failed.add(state.idx); render(false); }
      return ok;
    };

    form.addEventListener("click", e => {
      const tab = e.target.closest(".ae-wizard__tab");
      if (tab) return jump(steps.indexOf(tab.closest(".ae-wizard__step")));
      if (e.target.closest("[data-ae-wizard-next]")) return void advance();
      if (e.target.closest("[data-ae-wizard-back]")) return go(state.idx - 1);
      const g = e.target.closest("[data-ae-wizard-goto]");
      if (g) return go(+g.dataset.aeWizardGoto);
      if (e.target.closest("[data-ae-wizard-reset]")) {
        form.reset();
        $$("[aria-invalid]", form).forEach(f => mark(f, ""));
        state.done.clear(); state.failed.clear(); state.reached = 0;
        if (success) success.hidden = true;
        footer.hidden = false;
        go(0);
      }
    });
    form.addEventListener("submit", e => { e.preventDefault(); if (!footer.hidden) advance(); });
    const revalidate = e => {
      const panel = e.target.closest("[data-ae-wizard-step]");
      if (!panel) return;
      groups(panel);
      const grp = e.target.closest("fieldset[data-ae-require-one]");
      const f = grp ? $$("input", grp)[0] : e.target;
      if (f.getAttribute("aria-invalid") === "true") mark(f, f.checkValidity() ? "" : msg(f));
      const i = panels.indexOf(panel);
      if (state.failed.has(i) && !fieldsOf(panel).some(c => c.getAttribute("aria-invalid") === "true")) { state.failed.delete(i); render(false); }
    };
    form.addEventListener("input", revalidate);
    form.addEventListener("change", revalidate);

    if (success) success.hidden = true;
    go(0, false);
  };

  const init = () => {
    $$("[data-ae-wizard]").forEach(initWizard);
    $$(".ae-chat__thread:not([data-ae-init])").forEach(t => { t.dataset.aeInit = "1"; t.scrollTop = t.scrollHeight; });
  };
  init();
  window.AE?.register?.(init);
})();

/* Applied Entropy planning behaviour: calendar, date picker, kanban, file tree. Opt-in data-ae-* hooks, no dependencies. */
(() => {
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const h = (tag, cls, attrs = {}, text) => {
    const el = Object.assign(document.createElement(tag), cls ? { className: cls } : {});
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    if (text != null) el.textContent = text;
    return el;
  };

  // Dates are ISO strings (YYYY-MM-DD) handled in UTC so time zones never shift a day.
  const iso = d => d.toISOString().slice(0, 10);
  const utc = s => { const [y, m, d] = s.split("-").map(Number); return new Date(Date.UTC(y, m - 1, d)); };
  const addDays = (s, n) => { const d = utc(s); d.setUTCDate(d.getUTCDate() + n); return iso(d); };
  const addMonths = (s, n) => {
    const d = utc(s), day = d.getUTCDate();
    d.setUTCDate(1); d.setUTCMonth(d.getUTCMonth() + n);
    const last = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0)).getUTCDate();
    d.setUTCDate(Math.min(day, last));
    return iso(d);
  };
  const monday = s => addDays(s, -((utc(s).getUTCDay() + 6) % 7));
  const monthKey = s => s.slice(0, 7);
  const loc = () => window.AE.lang();
  const fmt = (s, o) => utc(s).toLocaleDateString(loc(), { timeZone: "UTC", ...o });
  const PICKER_FORMAT = { timeZone: "UTC", day: "numeric", month: "short", year: "numeric" };
  const pickerText = s => utc(s).toLocaleDateString("en-GB", PICKER_FORMAT);
  const grid42 = s => { const first = monday(s.slice(0, 7) + "-01"); return Array.from({ length: 42 }, (_, i) => addDays(first, i)); };
  const mins = t => { const [a, b] = t.split(":").map(Number); return a * 60 + b; };
  const A_MONDAY = "2024-01-01";
  const weekdays = () => Array.from({ length: 7 }, (_, i) => fmt(addDays(A_MONDAY, i), { weekday: "short" }));
  const todayOf = el => el.dataset.today || iso(new Date());

  // Calendar: <div data-ae-calendar data-today data-focus data-view="month|week">.
  // Events: <script type="application/json"> [{ date, title, cat: 1-8, start?: "HH:MM", end?: "HH:MM" }]
  const MAX_CHIPS = 3, DAY_START = 8, DAY_END = 22, HOUR_PX = 44;
  const calendars = new WeakMap();

  const initCalendar = root => {
    if (calendars.has(root)) return;
    let events = [];
    try { events = JSON.parse($("script[type='application/json']", root)?.textContent ?? "[]"); } catch {}
    events = (Array.isArray(events) ? events : []).filter(e => e && /^\d{4}-\d{2}-\d{2}$/.test(e.date)).sort((a, b) => (a.start ?? "").localeCompare(b.start ?? ""));
    const st = { focus: root.dataset.focus || todayOf(root), view: root.dataset.view || "month", events };
    calendars.set(root, st);
    render(root);
  };

  const chip = e => {
    const el = h("span", "ae-cal__chip", { "data-cat": e.cat, title: `${e.start ? e.start + " " : ""}${e.title}` });
    el.append(h("span", "ae-cal__chip-text", {}, `${e.start ? e.start + " " : ""}${e.title}`));
    return el;
  };

  const render = root => {
    const st = calendars.get(root), body = $(".ae-cal__body", root), today = todayOf(root);
    if (!body) return;
    body.replaceChildren();
    const week = st.view === "week";
    const title = $(".ae-cal__title", root) ?? {};
    title.textContent = week
      ? `${fmt(monday(st.focus), { day: "numeric", month: "short" })} to ${fmt(addDays(monday(st.focus), 6), { day: "numeric", month: "short", year: "numeric" })}`
      : fmt(st.focus, { month: "long", year: "numeric" });
    $$("input[name$='-view']", root).forEach(r => { r.checked = r.value === st.view; });
    week ? renderWeek(root, st, body, today) : renderMonth(root, st, body, today);
  };

  const renderMonth = (root, st, body, today) => {
    const grid = h("div", "ae-cal__month", { role: "grid", "aria-label": fmt(st.focus, { month: "long", year: "numeric" }) });
    const head = h("div", "ae-cal__row ae-cal__row--head", { role: "row" });
    weekdays().forEach(d => head.append(h("div", "ae-cal__dow", { role: "columnheader" }, d)));
    grid.append(head);
    const days = grid42(st.focus);
    for (let w = 0; w < 6; w++) {
      const row = h("div", "ae-cal__row", { role: "row" });
      days.slice(w * 7, w * 7 + 7).forEach(day => {
        const evs = st.events.filter(e => e.date === day);
        const cell = h("div", "ae-cal__day", { role: "gridcell" });
        if (monthKey(day) !== monthKey(st.focus)) cell.dataset.outside = "";
        if (day === st.focus) cell.setAttribute("aria-selected", "true");
        const num = h("button", "ae-cal__num", {
          type: "button", "data-date": day, tabindex: day === st.focus ? "0" : "-1",
          "aria-label": `${fmt(day, { weekday: "long", day: "numeric", month: "long" })}${evs.length ? `, ${evs.length} event${evs.length > 1 ? "s" : ""}` : ""}`,
          ...(day === today ? { "aria-current": "date" } : {}),
        }, String(utc(day).getUTCDate()));
        cell.append(num);
        const list = h("div", "ae-cal__events");
        evs.slice(0, MAX_CHIPS).forEach(e => list.append(chip(e)));
        if (evs.length > MAX_CHIPS) list.append(h("button", "ae-cal__more", { type: "button", "data-more": day }, `+${evs.length - MAX_CHIPS} more`));
        cell.append(list);
        row.append(cell);
      });
      grid.append(row);
    }
    body.append(grid);
  };

  const renderWeek = (root, st, body, today) => {
    const start = monday(st.focus), days = Array.from({ length: 7 }, (_, i) => addDays(start, i));
    const wrap = h("div", "ae-cal__week", { role: "grid", "aria-label": "Week view" });
    const head = h("div", "ae-cal__wrow ae-cal__wrow--head", { role: "row" });
    head.append(h("div", "ae-cal__gutter"));
    days.forEach(d => {
      const c = h("div", "ae-cal__whead", { role: "columnheader", ...(d === today ? { "aria-current": "date" } : {}) });
      c.append(h("span", "", {}, fmt(d, { weekday: "short" })), h("b", "ae-cal__num ae-cal__num--static", {}, String(utc(d).getUTCDate())));
      head.append(c);
    });
    wrap.append(head);
    const track = h("div", "ae-cal__wrow ae-cal__wrow--body", { role: "row", style: `--ae-cal-hours:${DAY_END - DAY_START}` });
    const gutter = h("div", "ae-cal__gutter");
    for (let hr = DAY_START; hr < DAY_END; hr++) gutter.append(h("span", "ae-cal__hour", {}, `${String(hr).padStart(2, "0")}:00`));
    track.append(gutter);
    days.forEach(d => {
      const col = h("div", "ae-cal__col", { role: "gridcell", "aria-label": fmt(d, { weekday: "long", day: "numeric", month: "long" }) });
      const dayEvs = st.events.filter(e => e.date === d), ends = [];
      const lane = new Map(dayEvs.map(e => {
        let i = ends.findIndex(t => t <= mins(e.start ?? "09:00"));
        if (i < 0) i = ends.length;
        ends[i] = mins(e.end ?? "10:00");
        return [e, i];
      }));
      dayEvs.forEach(e => {
        const n = 1 + Math.max(...dayEvs.filter(o => mins(o.start ?? "09:00") < mins(e.end ?? "10:00") && mins(o.end ?? "10:00") > mins(e.start ?? "09:00")).map(o => lane.get(o)));
        const s = Math.max(mins(e.start ?? "09:00"), DAY_START * 60), f = Math.min(mins(e.end ?? "10:00"), DAY_END * 60);
        const b = h("div", "ae-cal__block", {
          "data-cat": e.cat, tabindex: "0", title: e.start ? `${e.start}-${e.end ?? ""} ${e.title}` : e.title,
          style: `left:calc(3px + ${lane.get(e)} * (100% - 6px) / ${n});width:calc((100% - 6px) / ${n} - 2px);top:${((s - DAY_START * 60) / 60) * HOUR_PX}px;height:${Math.max(((f - s) / 60) * HOUR_PX, 22)}px`,
        });
        b.append(h("b", "", {}, e.title));
        if (f - s >= 60 && e.start && e.end) b.append(h("span", "", {}, `${e.start} to ${e.end}`));
        col.append(b);
      });
      track.append(col);
    });
    wrap.append(track);
    body.append(wrap);
  };

  const moveFocus = (root, date) => {
    const st = calendars.get(root);
    st.focus = date;
    render(root);
    $(`.ae-cal__num[data-date="${date}"]`, root)?.focus();
  };

  document.addEventListener("click", e => {
    const root = e.target.closest("[data-ae-calendar]");
    if (!root || !calendars.has(root)) return;
    const st = calendars.get(root), step = st.view === "week" ? 7 : 0;
    const nav = e.target.closest("[data-cal-nav]")?.dataset.calNav;
    if (nav) {
      st.focus = nav === "today" ? todayOf(root) : step ? addDays(st.focus, nav === "next" ? 7 : -7) : addMonths(st.focus, nav === "next" ? 1 : -1);
      render(root);
    }
    const day = e.target.closest(".ae-cal__num[data-date]");
    if (day) { st.focus = day.dataset.date; render(root); $(`.ae-cal__num[data-date="${st.focus}"]`, root).focus(); }
    const more = e.target.closest("[data-more]");
    if (more) { st.focus = more.dataset.more; st.view = "week"; render(root); }
  });
  document.addEventListener("change", e => {
    const r = e.target.closest("[data-ae-calendar] input[name$='-view']");
    if (!r) return;
    const root = r.closest("[data-ae-calendar]");
    calendars.get(root).view = r.value;
    render(root);
  });
  document.addEventListener("keydown", e => {
    const num = e.target.closest?.(".ae-cal__num[data-date]");
    const root = num?.closest("[data-ae-calendar]");
    if (!root) return;
    const d = num.dataset.date;
    const to = { ArrowLeft: addDays(d, -1), ArrowRight: addDays(d, 1), ArrowUp: addDays(d, -7), ArrowDown: addDays(d, 7),
      Home: monday(d), End: addDays(monday(d), 6), PageUp: addMonths(d, -1), PageDown: addMonths(d, 1) }[e.key];
    if (to) { e.preventDefault(); moveFocus(root, to); }
  });

  // <div data-ae-datepicker [data-range]> with an input, a button[popovertarget] and a [popover] containing .ae-dp.
  const pickers = new WeakMap();
  const parseDate = s => {
    s = s.trim();
    if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return s;
    const m = s.match(/^(\d{1,2}) ([A-Za-z]{3}) (\d{4})$/);
    if (!m) return null;
    const mo = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"].indexOf(m[2].toLowerCase());
    return mo < 0 ? null : `${m[3]}-${String(mo + 1).padStart(2, "0")}-${m[1].padStart(2, "0")}`;
  };
  const SEP = " to ";

  const initPicker = root => {
    const input = $("input", root), pop = $("[popover]", root);
    const st = { range: root.hasAttribute("data-range"), from: null, to: null, view: null, focus: null, picking: false };
    pickers.set(root, st);
    const apply = () => {
      const parts = input.value.split(/\s+to\s+/).map(parseDate);
      const ok = parts.every(Boolean) && parts.length === (st.range ? 2 : 1);
      input.setAttribute("aria-invalid", String(!ok && input.value.trim() !== ""));
      if (!ok) return;
      [st.from, st.to] = st.range ? parts.sort() : [parts[0], null];
      st.focus = st.from;
    };
    input.addEventListener("change", () => { apply(); input.value = text(st); if (st.focus) drawPicker(root); });
    apply();
    input.value = text(st);
    if (!pop) { st.focus ??= todayOf(root); drawPicker(root); return; }
    pop.addEventListener("toggle", ev => {
      if (ev.newState !== "open") return;
      st.focus ??= todayOf(root);
      st.picking = false;
      drawPicker(root);
      $(".ae-dp__day[tabindex='0']", pop)?.focus();
    });
  };
  const text = st => !st.from ? "" : st.range && st.to ? pickerText(st.from) + SEP + pickerText(st.to) : pickerText(st.from);

  const drawPicker = root => {
    const st = pickers.get(root), host = $(".ae-dp", root), today = todayOf(root);
    host.replaceChildren();
    const bar = h("div", "ae-dp__bar");
    const mk = (n, icon, label) => { const b = h("button", "ae-btn ae-btn--icon ae-btn--quiet ae-btn--sm", { type: "button", "data-dp-nav": n, "aria-label": label }); b.append(h("i", `ae-i ae-i-${icon}`, { "aria-hidden": "true" })); return b; };
    bar.append(mk("-1", "chevron-left", "Previous month"), h("b", "ae-dp__title", { "aria-live": "polite" }, fmt(st.focus, { month: "long", year: "numeric" })), mk("1", "chevron-right", "Next month"));
    const grid = h("div", "ae-dp__grid", { role: "grid", "aria-label": fmt(st.focus, { month: "long", year: "numeric" }) });
    weekdays().forEach(d => grid.append(h("span", "ae-dp__dow", { role: "columnheader" }, [...d].slice(0, 2).join(""))));
    const [lo, hi] = st.from && st.to ? [st.from, st.to] : [st.from, st.from];
    grid42(st.focus).forEach(day => {
      const b = h("button", "ae-dp__day", { type: "button", role: "gridcell", "data-date": day, tabindex: day === st.focus ? "0" : "-1", "aria-label": fmt(day, { weekday: "long", day: "numeric", month: "long", year: "numeric" }) }, String(utc(day).getUTCDate()));
      if (monthKey(day) !== monthKey(st.focus)) b.dataset.outside = "";
      if (day === today) b.setAttribute("aria-current", "date");
      if (lo && day >= lo && day <= hi) b.dataset.inRange = "";
      if (day === lo || day === hi) b.setAttribute("aria-selected", "true");
      if (day === lo) b.dataset.start = "";
      if (day === hi) b.dataset.end = "";
      grid.append(b);
    });
    host.append(bar, grid);
    if (st.range) host.append(h("p", "ae-dp__hint", {}, st.picking ? "Choose the end date" : "Choose the start date"));
  };

  const pick = (root, day) => {
    const st = pickers.get(root), input = $("input", root), pop = $("[popover]", root);
    st.focus = day;
    if (st.range && !st.picking) { st.from = day; st.to = null; st.picking = true; drawPicker(root); $(".ae-dp__day[tabindex='0']", root).focus(); return; }
    if (st.range) { st.picking = false; st.to = day; if (st.to < st.from) [st.from, st.to] = [st.to, st.from]; }
    else { st.from = day; }
    input.value = text(st);
    input.setAttribute("aria-invalid", "false");
    input.dispatchEvent(new Event("input", { bubbles: true }));
    if (!pop) { drawPicker(root); $(".ae-dp__day[tabindex='0']", root).focus(); return; }
    pop.hidePopover();
    input.focus();
  };

  document.addEventListener("click", e => {
    const root = e.target.closest("[data-ae-datepicker]");
    if (!root || !pickers.has(root)) return;
    const st = pickers.get(root);
    const nav = e.target.closest("[data-dp-nav]");
    if (nav) { st.focus = addMonths(st.focus, +nav.dataset.dpNav); drawPicker(root); $(`[data-dp-nav="${nav.dataset.dpNav}"]`, root).focus(); return; }
    const day = e.target.closest(".ae-dp__day");
    if (day) pick(root, day.dataset.date);
  });
  document.addEventListener("keydown", e => {
    const day = e.target.closest?.(".ae-dp__day");
    const root = day?.closest("[data-ae-datepicker]");
    if (!root) return;
    const st = pickers.get(root), d = day.dataset.date;
    const to = { ArrowLeft: addDays(d, -1), ArrowRight: addDays(d, 1), ArrowUp: addDays(d, -7), ArrowDown: addDays(d, 7),
      Home: monday(d), End: addDays(monday(d), 6), PageUp: addMonths(d, -1), PageDown: addMonths(d, 1) }[e.key];
    if (!to) return;
    e.preventDefault();
    st.focus = to;
    drawPicker(root);
    $(".ae-dp__day[tabindex='0']", root).focus();
  });

  // Kanban: <div data-ae-kanban> with .ae-kanban__col[data-col] > .ae-kanban__cards > .ae-kanban__card[draggable].
  // Keyboard: the move button on each card opens a "Move to" menu; Alt+Left/Right moves the focused card.
  let dragged = null, moveMenu = null;
  const colsOf = board => $$(".ae-kanban__col", board);
  const count = board => colsOf(board).forEach(c => { const n = $(".ae-kanban__count", c); if (n) n.textContent = $$(".ae-kanban__card", c).length.toLocaleString(loc()); });
  const say = (board, msg) => { const l = $(".ae-kanban__live", board); if (l) l.textContent = msg; };
  const colName = col => $(".ae-kanban__name", col).textContent;
  const moveCard = (board, card, col, before = null) => {
    $(".ae-kanban__cards", col).insertBefore(card, before);
    count(board);
    say(board, `Moved ${$(".ae-kanban__title", card).textContent} to ${colName(col)}`);
  };
  const afterOf = (cards, y) => $$(".ae-kanban__card:not([data-dragging])", cards).find(c => { const r = c.getBoundingClientRect(); return y < r.top + r.height / 2; }) ?? null;

  document.addEventListener("dragstart", e => {
    const card = e.target.closest?.(".ae-kanban__card");
    if (!card) return;
    dragged = card;
    e.dataTransfer.effectAllowed = "move";
    e.dataTransfer.setData("text/plain", $(".ae-kanban__title", card).textContent);
    requestAnimationFrame(() => card.setAttribute("data-dragging", ""));
  });
  document.addEventListener("dragend", () => {
    dragged?.removeAttribute("data-dragging");
    dragged = null;
    $$(".ae-kanban__col[data-over]").forEach(c => c.removeAttribute("data-over"));
  });
  document.addEventListener("dragover", e => {
    const col = e.target.closest?.(".ae-kanban__col");
    if (!col || !dragged) return;
    e.preventDefault();
    $$(".ae-kanban__col[data-over]").forEach(c => c !== col && c.removeAttribute("data-over"));
    col.setAttribute("data-over", "");
  });
  document.addEventListener("drop", e => {
    const col = e.target.closest?.(".ae-kanban__col");
    if (!col || !dragged) return;
    e.preventDefault();
    const board = col.closest("[data-ae-kanban]");
    moveCard(board, dragged, col, afterOf($(".ae-kanban__cards", col), e.clientY));
  });

  const openMoveMenu = (board, card, btn) => {
    moveMenu ??= (() => {
      const m = h("div", "ae-menu ae-context-menu", { popover: "", role: "menu", "aria-label": "Move to" });
      document.body.append(m);
      return m;
    })();
    const here = card.closest(".ae-kanban__col");
    moveMenu.replaceChildren(h("div", "ae-menu__header", {}, "Move to"));
    colsOf(board).forEach(col => {
      const it = h("button", "ae-menu__item", { type: "button", role: "menuitem" }, colName(col));
      if (col === here) { it.setAttribute("aria-disabled", "true"); it.append(h("i", "ae-i ae-i-check ae-menu__check", { "aria-hidden": "true", style: "visibility:visible;margin-left:auto" })); }
      it.addEventListener("click", () => { if (col !== here) { moveCard(board, card, col); $(".ae-kanban__move", card).focus(); } });
      moveMenu.append(it);
    });
    if (moveMenu.matches(":popover-open")) moveMenu.hidePopover();
    moveMenu.showPopover();
    const r = btn.getBoundingClientRect(), m = moveMenu.getBoundingClientRect();
    moveMenu.style.left = `${Math.max(8, Math.min(r.right - m.width, innerWidth - m.width - 8))}px`;
    moveMenu.style.top = `${Math.min(r.bottom + 4, innerHeight - m.height - 8)}px`;
    $('[role="menuitem"]:not([aria-disabled="true"])', moveMenu)?.focus();
  };
  document.addEventListener("click", e => {
    const btn = e.target.closest(".ae-kanban__move");
    if (btn) openMoveMenu(btn.closest("[data-ae-kanban]"), btn.closest(".ae-kanban__card"), btn);
  });
  document.addEventListener("keydown", e => {
    const card = e.target.closest?.(".ae-kanban__card");
    if (!card || !e.altKey || !["ArrowLeft", "ArrowRight"].includes(e.key) || e.target !== card) return;
    const board = card.closest("[data-ae-kanban]"), cols = colsOf(board), i = cols.indexOf(card.closest(".ae-kanban__col"));
    const next = cols[i + (e.key === "ArrowRight" ? 1 : -1)];
    if (!next) return;
    e.preventDefault();
    moveCard(board, card, next);
    card.focus();
  });

  // Click selects (aria-current), arrows move, Left/Right fold, F2 or double-click renames.
  const rowsOf = tree => $$(".ae-tree__row", tree).filter(r => {
    let d = (r.matches("summary") ? r.parentElement.parentElement : r.parentElement).closest("details");
    while (d) { if (!d.open) return false; d = d.parentElement.closest("details"); }
    return true;
  });
  const select = (tree, row) => { $$("[aria-current]", tree).forEach(r => r.removeAttribute("aria-current")); row.setAttribute("aria-current", "true"); };

  const rename = row => {
    const name = $(".ae-tree__name", row);
    if (!name || $("input", row)) return;
    const old = name.textContent, input = h("input", "ae-tree__input", { type: "text", "aria-label": "Rename", value: old, spellcheck: "false" });
    name.replaceWith(input);
    input.focus();
    input.setSelectionRange(0, old.includes(".") ? old.lastIndexOf(".") : old.length);
    let done = false;
    const finish = save => {
      if (done) return; done = true;
      const v = input.value.trim();
      const span = h("span", "ae-tree__name", {}, save && v ? v : old);
      input.replaceWith(span);
      row.focus();
    };
    input.addEventListener("keydown", ev => { ev.stopPropagation(); if (ev.key === "Enter") { ev.preventDefault(); finish(true); } else if (ev.key === "Escape") finish(false); });
    input.addEventListener("keyup", ev => ev.stopPropagation());
    input.addEventListener("click", ev => { ev.stopPropagation(); ev.preventDefault(); });
    input.addEventListener("blur", () => finish(true));
  };

  // File tree: <ul data-ae-tree> of <details> folders and button.ae-tree__row files.
  document.addEventListener("click", e => {
    const row = e.target.closest?.("[data-ae-tree] .ae-tree__row");
    if (row && !e.target.closest("input")) select(row.closest("[data-ae-tree]"), row);
  });
  document.addEventListener("dblclick", e => {
    const row = e.target.closest?.("[data-ae-tree] .ae-tree__row");
    if (row) { e.preventDefault(); rename(row); }
  });
  document.addEventListener("keydown", e => {
    const row = e.target.closest?.("[data-ae-tree] .ae-tree__row");
    if (!row || e.target !== row) return;
    const tree = row.closest("[data-ae-tree]"), rows = rowsOf(tree), i = rows.indexOf(row);
    const folder = row.matches("summary") ? row.parentElement : null;
    const go = n => { e.preventDefault(); rows[Math.max(0, Math.min(rows.length - 1, n))]?.focus(); };
    if (e.key === "ArrowDown") go(i + 1);
    else if (e.key === "ArrowUp") go(i - 1);
    else if (e.key === "Home") go(0);
    else if (e.key === "End") go(rows.length - 1);
    else if (e.key === "ArrowRight" && folder && !folder.open) { e.preventDefault(); folder.open = true; }
    else if (e.key === "ArrowRight" && folder) go(i + 1);
    else if (e.key === "ArrowLeft" && folder?.open) { e.preventDefault(); folder.open = false; }
    else if (e.key === "ArrowLeft") { const up = (folder ?? row).parentElement.closest("details"); if (up) { e.preventDefault(); $(":scope > summary", up).focus(); } }
    else if (e.key === "F2") { e.preventDefault(); select(tree, row); rename(row); }
    else if (e.key === "Enter" && !folder) select(tree, row);
  });

  const init = () => {
    $$("[data-ae-calendar]").forEach(initCalendar);
    $$("[data-ae-datepicker]").forEach(r => { if (!pickers.has(r) && $("input", r)) initPicker(r); });
    $$("[data-ae-kanban]").forEach(count);
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init); else init();
  window.AE?.register?.(init);
})();

(() => {
  const ready = () => document.dispatchEvent(new Event("ae:ready"));
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", ready); else ready();
})();
