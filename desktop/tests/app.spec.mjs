import { expect, test } from "./steady.mjs";

const base = { daemon: "ok", daemon_message: "", version: "1.0.2", min_version: "1.1.0", socket: "/var/run/lanroam.sock", signed_in: true, user_name: "", user_email: "", networks: [], update: "none", signin: { phase: "idle" }, install: { phase: "idle" }, admin_url: "https://admin.example.net" };
const home = { id: "a", name: "Home LAN", state: "connected", degraded: false, mode: "full", routes: [], local_ipv6: "block", block_reconnecting: false, address: "172.16.208.2", lan_ipv4: "192.168.1.84", lan_ipv6: "2001:db8:1::57", mac_address: "02:4c:52:a1:b2:c3", active_routes: [{ dest: "192.168.0.0/24", via: "feth100" }, { dest: "0.0.0.0/1", via: "192.168.0.1" }, { dest: "2001:db8:5::/48", via: "", pending: true }], latency_ms: 18 };
const studio = { id: "b", name: "Studio", state: "disabled", degraded: false, mode: "full", routes: [], local_ipv6: "block", block_reconnecting: false, address: "", lan_ipv4: "", lan_ipv6: "", mac_address: "", active_routes: [], latency_ms: null };
const prefs = { launch_at_login: true, auto_update_check: true, release_candidates: false, last_checked: 1765703520, version: "1.0.2", app_update: null };
const logLines = [
  { time: "09:12:01", level: "info", msg: "update check: 1.0.2 is current" },
  { time: "09:40:13", level: "error", msg: "home: reconnect failed: timeout" },
];

// Mocks Tauri's IPC: get_state returns window.__state, other reads come from window.__replies and every
// command that changes something is recorded in window.__calls.
const READS = ["get_state", "take_page", "get_settings", "get_logs", "get_about"];
async function open(page, state, scheme = "light", replies = {}, url = "/") {
  await page.emulateMedia({ colorScheme: scheme });
  await page.addInitScript(
    ([s, r, reads]) => {
      window.__state = s;
      window.__replies = { get_settings: null, get_logs: [], take_page: null, ...r };
      window.__calls = [];
      window.__TAURI_INTERNALS__ = {
        invoke: async (cmd, args) => {
          if (cmd === "get_state") return window.__state;
          if (reads.includes(cmd)) return window.__replies[cmd];
          window.__calls.push([cmd, args]);
          if (window.__fail) throw window.__fail;
          return window.__replies[cmd];
        },
      };
    },
    [state, replies, READS],
  );
  await page.goto(url);
}
const calls = (page) => page.evaluate(() => window.__calls);

// Keeps the replies to cmd waiting until release() answers them, oldest first.
const hold = (page, cmd) =>
  page.evaluate((held) => {
    const invoke = window.__TAURI_INTERNALS__.invoke;
    window.__held = [];
    window.__TAURI_INTERNALS__.invoke = (cmd, args) => {
      if (cmd !== held) return invoke(cmd, args);
      if (!cmd.startsWith("get_") && cmd !== "take_page") window.__calls.push([cmd, args]);
      return new Promise((resolve) => window.__held.push(resolve));
    };
  }, cmd);
const heldCount = (page) => page.evaluate(() => window.__held.length);
const release = (page, value) => page.evaluate((v) => window.__held.shift()(v), value);
const setLatency = (page, ms) => page.evaluate((ms) => (window.__state = { ...window.__state, networks: window.__state.networks.map((n) => ({ ...n, latency_ms: ms })) }), ms);

const scheme = "light";

test.describe(scheme, () => {
  const manyRoutes = Array.from({ length: 40 }, (_, i) => ({ dest: `10.${i}.0.0/16`, via: "192.168.1.1", pending: false }));

  test("checking for updates keeps the scroll position", async ({ page }) => {
    await page.setViewportSize({ width: 920, height: 420 });
    await open(page, { ...base, networks: [home] }, scheme, { take_page: "settings", get_settings: prefs, check_update: "1.2.0" });
    const main = page.locator(".lr-main");
    await page.getByRole("button", { name: "Check now" }).scrollIntoViewIfNeeded();
    const before = await main.evaluate((el) => el.scrollTop);
    expect(before).toBeGreaterThan(0);
    await page.evaluate(() => (window.__replies.take_page = null));
    await page.getByRole("button", { name: "Check now" }).click();
    await expect(page.getByText("An update is available.")).toBeVisible();
    expect(await main.evaluate((el) => el.scrollTop)).toBe(before);
  });

  test("another page opens at its top", async ({ page }) => {
    await page.setViewportSize({ width: 920, height: 420 });
    await open(page, { ...base, networks: [{ ...home, active_routes: manyRoutes }] }, scheme, { get_settings: prefs });
    const main = page.locator(".lr-main");
    await main.evaluate((el) => (el.scrollTop = 200));
    await page.locator('[data-act="page"][data-id="settings"]').first().click();
    await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
    expect(await main.evaluate((el) => el.scrollTop)).toBe(0);
  });

  test("many routes scroll the page and leave the network list whole", async ({ page }) => {
    await page.setViewportSize({ width: 920, height: 640 });
    await open(page, { ...base, networks: [home, studio] }, scheme);
    const list = page.getByRole("list", { name: "Networks" });
    const height = (await list.boundingBox()).height;
    await page.evaluate((r) => (window.__state = { ...window.__state, networks: [{ ...window.__state.networks[0], active_routes: r }, window.__state.networks[1]] }), manyRoutes);
    await expect(page.getByText("10.39.0.0/16")).toBeAttached({ timeout: 10_000 });
    expect((await list.boundingBox()).height).toBe(height);
    const cut = await page.locator(".lr-main > *").evaluateAll((els) => els.filter((e) => e.scrollHeight > e.clientHeight + 2).map((e) => e.className));
    expect(cut).toEqual([]);
  });

  test("service not installed on Linux asks for the package", async ({ page }) => {
    await open(page, { ...base, os: "linux", daemon: "not_installed", signed_in: false }, scheme);
    await expect(page.getByText("Install the LANRoam .deb or .rpm package.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Install service" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Check again" })).toBeVisible();
  });

  test("service not installed installs from the button", async ({ page }) => {
    await open(page, { ...base, daemon: "not_installed", signed_in: false }, scheme);
    await page.getByRole("button", { name: "Install service" }).click();
    expect(await calls(page)).toEqual([["install_service", {}]]);
  });

  test("installing shows progress only", async ({ page }) => {
    await open(page, { ...base, daemon: "not_installed", signed_in: false, install: { phase: "installing" } }, scheme);
    await expect(page.getByRole("heading", { name: "Installing the service" })).toBeVisible();
    await expect(page.getByRole("status")).toContainText("administrator password");
    await expect(page.getByRole("button")).toHaveCount(0);
  });

  test("a failed install shows why and offers another try", async ({ page }) => {
    const install = { phase: "failed", message: "The administrator prompt was cancelled." };
    await open(page, { ...base, daemon: "not_installed", signed_in: false, install }, scheme);
    await expect(page.getByRole("alert")).toContainText("cancelled");
    await page.getByRole("button", { name: "Try again" }).click();
    expect(await calls(page)).toEqual([["install_service", {}]]);
  });

  test("an install requiring a reboot shows an info notice and Check again instead of a failure alert", async ({ page }) => {
    const install = { phase: "reboot_required", message: "Restart Windows to finish installing the service." };
    await open(page, { ...base, os: "windows", daemon: "not_installed", signed_in: false, install }, scheme);
    await expect(page.locator(".ae-alert--info")).toContainText("Restart Windows to finish installing the service.");
    await expect(page.locator(".ae-alert--danger")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Try again" })).toHaveCount(0);
    await page.getByRole("button", { name: "Check again" }).click();
    expect(await calls(page)).toEqual([]);
  });

  test("service not running can be repaired", async ({ page }) => {
    await open(page, { ...base, daemon: "not_running", signed_in: false }, scheme);
    await page.getByRole("button", { name: "Repair service" }).click();
    expect(await calls(page)).toEqual([["install_service", {}]]);
  });

  test("untrusted pipe error shows the message and does not offer Repair service", async ({ page }) => {
    const msg = "\\\\.\\pipe\\lanroam is not served by the LANRoam service.";
    await open(page, { ...base, os: "windows", daemon: "error", daemon_message: msg, signed_in: false }, scheme);
    await expect(page.getByRole("heading", { name: "Service error" })).toBeVisible();
    await expect(page.getByRole("alert")).toContainText(msg);
    await expect(page.getByRole("heading", { name: "Service not running" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Repair service" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Install service" })).toHaveCount(0);
    await page.getByRole("button", { name: "Check again" }).click();
    expect(await calls(page)).toEqual([]);
  });

  test("signed out offers browser sign-in and the token hint", async ({ page }) => {
    await open(page, { ...base, signed_in: false }, scheme);
    await expect(page.getByRole("heading", { name: "Sign in", exact: true })).toBeVisible();
    await expect(page.getByText("lanroam login --token")).toBeVisible();
    await page.getByRole("button", { name: "Sign in with browser" }).click();
    expect(await calls(page)).toContainEqual(["sign_in", {}]);
  });

  test("waiting for the browser can be cancelled or reopened", async ({ page }) => {
    await open(page, { ...base, signed_in: false, signin: { phase: "waiting", expires_in: 230 } }, scheme);
    await expect(page.getByRole("heading", { name: "Waiting for your browser" })).toBeVisible();
    await expect(page.getByText("Expires in 4 minutes.")).toBeVisible();
    await page.getByRole("link", { name: "Open it again" }).click();
    await page.getByRole("button", { name: "Cancel" }).click();
    const c = (await calls(page)).map((x) => x[0]);
    expect(c).toEqual(expect.arrayContaining(["reopen_browser", "cancel_sign_in"]));
  });

  test("a sign-in names the Network and stores nothing until confirmed", async ({ page }) => {
    await open(page, { ...base, signed_in: false, signin: { phase: "confirm", network: "Their LAN", account: "Mallory Corp", approver_email: "" } }, scheme);
    await expect(page.getByRole("heading", { name: "Join this network?" })).toBeVisible();
    await expect(page.getByText("Their LAN").first()).toBeVisible();
    await expect(page.getByText("Mallory Corp").first()).toBeVisible();
    expect(await calls(page)).toEqual([]);
    await page.getByRole("button", { name: "Cancel" }).click();
    expect(await calls(page)).toEqual([["decline_sign_in", {}]]);
  });

  test("a sign-in names who approved it, as plain text", async ({ page }) => {
    const signin = { phase: "confirm", network: "Home", account: "Pat Lee", approver_email: "pat\u202e\u0007\n<b>@example.com" };
    await open(page, { ...base, signed_in: false, signin }, scheme);
    await expect(page.getByText(/^Approved by/)).toHaveText("Approved by pat<b>@example.com.", { useInnerText: true });
    await expect(page.locator(".ae-card b")).toHaveCount(0);
  });

  test("a sign-in cleans the Network and Account names", async ({ page }) => {
    const signin = { phase: "confirm", network: "Ho\u202eme\u0007", account: "Pat\u2066 Lee\n", approver_email: "" };
    await open(page, { ...base, signed_in: false, signin }, scheme);
    const card = await page.locator(".ae-card").textContent();
    expect(card).not.toMatch(/[\p{Cc}\p{Bidi_Control}]/u);
    expect(card).toContain("joined this computer to Home, owned by Pat Lee.");
    await expect(page.getByRole("button", { name: "Join Home", exact: true })).toBeVisible();
  });

  test("a sign-in says when the approver was not named", async ({ page }) => {
    for (const approver_email of ["", "\u202e "]) {
      await open(page, { ...base, signed_in: false, signin: { phase: "confirm", network: "Home", account: "Pat Lee", approver_email } }, scheme);
      await expect(page.getByText("The server did not name the approver.")).toBeVisible();
      await expect(page.getByText(/Approved by/)).toHaveCount(0);
      await expect(page.getByRole("button", { name: "Join Home" })).toBeVisible();
    }
  });

  test("confirming a sign-in joins the Network", async ({ page }) => {
    await open(page, { ...base, signed_in: false, signin: { phase: "confirm", network: "Home", account: "Pat Lee", approver_email: "pat@example.com" } }, scheme);
    await page.getByRole("button", { name: "Join Home" }).click();
    expect(await calls(page)).toEqual([["confirm_sign_in", {}]]);
  });

  test("a refused confirmation shows why and can be tried again", async ({ page }) => {
    await open(page, { ...base, signed_in: false, signin: { phase: "confirm", network: "Home", account: "Pat Lee", approver_email: "pat@example.com" } }, scheme);
    await page.evaluate(() => (window.__fail = "Could not reach the Admin server."));
    await page.getByRole("button", { name: "Join Home" }).click();
    await expect(page.getByRole("alert")).toContainText("Could not reach the Admin server.");
    await expect(page.getByRole("button", { name: "Join Home" })).toBeEnabled();
  });

  test("a failed sign-in shows why and offers another try", async ({ page }) => {
    await open(page, { ...base, signed_in: false, signin: { phase: "failed", message: "Sign-in timed out." } }, scheme);
    await expect(page.getByRole("alert")).toContainText("Sign-in timed out.");
    await expect(page.getByRole("button", { name: "Sign in with browser" })).toBeVisible();
  });

  test("networks list connects, disconnects and joins another", async ({ page }) => {
    const other = { ...home, id: "c", name: "Office", state: "offline", latency_ms: null };
    await open(page, { ...base, networks: [home, other, studio] }, scheme);
    await expect(page.getByRole("heading", { name: "Networks" })).toBeVisible();
    await expect(page.getByRole("listitem").filter({ hasText: "Home LAN" }).first()).toContainText("Connected·LAN 192.168.1.84·18 ms");
    await expect(page.getByText("Enable this device in Admin to connect.")).toBeVisible();
    const rows = page.getByRole("listitem").filter({ hasText: /Home LAN|Office|Studio/ });
    await expect(rows.nth(2).getByRole("button")).toBeDisabled();
    await rows.nth(1).getByRole("button", { name: "Connect" }).click();
    await rows.nth(0).getByRole("button", { name: "Disconnect" }).click();
    await page.getByRole("button", { name: "Join another network" }).click();
    expect(await calls(page)).toEqual([["connect", { network: "c" }], ["disconnect", {}], ["sign_in", {}]]);
  });

  test("a clicked connect shows connecting before the daemon answers", async ({ page }) => {
    const other = { ...home, id: "c", name: "Office", state: "offline", latency_ms: null, connect_phase: "" };
    await open(page, { ...base, networks: [other] }, scheme);
    await page.evaluate(() => {
      const invoke = window.__TAURI_INTERNALS__.invoke;
      window.__TAURI_INTERNALS__.invoke = (cmd, args) => (cmd === "connect" ? new Promise(() => {}) : invoke(cmd, args));
    });
    await page.getByRole("button", { name: "Connect" }).click();
    await expect(page.getByRole("button", { name: "Connecting…" })).toBeDisabled({ timeout: 500 });
  });

  test("networks from several accounts group under the account name", async ({ page }) => {
    const mine = { ...home, account_id: "acc_a", account: "Smith household" };
    const theirs = { ...home, id: "c", name: "Render farm", state: "offline", latency_ms: null, account_id: "acc_b", account: "Studio Collective" };
    const same = { ...theirs, id: "d", name: "Office", account_id: "acc_c" };
    await open(page, { ...base, networks: [mine, theirs, same] }, scheme);
    await expect(page.getByRole("heading", { level: 2, name: /household|Collective/ })).toHaveCount(3);
    await expect(page.getByRole("list", { name: "Smith household networks" }).getByRole("listitem")).toHaveCount(1);
    await expect(page.getByRole("list", { name: "Studio Collective networks" }).first()).toContainText("Render farm");
    await expect(page.getByRole("list", { name: "Networks", exact: true })).toHaveCount(0);
    await page.getByRole("list", { name: "Studio Collective networks" }).first().getByRole("button", { name: "Connect" }).click();
    expect(await calls(page)).toEqual([["connect", { network: "c" }]]);
  });

  test("one account keeps the flat networks list", async ({ page }) => {
    const mine = { ...home, account_id: "acc_a", account: "Smith household" };
    await open(page, { ...base, networks: [mine, { ...studio, account_id: "acc_a", account: "Smith household" }] }, scheme);
    await expect(page.getByRole("list", { name: "Networks", exact: true })).toBeVisible();
    await expect(page.getByText("Smith household")).toHaveCount(0);
  });

  test("a connected network shows its addresses and routes", async ({ page }) => {
    await open(page, { ...base, networks: [home, studio] }, scheme);
    const card = page.getByRole("region", { name: "Home LAN connection" });
    await expect(card.getByText("LAN IPv4")).toBeVisible();
    await expect(card.getByText("192.168.1.84")).toBeVisible();
    await expect(card.getByText("2001:db8:1::57")).toBeVisible();
    await expect(card.getByText("MAC address")).toBeVisible();
    await expect(card.getByText("02:4c:52:a1:b2:c3")).toBeVisible();
    await expect(page.getByText("172.16.208.2")).toHaveCount(0);
    await expect(card.getByText("192.168.0.0/24 via interface feth100")).toBeVisible();
    await expect(card.getByText("0.0.0.0/1 via 192.168.0.1")).toBeVisible();
    await expect(card.getByText("2001:db8:5::/48 pending: no IPv6 router on the home LAN yet")).toBeVisible();
    await expect(page.getByRole("region", { name: "Studio connection" })).toHaveCount(0);
  });

  test("live latency updates on connected networks including 0 ms and absent", async ({ page }) => {
    await page.clock.install();
    await open(page, { ...base, networks: [home] }, scheme);
    const row = page.getByRole("listitem").filter({ hasText: "Home LAN" }).first();
    await expect(row).toContainText("Connected·LAN 192.168.1.84·18 ms");
    await page.evaluate(() => (window.__state = { ...window.__state, networks: [{ ...window.__state.networks[0], latency_ms: 0 }] }));
    await page.clock.runFor(1500);
    await expect(row).toContainText("Connected·LAN 192.168.1.84·0 ms");
    await page.evaluate(() => (window.__state = { ...window.__state, networks: [{ ...window.__state.networks[0], latency_ms: null }] }));
    await page.clock.runFor(1500);
    await expect(row).toContainText("Connected·LAN 192.168.1.84");
    await expect(row).not.toContainText(" ms");
  });

  test("a connecting network shows its step and the last error", async ({ page }) => {
    const busy = { ...home, state: "connecting", lan_ipv4: "", lan_ipv6: "", active_routes: [], latency_ms: null, connect_phase: "waiting for the WireGuard handshake", last_error: "no DHCP lease from the LAN within 30s", next_attempt: "2026-01-02T03:04:05Z" };
    await open(page, { ...base, networks: [busy] }, scheme);
    await expect(page.getByRole("status")).toContainText("Connecting: waiting for the WireGuard handshake");
    await expect(page.getByText("Last attempt failed: no DHCP lease from the LAN within 30s")).toBeVisible();
    await expect(page.getByText(/Next attempt at/)).toBeVisible();
    await expect(page.getByRole("button", { name: "Connecting…" })).toBeDisabled();
    await expect(page.getByRole("region", { name: "Home LAN connection" })).toHaveCount(0);
  });

  test("an offline network says why the last connect failed", async ({ page }) => {
    const failed = { ...studio, state: "offline", last_error: "no WireGuard handshake with the Bridge within 10s", connect_phase: "", next_attempt: "" };
    await open(page, { ...base, networks: [failed] }, scheme);
    await expect(page.getByText("Last attempt failed: no WireGuard handshake with the Bridge within 10s")).toBeVisible();
  });

  test("suspended, signed-out and degraded networks render distinct labels and actions", async ({ page }) => {
    const suspended = { ...studio, id: "s", name: "Cabin", state: "suspended", degraded: false, address: "172.16.208.4" };
    const revoked = { ...studio, id: "r", name: "Old office", state: "revoked", degraded: false, address: "172.16.208.5" };
    const degraded = { ...studio, id: "d", name: "Workshop", state: "offline", degraded: true, address: "172.16.208.6" };
    await open(page, { ...base, networks: [suspended, revoked, degraded] }, scheme);

    const cabin = page.getByRole("listitem").filter({ hasText: "Cabin" });
    await expect(cabin.locator(".ae-status--degraded")).toHaveText("Suspended");
    await expect(cabin).toContainText("Suspended by Admin");
    await expect(cabin).not.toContainText("Disabled");
    await expect(cabin.getByRole("button", { name: "Connect" })).toBeDisabled();

    const oldOffice = page.getByRole("listitem").filter({ hasText: "Old office" });
    await expect(oldOffice.locator(".ae-status--down")).toHaveText("Signed out");
    await expect(oldOffice).toContainText("Sign in again to connect");
    await expect(oldOffice).not.toContainText("Disabled");
    await expect(oldOffice.getByRole("button", { name: "Connect" })).toHaveCount(0);
    await oldOffice.getByRole("button", { name: "Sign in" }).click();
    expect(await calls(page)).toContainEqual(["sign_in", {}]);

    const workshop = page.getByRole("listitem").filter({ hasText: "Workshop" });
    await expect(workshop.locator(".ae-status--degraded")).toHaveText("Degraded");
    await expect(workshop).toContainText("Cleanup pending");
    await expect(workshop.getByRole("button", { name: "Connect" })).toBeEnabled();

    await page.getByRole("link", { name: "Diagnostics" }).click();
    await expect(page.getByRole("listitem").filter({ hasText: "Cabin" }).locator(".ae-status--degraded")).toHaveText("Suspended");
    await expect(page.getByRole("listitem").filter({ hasText: "Old office" }).locator(".ae-status--down")).toHaveText("Signed out");
    const diagWorkshop = page.getByRole("listitem").filter({ hasText: "Workshop" });
    await expect(diagWorkshop.locator(".ae-status--degraded")).toHaveText("Degraded");
    await expect(diagWorkshop).toContainText("Cleanup pending");
  });

  test("update required disables connecting", async ({ page }) => {
    await open(page, { ...base, update: "required", networks: [{ ...home, state: "offline" }] }, scheme);
    await expect(page.getByRole("button", { name: "Connect" })).toBeDisabled();
  });

  test("a refused connect shows the daemon's message", async ({ page }) => {
    await open(page, { ...base, networks: [{ ...home, state: "offline" }] }, scheme);
    await page.evaluate(() => (window.__fail = "no route to the Bridge"));
    await page.getByRole("button", { name: "Connect" }).click();
    await expect(page.getByRole("alert")).toContainText("no route to the Bridge");
  });

  test("empty networks invites joining one", async ({ page }) => {
    await open(page, base, scheme);
    await expect(page.getByText("No networks yet")).toBeVisible();
    await page.getByRole("button", { name: "Join a network" }).click();
    expect(await calls(page)).toEqual([["sign_in", {}]]);
  });

  test("sign out is in the account menu", async ({ page }) => {
    await open(page, { ...base, networks: [home] }, scheme);
    await expect(page.locator(".ae-sidebar__footer .ae-avatar")).toHaveCount(0);
    await page.getByRole("button", { name: "Account menu" }).click();
    await page.getByRole("menuitem", { name: "Sign out" }).click();
    expect(await calls(page)).toEqual([["sign_out", {}]]);
  });

  test("sidebar footer shows the signed-in user's avatar, name and email", async ({ page }) => {
    await open(page, { ...base, user_name: "Jess Smith", user_email: "jess@example.net", networks: [home] }, scheme);
    const userBtn = page.getByRole("button", { name: "Jess Smith, account menu" });
    await expect(userBtn).toBeVisible();
    await expect(userBtn.locator(".ae-avatar")).toHaveText("JS");
    await expect(userBtn.locator(".ae-sidebar__user-name")).toHaveText("Jess Smith");
    await expect(userBtn.locator(".ae-sidebar__user-meta")).toHaveText("jess@example.net");
    await userBtn.click();
    await page.getByRole("menuitem", { name: "Sign out" }).click();
    expect(await calls(page)).toEqual([["sign_out", {}]]);
  });

  test("sidebar footer falls back to email when display name is absent", async ({ page }) => {
    await open(page, { ...base, user_name: "", user_email: "pat.lee@example.net", networks: [home] }, scheme);
    const userBtn = page.getByRole("button", { name: "pat.lee@example.net, account menu" });
    await expect(userBtn).toBeVisible();
    await expect(userBtn.locator(".ae-avatar")).toHaveText("PL");
    await expect(userBtn.locator(".ae-sidebar__user-name")).toHaveText("pat.lee@example.net");
    await expect(userBtn.locator(".ae-sidebar__user-meta")).toHaveCount(0);
  });
});

const goTo = (page, name) => page.getByRole("link", { name }).click();

test.describe(`settings ${scheme}`, () => {
  const withNet = (n = {}) => ({ ...base, networks: [{ ...home, ...n }] });

  test("mode and routes call the daemon and Subnet mode takes routes", async ({ page }) => {
    await open(page, withNet(), scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
    await expect(page.getByLabel("Network", { exact: true })).toHaveCount(0);
    await expect(page.getByRole("textbox", { name: "Extra routes" })).toBeDisabled();
    await expect(page.getByText("Switch to Subnet mode to add routes.")).toBeVisible();
    await page.getByRole("radio", { name: "Subnet" }).click();
    expect(await calls(page)).toEqual([["set_mode", { network_id: "a", mode: "subnet", routes: [] }]]);
  });

  test("subnet routes are listed, added and removed", async ({ page }) => {
    await open(page, withNet({ mode: "subnet", routes: ["10.20.0.0/16", "172.16.5.0/24"] }), scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    await expect(page.getByRole("radio", { name: "Subnet" })).toBeChecked();
    await expect(page.getByText("172.16.5.0/24")).toBeVisible();
    await page.getByRole("textbox", { name: "Extra routes" }).fill("192.168.50.0/24");
    await page.getByRole("button", { name: "Add route" }).click();
    await page.getByRole("button", { name: "Remove 10.20.0.0/16" }).click();
    expect(await calls(page)).toEqual([
      ["set_mode", { network_id: "a", mode: "subnet", routes: ["10.20.0.0/16", "172.16.5.0/24", "192.168.50.0/24"] }],
      ["set_mode", { network_id: "a", mode: "subnet", routes: ["172.16.5.0/24"] }],
    ]);
  });

  test("multiple networks let you pick which network to configure routing for", async ({ page }) => {
    const office = { ...home, id: "b", name: "Office", state: "offline", mode: "subnet", routes: ["10.9.0.0/16"], lan_ipv4: "", lan_ipv6: "", active_routes: [], latency_ms: null };
    await open(page, { ...base, networks: [home, office] }, scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    const picker = page.getByLabel("Network", { exact: true });
    await expect(picker).toHaveValue("a");
    await expect(page.getByRole("radio", { name: "Full" })).toBeChecked();

    await picker.selectOption("b");
    await expect(picker).toHaveValue("b");
    await expect(page.getByRole("radio", { name: "Subnet" })).toBeChecked();
    await expect(page.getByText("10.9.0.0/16")).toBeVisible();

    await page.getByRole("textbox", { name: "Extra routes" }).fill("10.10.0.0/16");
    await page.getByRole("button", { name: "Add route" }).click();
    await page.getByRole("button", { name: "Remove 10.9.0.0/16" }).click();
    await page.getByRole("radio", { name: "Full" }).click();

    expect(await calls(page)).toEqual([
      ["set_mode", { network_id: "b", mode: "subnet", routes: ["10.9.0.0/16", "10.10.0.0/16"] }],
      ["set_mode", { network_id: "b", mode: "subnet", routes: [] }],
      ["set_mode", { network_id: "b", mode: "full", routes: [] }],
    ]);
  });

  test("routing picker distinguishes networks from different accounts", async ({ page }) => {
    const a = { ...home, id: "a", name: "Home LAN", account_id: "acc_1", account: "Smith household" };
    const b = { ...home, id: "b", name: "Home LAN", state: "offline", account_id: "acc_2", account: "Studio Collective" };
    await open(page, { ...base, networks: [a, b] }, scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    await expect(page.getByLabel("Network", { exact: true }).locator("option")).toHaveText([
      "Home LAN (Smith household)",
      "Home LAN (Studio Collective)",
    ]);
  });

  test("a route the daemon refuses shows why", async ({ page }) => {
    await open(page, withNet({ mode: "subnet" }), scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    await page.evaluate(() => (window.__fail = '"nope" is not an IPv4 CIDR'));
    await page.getByRole("textbox", { name: "Extra routes" }).fill("nope");
    await page.getByRole("button", { name: "Add route" }).click();
    await expect(page.getByRole("alert")).toContainText("is not an IPv4 CIDR");
  });

  test("a half-typed route survives the next refresh", async ({ page }) => {
    await page.clock.install();
    await open(page, withNet({ mode: "subnet" }), scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    const box = page.getByRole("textbox", { name: "Extra routes" });
    await box.fill("10.9.");
    await page.evaluate(() => (window.__state = { ...window.__state, networks: [{ ...window.__state.networks[0], latency_ms: 99 }] }));
    await page.clock.runFor(2000);
    await expect(box).toBeFocused();
    await expect(box).toHaveValue("10.9.");
  });

  for (const label of ["Extra routes", "Admin server"]) {
    test(`${label} keeps its text, cursor and focus through refreshes`, async ({ page }) => {
      await page.clock.install();
      await open(page, withNet({ mode: "subnet" }), scheme, { get_settings: prefs });
      await goTo(page, "Settings");
      const box = page.getByRole("textbox", { name: label });
      await box.fill("half-typed");
      await box.evaluate((el) => el.setSelectionRange(2, 5, "backward"));
      const selection = () => box.evaluate((el) => [el.selectionStart, el.selectionEnd, el.selectionDirection]);
      for (const version of ["1.0.3", "1.0.4"]) {
        await page.evaluate((v) => (window.__replies.get_settings = { ...window.__replies.get_settings, version: v }), version);
        await page.clock.runFor(2000);
        await expect(page.getByText(`Version ${version}.`)).toBeVisible();
        await expect(box).toBeFocused();
        expect(await box.inputValue()).toBe("half-typed");
        expect(await selection()).toEqual([2, 5, "backward"]);
      }
      await box.blur();
      await page.evaluate(() => (window.__replies.get_settings = { ...window.__replies.get_settings, version: "1.0.5" }));
      await page.clock.runFor(2000);
      await expect(page.getByText("Version 1.0.5.")).toBeVisible();
      expect(await box.inputValue()).toBe("half-typed");
      await expect(box).not.toBeFocused();
    });
  }

  test("an added route leaves the box and a refused one stays in it", async ({ page }) => {
    await open(page, withNet({ mode: "subnet" }), scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    const box = page.getByRole("textbox", { name: "Extra routes" });
    await page.evaluate(() => (window.__fail = "not a CIDR"));
    await box.fill("10.9.0.0/16");
    await box.press("Enter");
    await expect(page.getByRole("alert")).toContainText("not a CIDR");
    await expect(box).toHaveValue("10.9.0.0/16");
    await page.evaluate(() => (window.__fail = null));
    await box.press("Enter");
    await expect(page.getByRole("alert")).toHaveCount(0);
    await expect(box).toHaveValue("");
  });

  test("a half-typed route is not carried to another network", async ({ page }) => {
    await open(page, { ...base, networks: [{ ...home, mode: "subnet" }, { ...studio, mode: "subnet" }] }, scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    const box = page.getByRole("textbox", { name: "Extra routes" });
    await box.fill("10.9.");
    await page.getByLabel("Network", { exact: true }).selectOption("b");
    await expect(box).toHaveValue("");
  });

  test("a saved Admin server shows the address the service keeps", async ({ page }) => {
    await open(page, { ...base, networks: [] }, scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    const field = page.getByLabel("Admin server");
    await field.fill("https://staging.example.net/");
    await page.evaluate(() => (window.__state = { ...window.__state, admin_url: "https://staging.example.net" }));
    await field.press("Enter");
    await expect(field).toHaveValue("https://staging.example.net");
  });

  test("launch at login, auto updates and check now", async ({ page }) => {
    await open(page, withNet(), scheme, { get_settings: prefs, check_update: "1.2.0" });
    await goTo(page, "Settings");
    await expect(page.getByText("Version 1.0.2. Up to date, checked 14 Dec 2025")).toBeVisible();
    await page.getByRole("switch", { name: "Launch at login" }).click();
    await page.getByRole("switch", { name: /Check for updates automatically/ }).click();
    await page.getByRole("button", { name: "Check now" }).click();
    expect(await calls(page)).toEqual([["set_launch_at_login", { enabled: false }], ["set_auto_update", { enabled: false }], ["check_update", {}]]);
    await expect(page.getByRole("status").filter({ hasText: "update is available" })).toBeVisible();
  });

  test("release candidates can be turned on", async ({ page }) => {
    await open(page, withNet(), scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    const rc = page.getByRole("switch", { name: /Get release candidates/ });
    await expect(rc).not.toBeChecked();
    await rc.click();
    expect(await calls(page)).toEqual([["set_release_candidates", { enabled: true }]]);
  });

  test("release candidates are not offered where the app does not install updates", async ({ page }) => {
    await open(page, withNet(), scheme, { get_settings: { ...prefs, release_candidates: null } });
    await goTo(page, "Settings");
    await expect(page.getByRole("switch", { name: /Check for updates automatically/ })).toBeVisible();
    await expect(page.getByRole("switch", { name: /Get release candidates/ })).toHaveCount(0);
  });

  test("an outdated service is updated from the banner", async ({ page }) => {
    await open(page, { ...withNet(), version: "1.0.2", app_version: "1.1.0", service_outdated: true }, scheme);
    const banner = page.getByRole("alert").filter({ hasText: "Service update needed" });
    await expect(banner).toContainText("The service is 1.0.2 and this app is 1.1.0.");
    await banner.getByRole("button", { name: "Update service" }).click();
    expect(await calls(page)).toEqual([["install_service", {}]]);
  });

  test("an outdated service shows progress, then why an update failed", async ({ page }) => {
    const s = { ...withNet(), version: "1.0.2", app_version: "1.1.0", service_outdated: true };
    await page.clock.install();
    await open(page, { ...s, install: { phase: "installing" } }, scheme);
    await expect(page.getByRole("status").filter({ hasText: "Updating the service" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Update service" })).toHaveCount(0);
    await page.evaluate((st) => (window.__state = st), { ...s, install: { phase: "failed", message: "The administrator prompt was cancelled." } });
    await page.clock.runFor(1500);
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByText("The administrator prompt was cancelled.")).toBeVisible();
    expect(await calls(page)).toEqual([["install_service", {}]]);
  });

  test("an available update can be installed", async ({ page }) => {
    await open(page, withNet(), scheme, { get_settings: { ...prefs, app_update: "1.2.0" } });
    await goTo(page, "Settings");
    await page.getByRole("button", { name: "Install update" }).click();
    expect(await calls(page)).toContainEqual(["install_update", {}]);
  });

  test("the Admin server is saved from Advanced and a refusal is shown", async ({ page }) => {
    await open(page, { ...base, networks: [home] }, scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    const field = page.getByLabel("Admin server");
    await expect(field).toHaveValue("https://admin.example.net");
    await field.fill("https://staging.example.net");
    await page.getByRole("button", { name: "Save" }).click();
    expect(await calls(page)).toContainEqual(["set_admin_server", { url: "https://staging.example.net" }]);
    await page.evaluate(() => (window.__fail = "sign out of your networks before changing the Admin server"));
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("alert")).toContainText("sign out of your networks");
  });

  test("with no network the routing controls are disabled", async ({ page }) => {
    await open(page, base, scheme, { get_settings: prefs });
    await page.getByRole("button", { name: "Join a network" }).waitFor();
    await goTo(page, "Settings");
    await expect(page.getByText("Join a network to change its routing.")).toBeVisible();
    await expect(page.getByRole("radio", { name: "Full" })).toBeDisabled();
    await expect(page.getByRole("switch", { name: /Block local IPv6/ })).toHaveCount(0);
  });

  test("block local IPv6 switch shows only in Full mode, updates through set_mode and reverts on error", async ({ page }) => {
    await open(page, withNet({ mode: "full", local_ipv6: "block" }), scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    const sw = page.getByRole("switch", { name: /Block local IPv6/ });
    await expect(sw).toBeVisible();
    await expect(sw).toBeChecked();
    await expect(page.getByText("When Home LAN has none.")).toBeVisible();

    await sw.click();
    expect(await calls(page)).toEqual([["set_mode", { network_id: "a", mode: "full", routes: [], local_ipv6: "allow" }]]);

    await page.evaluate(() => (window.__fail = "cannot reach Admin, so the route mode was not changed; try again when you are online"));
    await sw.click();
    await expect(page.getByRole("alert")).toContainText("cannot reach Admin");
    await expect(sw).toBeChecked();

    await page.evaluate(() => {
      window.__fail = null;
      window.__calls = [];
      window.__state = { ...window.__state, networks: [{ ...window.__state.networks[0], local_ipv6: "allow" }] };
    });
    await page.getByRole("link", { name: "Networks" }).click();
    await goTo(page, "Settings");
    await expect(sw).not.toBeChecked();
    await sw.click();
    expect(await calls(page)).toEqual([["set_mode", { network_id: "a", mode: "full", routes: [], local_ipv6: "block" }]]);

    await open(page, withNet({ mode: "subnet", local_ipv6: "block" }), scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    await expect(page.getByRole("switch", { name: /Block local IPv6/ })).toHaveCount(0);
  });

  test("block while reconnecting switch shows only in Full mode, updates through set_mode and reverts on error", async ({ page }) => {
    await open(page, withNet({ mode: "full", block_reconnecting: false }), scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    const sw = page.getByRole("switch", { name: /Block traffic while reconnecting/ });
    await expect(sw).not.toBeChecked();
    await expect(page.getByText("Nothing gets online until the connection is back.")).toBeVisible();

    await sw.click();
    expect(await calls(page)).toEqual([["set_mode", { network_id: "a", mode: "full", routes: [], block_reconnecting: true }]]);

    await page.evaluate(() => (window.__fail = "cannot reach Admin, so the routing settings were not changed; try again when you are online"));
    await sw.click();
    await expect(page.getByRole("alert")).toContainText("cannot reach Admin");
    await expect(sw).not.toBeChecked();

    await open(page, withNet({ mode: "full", block_reconnecting: true }), scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    await expect(sw).toBeChecked();
    await sw.click();
    expect(await calls(page)).toEqual([["set_mode", { network_id: "a", mode: "full", routes: [], block_reconnecting: false }]]);

    await open(page, withNet({ mode: "subnet", block_reconnecting: true }), scheme, { get_settings: prefs });
    await goTo(page, "Settings");
    await expect(page.getByRole("switch", { name: /Block traffic while reconnecting/ })).toHaveCount(0);
  });

  test("the tray can open the Settings page", async ({ page }) => {
    await open(page, withNet(), scheme, { get_settings: prefs, take_page: "settings" });
    await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  });
});

test.describe(`diagnostics ${scheme}`, () => {
  const state = { ...base, networks: [home] };

  test("lists status, filters logs and exports", async ({ page }) => {
    await open(page, state, scheme, { get_logs: logLines, export_diag: "/Users/me/Downloads/lanroam-diagnostics-1.json" });
    await goTo(page, "Diagnostics");
    await expect(page.getByText("lanroamd 1.0.2 · /var/run/lanroam.sock")).toBeVisible();
    await expect(page.getByText("LAN 192.168.1.84 · MAC 02:4c:52:a1:b2:c3 · WireGuard 172.16.208.2", { exact: true })).toBeVisible();
    await expect(page.getByText("update check: 1.0.2 is current")).toBeVisible();
    await page.getByRole("button", { name: "Info" }).click();
    await expect(page.getByText("update check: 1.0.2 is current")).toBeHidden();
    await page.getByRole("button", { name: "Export diagnostics" }).click();
    await expect(page.getByRole("status")).toContainText("Saved to /Users/me/Downloads/lanroam-diagnostics-1.json");
  });

  test("shows WireGuard address alongside Home LAN IP even without a MAC address", async ({ page }) => {
    const noMac = { ...home, mac_address: "" };
    const offline = { ...studio, id: "o", name: "Office", state: "offline", address: "172.16.208.9" };
    await open(page, { ...base, networks: [noMac, offline] }, scheme, { get_logs: [] });
    await goTo(page, "Diagnostics");
    await expect(page.getByText("LAN 192.168.1.84 · WireGuard 172.16.208.2", { exact: true })).toBeVisible();
    await expect(page.getByText("Not connected · WireGuard 172.16.208.9", { exact: true })).toBeVisible();
  });

  test("a log filter survives new lines", async ({ page }) => {
    await page.clock.install();
    await open(page, state, scheme, { get_logs: logLines });
    await goTo(page, "Diagnostics");
    await page.getByRole("searchbox", { name: "Search logs" }).fill("reconnect");
    await page.evaluate(() => (window.__replies.get_logs = [...window.__replies.get_logs, { time: "09:41:00", level: "info", msg: "later line" }]));
    await page.clock.runFor(1500);
    await expect(page.locator(".ae-log-viewer__line", { hasText: "later line" })).toHaveCount(1);
    await expect(page.getByText("later line")).toBeHidden();
    await expect(page.getByRole("searchbox", { name: "Search logs" })).toHaveValue("reconnect");
  });

  test("log search and filters stay put through every refresh", async ({ page }) => {
    await page.clock.install();
    await open(page, state, scheme, { get_logs: logLines });
    await goTo(page, "Diagnostics");
    const box = page.getByRole("searchbox", { name: "Search logs" });
    await page.getByRole("button", { name: "Debug" }).click();
    await page.getByRole("button", { name: "Wrap" }).click();
    await box.fill("reconnect");
    await box.evaluate((el) => el.setSelectionRange(2, 5));
    for (const msg of ["first later line", "second later line", "third later line"]) {
      await page.evaluate((m) => (window.__replies.get_logs = [...window.__replies.get_logs, { time: "09:41:00", level: "info", msg: m }]), msg);
      await page.clock.runFor(2000);
      await expect(page.locator(".ae-log-viewer__line", { hasText: msg })).toHaveCount(1);
      expect(await box.inputValue()).toBe("reconnect");
      await expect(box).toBeFocused();
      expect(await box.evaluate((el) => [el.selectionStart, el.selectionEnd])).toEqual([2, 5]);
      expect(await page.getByRole("button", { name: "Debug" }).getAttribute("aria-pressed")).toBe("false");
      expect(await page.getByRole("button", { name: "Wrap" }).getAttribute("aria-pressed")).toBe("false");
    }
  });

  test("renders structured log attributes and filters by level and attribute", async ({ page }) => {
    const structured = [
      { time: "09:12:01", level: "warn", msg: "session lost; rebuilding", attrs: { network: "Home", reason: "lease changed" } },
      { time: "09:12:05", level: "error", msg: "up failed", attrs: { err: "<b>timeout</b>", network: "Studio" } },
    ];
    await open(page, state, scheme, { get_logs: structured });
    await goTo(page, "Diagnostics");
    await expect(page.getByText('session lost; rebuilding network=Home reason="lease changed"')).toBeVisible();
    await expect(page.getByText("up failed err=<b>timeout</b> network=Studio")).toBeVisible();
    await page.getByRole("searchbox", { name: "Search logs" }).fill("lease changed");
    await expect(page.locator(".ae-log-viewer__line:visible")).toHaveCount(1);
    await page.getByRole("button", { name: "Warn" }).click();
    await expect(page.locator(".ae-log-viewer__line:visible")).toHaveCount(0);
  });
});

for (const [name, net] of Object.entries({
  reconnecting: { state: "connecting", last_error: "no route to the bridge endpoint" },
  revoked: { state: "revoked" },
})) {
  test(`says traffic is blocked and offers to disconnect while ${name}`, async ({ page }) => {
    const blocked = { ...home, ...net, lan_ipv4: "", active_routes: [], traffic_blocked: true };
    await open(page, { ...base, update: "required", networks: [blocked] });
    const warning = page.locator(".ae-alert").filter({ hasText: "Traffic is blocked" });
    await expect(warning).toContainText("Disconnect to go online without LANRoam.");
    await page.getByRole("button", { name: "Disconnect", exact: true }).click();
    expect(await page.evaluate(() => window.__calls.some(([c]) => c === "disconnect"))).toBe(true);
    await page.evaluate((s) => (window.__state = s), { ...base, networks: [home] });
    await expect(warning).toHaveCount(0);
  });
}

test("says why home names do not resolve", async ({ page }) => {
  await open(page, { ...base, networks: [{ ...home, refused_domain: "co.uk" }] });
  const warning = page.locator(".ae-alert").filter({ hasText: "Home names may not resolve" });
  await expect(warning).toContainText("The home network uses the public domain co.uk. Change it on the home router.");
  await page.evaluate((s) => (window.__state = s), { ...base, networks: [home] });
  await expect(warning).toHaveCount(0);
});

test("warns while another program keeps changing the DNS settings", async ({ page }) => {
  await open(page, { ...base, networks: [{ ...home, dns_contested: true }] });
  const warning = page.locator(".ae-alert").filter({ hasText: "DNS settings keep changing" });
  await expect(warning).toContainText("Another program is changing them, so names may not resolve.");
  await page.evaluate((s) => (window.__state = s), { ...base, networks: [home] });
  await expect(warning).toHaveCount(0);
});

test("warns while the home network gives no DNS server", async ({ page }) => {
  await open(page, { ...base, networks: [{ ...home, local_dns: true }] });
  const warning = page.locator(".ae-alert").filter({ hasText: "No home DNS server" });
  await expect(warning).toContainText("Lookups use this computer's usual DNS.");
  await page.evaluate((s) => (window.__state = s), { ...base, networks: [home] });
  await expect(warning).toHaveCount(0);
});

const shownBanners = (page) => page.locator(".ae-alert strong").allTextContents();

test("an outdated service waiting for a restart says so", async ({ page }) => {
  const outdated = { ...base, app_version: "1.1.0", service_outdated: true, networks: [home] };
  await open(page, { ...outdated, install: { phase: "reboot_required" } });
  await expect(page.locator(".ae-alert__body > p")).toHaveText("Restart Windows to finish installing the service.");
});

test("banners that show together come in order and never contradict", async ({ page }) => {
  const blocked = { ...home, state: "connecting", traffic_blocked: true };
  const outdated = { app_version: "1.1.0", service_outdated: true };
  for (const [state, want] of [
    [{ update: "required", networks: [blocked] }, ["Traffic is blocked", "Update required to connect"]],
    [{ ...outdated, update: "required", networks: [blocked] }, ["Traffic is blocked", "Service update needed"]],
    [{ update: "required", networks: [{ ...home, dns_contested: true }] }, ["Update required to reconnect", "DNS settings keep changing"]],
    [{ networks: [{ ...home, local_dns: true, dns_contested: true }] }, ["No home DNS server"]],
  ]) {
    await open(page, { ...base, ...state });
    await expect(page.getByRole("heading", { name: "Networks" })).toBeVisible();
    expect(await shownBanners(page)).toEqual(want);
  }
});

test("an update waits until blocked traffic is let out", async ({ page }) => {
  await open(page, { ...base, update: "required", networks: [{ ...home, state: "connecting", traffic_blocked: true }] });
  const banner = page.getByRole("alert").filter({ hasText: "Update required" });
  await expect(banner).toContainText("Disconnect before you update.");
  await expect(banner.getByRole("button", { name: "Update LANRoam…" })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Disconnect", exact: true })).toBeEnabled();
});

test("a connected network can be disconnected when an update is required", async ({ page }) => {
  await open(page, { ...base, update: "required", networks: [home] });
  await page.getByRole("button", { name: "Disconnect", exact: true }).click();
  expect((await calls(page)).map(([c]) => c)).toEqual(["disconnect"]);
});

test("update required shows what to do and offers the update", async ({ page }) => {
  await open(page, { ...base, update: "required", networks: [{ ...home, state: "offline" }] });
  await expect(page.getByRole("alert")).toContainText("LANRoam needs 1.1.0 or later. You have 1.0.2.");
  await page.getByRole("button", { name: "Update LANRoam…" }).click();
  expect(await calls(page)).toEqual([["install_update", {}]]);
});

test("a refresh is not read out as a whole window", async ({ page }) => {
  await open(page, { ...base, networks: [home] });
  await expect(page.getByRole("heading", { name: "Networks" })).toBeVisible();
  await expect(page.locator("#app")).not.toHaveAttribute("aria-live");
});

test("polling waits for the last refresh to finish", async ({ page }) => {
  await page.clock.install();
  await open(page, { ...base, networks: [home] });
  await expect(page.getByText("18 ms")).toBeVisible();
  await hold(page, "get_state");
  await page.clock.runFor(8000);
  expect(await heldCount(page)).toBe(1);
  await release(page, { ...base, networks: [{ ...home, latency_ms: 31 }] });
  await expect(page.getByText("31 ms")).toBeVisible();
  await page.clock.runFor(2000);
  expect(await heldCount(page)).toBe(1);
});

test("polling goes on after a refresh fails", async ({ page }) => {
  await page.clock.install();
  await open(page, { ...base, networks: [home] });
  await expect(page.getByText("18 ms")).toBeVisible();
  await page.evaluate(() => {
    const invoke = window.__TAURI_INTERNALS__.invoke;
    window.__TAURI_INTERNALS__.invoke = async () => {
      window.__TAURI_INTERNALS__.invoke = invoke;
      throw "lost";
    };
  });
  await setLatency(page, 32);
  await page.clock.runFor(4000);
  await expect(page.getByText("32 ms")).toBeVisible();
});

test("a slow poll cannot put back what an action changed", async ({ page }) => {
  await page.clock.install();
  await open(page, { ...base, networks: [home] });
  await expect(page.getByText("18 ms")).toBeVisible();
  await hold(page, "get_state");
  await page.clock.runFor(2000);
  expect(await heldCount(page)).toBe(1);
  await page.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect.poll(() => heldCount(page)).toBe(2);
  const off = { ...base, networks: [{ ...home, state: "offline", latency_ms: null }] };
  await page.evaluate((s) => window.__held.pop()(s), off);
  await expect(page.getByRole("button", { name: "Connect", exact: true })).toBeVisible();
  await release(page, { ...base, networks: [home] });
  await page.evaluate(() => new Promise((r) => setTimeout(r, 50)));
  await expect(page.getByRole("button", { name: "Connect", exact: true })).toBeVisible();
});

test("a page the tray asks for opens even when an action overtakes that refresh", async ({ page }) => {
  await page.clock.install();
  await open(page, { ...base, networks: [home] }, "light", { get_settings: prefs });
  await expect(page.getByText("18 ms")).toBeVisible();
  await hold(page, "take_page");
  await page.clock.runFor(2000);
  expect(await heldCount(page)).toBe(1);
  await page.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect.poll(() => heldCount(page)).toBe(2);
  await release(page, "settings");
  await expect.poll(() => heldCount(page)).toBe(2);
  await page.evaluate(() => window.__held.forEach((answer) => answer(null)));
  await expect(page.getByRole("switch", { name: "Launch at login" })).toBeChecked();
});

const confirming = { ...base, signed_in: false, signin: { phase: "confirm", network: "Home", account: "Pat Lee", approver_email: "" } };
for (const [name, state, cmd, first, second] of [
  ["sign-in", { ...base, signed_in: false }, "sign_in", "Sign in with browser", "Sign in with browser"],
  ["confirmation", confirming, "confirm_sign_in", "Join Home", "Join Home"],
  ["refusal", confirming, "decline_sign_in", "Cancel", "Cancel"],
  ["confirmation then a refusal", confirming, "confirm_sign_in", "Join Home", "Cancel"],
]) {
  test(`a second click sends no second ${name}`, async ({ page }) => {
    await open(page, state);
    await hold(page, cmd);
    await page.getByRole("button", { name: first }).click();
    await page.getByRole("button", { name: second }).click();
    expect((await calls(page)).map(([c]) => c)).toEqual([cmd]);
    await release(page, null);
    await page.evaluate(() => new Promise((r) => setTimeout(r, 50)));
    await page.getByRole("button", { name: first }).click();
    expect((await calls(page)).map(([c]) => c)).toEqual([cmd, cmd]);
  });
}

test("a click while the answer is being shown sends nothing", async ({ page }) => {
  await open(page, confirming);
  const join = page.getByRole("button", { name: "Join Home" });
  await expect(join).toBeVisible();
  await hold(page, "get_state");
  await join.click();
  await expect.poll(() => heldCount(page)).toBeGreaterThan(0);
  await join.click();
  expect(await calls(page)).toEqual([["confirm_sign_in", {}]]);
});

test("a poll does not let a second click through before the answer is shown", async ({ page }) => {
  await page.clock.install();
  await open(page, confirming);
  const join = page.getByRole("button", { name: "Join Home" });
  await expect(join).toBeVisible();
  await hold(page, "get_state");
  await join.click();
  await expect.poll(() => heldCount(page)).toBe(1);
  await page.clock.runFor(4000);
  await release(page, { ...base, networks: [home] });
  await page.evaluate(() => new Promise((r) => setTimeout(r, 50)));
  if (await join.isVisible()) await join.click();
  expect(await calls(page)).toEqual([["confirm_sign_in", {}]]);
  await expect(page.getByRole("heading", { name: "Networks" })).toBeVisible();
});

test("a running update does not stop a sign-in", async ({ page }) => {
  await open(page, { ...base, update: "required", networks: [{ ...home, state: "revoked" }] });
  await hold(page, "install_update");
  await page.getByRole("button", { name: "Update LANRoam…" }).click();
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  expect((await calls(page)).map(([c]) => c)).toEqual(["install_update", "sign_in"]);
});

test("AE assets load under the app CSP with no console errors", async ({ page }) => {
  const problems = [];
  page.on("console", (m) => m.type() === "error" && problems.push(m.text()));
  page.on("requestfailed", (r) => problems.push(r.url()));
  page.on("response", (r) => r.status() >= 400 && problems.push(`${r.status()} ${r.url()}`));
  await open(page, { ...base, networks: [home] }, "dark", { get_logs: logLines });
  await goTo(page, "Diagnostics");
  await page.getByRole("button", { name: "Info" }).waitFor();
  await page.evaluate(() => document.fonts.ready);
  expect(await page.evaluate(() => [...document.fonts].some((f) => f.family.includes("Red Hat") && f.status === "loaded"))).toBe(true);
  expect(await page.evaluate(() => document.documentElement.dataset.theme)).toBe("dark");
  expect(problems).toEqual([]);
});

test("about shows the version and sends links to the system browser", async ({ page }) => {
  await open(page, base, "light", { get_about: { version: "1.0.2" } }, "/about.html");
  await expect(page.getByText("Version 1.0.2")).toBeVisible();
  await page.getByRole("link", { name: "Source" }).click();
  await page.getByRole("link", { name: "An Applied Entropy project" }).click();
  expect(await calls(page)).toEqual([
    ["open_link", { url: "https://github.com/applied-chaos/lanroam" }],
    ["open_link", { url: "https://appliedentropy.dev" }],
  ]);
});

test("about still opens when the app cannot answer", async ({ page }) => {
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.addInitScript(() => (window.__TAURI_INTERNALS__ = { invoke: async () => { throw "no answer"; } }));
  await page.goto("/about.html");
  await expect(page.getByRole("heading", { name: "LANRoam" })).toBeVisible();
  await expect(page.getByText("Version")).toHaveCount(0);
  await page.getByRole("link", { name: "Source" }).click();
  await page.evaluate(() => new Promise((r) => setTimeout(r, 50)));
  expect(errors).toEqual([]);
});

test("names from the daemon are escaped", async ({ page }) => {
  await open(page, {
    ...base,
    user_name: "<b>Jess</b>",
    user_email: "<script>alert(1)</script>@example.net",
    networks: [{ ...home, name: "<img src=x onerror=alert(1)>" }],
  });
  await expect(page.getByText("<img src=x onerror=alert(1)>", { exact: true })).toBeVisible();
  await expect(page.locator(".ae-sidebar__user-name")).toHaveText("<b>Jess</b>");
  await expect(page.locator(".ae-sidebar__user-meta")).toHaveText("<script>alert(1)</script>@example.net");
});

test("the About window's band and rule span the window", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 400 });
  await open(page, base, "light", { get_about: { version: "1.0.2" } }, "/about.html");
  const widths = () => page.locator(".lr-about__band, .ae-spectrum-rule").evaluateAll((els) => els.map((el) => el.getBoundingClientRect()).map((r) => [r.x, r.width]));
  await expect.poll(widths).toEqual([[0, 320], [0, 320]]);
  expect(await page.locator(".lr-about__band").evaluate((el) => el.getBoundingClientRect().y)).toBe(0);
});

test("about brand mark inherits the light foreground on the ink band in light mode", async ({ page }) => {
  await open(page, base, "light", { get_about: { version: "1.0.2" } }, "/about.html");
  const colors = await page.evaluate(() => ({
    band: getComputedStyle(document.querySelector(".lr-about__band")).color,
    brand: getComputedStyle(document.querySelector(".lr-about__band .ae-brand")).color,
  }));
  expect(colors.brand).toBe(colors.band);
});

const office = { ...home, id: "h", name: "Head office", account_id: "n", account: "Northwind Studio", active_routes: [], routes: [], managed: [], local_lan_blocked: false, held: null };
const second = { ...office, id: "s", name: "Studio", state: "offline", lan_ipv4: "", latency_ms: null };
const other = { ...second, id: "r", name: "Home", account_id: "r", account: "Rivera home" };
const idle = (n, held, over = {}) => ({ ...n, state: "offline", lan_ipv4: "", latency_ms: null, held, last_error: "dropped", ...over });
const updateAsk = (dropped) => ({ account_id: "n", account: "Northwind Studio", dropped, when: "28 December", kind: "update", minimum: "1.2.0", deadline: "" });
const signInAsk = (dropped) => ({ account_id: "n", account: "Northwind Studio", dropped, when: "tomorrow, 09:41", kind: "sign_in", connects_again: true, due_at: "", network_id: "h" });
const due = [office, second, other];
const dropped = (held) => [idle(office, held), idle(second, held), other];
const blocked = (held) => [idle(office, held, { traffic_blocked: true }), idle(second, held), other];
const org = (networks, ...asks) => ({ ...base, networks, asks });

for (const [name, state, lead, text, button, sends] of [
  ["update due", org(due, updateAsk(false)), "Update by 28 December", "After that, you can't connect to Northwind Studio.", "Update LANRoam…", ["install_update"]],
  ["update required", org(dropped("update"), updateAsk(true)), "Update required to connect", "Northwind Studio needs 1.2.0. You have 1.0.2.", "Update LANRoam…", ["install_update"]],
  ["update required while blocked", org(blocked("update"), updateAsk(true)), "Traffic is blocked until you update", "Northwind Studio needs 1.2.0. Disconnect to download it.", "Disconnect and update…", ["disconnect", "install_update"]],
  ["sign-in due", org(due, signInAsk(false)), "Sign in by tomorrow, 09:41", "After that, Northwind Studio disconnects.", "Sign in", ["sign_in_again"]],
  ["sign-in needed", org(dropped("sign_in"), signInAsk(true)), "Sign in to Northwind Studio", "Its networks reconnect when you sign in.", "Sign in", ["sign_in_again"]],
  ["sign-in needed while blocked", org(blocked("sign_in"), signInAsk(true)), "Traffic is blocked until you sign in", "Disconnect from Northwind Studio, then sign in.", "Disconnect and sign in", ["disconnect", "sign_in_again"]],
]) {
  test(`${name}: one banner, and its button sends ${sends.join(" then ")}`, async ({ page }) => {
    await open(page, state);
    const banner = page.getByRole("alert");
    await expect(banner).toHaveCount(1);
    await expect(banner.locator("strong")).toHaveText(lead);
    await expect(banner.locator("p")).toHaveText(text);
    await expect(page.locator(".ae-alert")).toHaveCount(1);
    await banner.getByRole("button", { name: button, exact: true }).click();
    await expect.poll(async () => (await calls(page)).map((c) => c[0])).toEqual(sends);
  });
}

test("a network disconnected before the sign-in is not promised a reconnect", async ({ page }) => {
  await open(page, org(dropped("sign_in"), { ...signInAsk(true), connects_again: false }));
  await expect(page.getByRole("alert").locator("p")).toHaveText("Connect again after you sign in.");
});

test("only the asking account's networks are greyed out", async ({ page }) => {
  await open(page, org(blocked("sign_in"), signInAsk(true)));
  const rows = page.locator(".ae-list__item");
  await expect(rows.nth(0)).toContainText("Offline·Traffic blocked");
  await expect(rows.nth(0).getByRole("button")).toHaveText("Disconnect");
  await expect(rows.nth(1)).toContainText("Offline·Sign in to connect");
  await expect(rows.nth(1).getByRole("button", { name: "Connect" })).toBeDisabled();
  await expect(rows.nth(2).getByRole("button", { name: "Connect" })).toBeEnabled();
  await expect(page.getByText("Last attempt failed")).toHaveCount(0);
});

test("a due ask while traffic is blocked disconnects first", async ({ page }) => {
  const nets = [{ ...office, state: "connecting", traffic_blocked: true }, second, other];
  await open(page, org(nets, signInAsk(false)));
  await expect(page.getByText("Traffic is blocked", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Disconnect and sign in" }).click();
  await expect.poll(async () => (await calls(page)).map((c) => c[0])).toEqual(["disconnect", "sign_in_again"]);
});

test("account and network names from the server are shown as text", async ({ page }) => {
  const evil = '<img src=x onerror="window.__pwned=1">';
  const nets = [{ ...office, name: evil, account: evil }, { ...other, name: evil }];
  await open(page, org(nets, { ...updateAsk(false), account: evil }));
  await expect(page.getByRole("alert")).toContainText(evil);
  await expect(page.locator(".lr-main img")).toHaveCount(0);
});

const fixed = { ...office, managed: ["route_mode", "local_ipv6", "block_reconnecting", "local_lan_access"], block_reconnecting: true, local_lan_blocked: true };
const settingsReplies = { take_page: "settings", get_settings: prefs };

test("settings the organisation fixes are shown locked", async ({ page }) => {
  await open(page, org([fixed]), "light", settingsReplies);
  const locked = page.getByRole("region", { name: "Managed by your organisation" });
  await expect(locked.locator("dt")).toHaveText(["Routing mode", "Block local IPv6", "Block traffic while reconnecting", "Local network access"]);
  await expect(locked.locator("dd")).toHaveText(["Full", "On", "On", "Off. Printers and other devices near you can't be reached while connected."]);
  await expect(page.getByRole("radiogroup")).toHaveCount(0);
  await expect(page.getByRole("switch", { name: /Block/ })).toHaveCount(0);
  await expect(page.getByPlaceholder("192.168.50.0/24")).toHaveCount(0);
});

test("settings the organisation leaves alone stay editable", async ({ page }) => {
  await open(page, org([{ ...office, managed: ["route_mode", "local_lan_access"], local_lan_blocked: true }]), "light", settingsReplies);
  await expect(page.getByRole("region", { name: "Managed by your organisation" }).locator("dt")).toHaveText(["Routing mode", "Local network access"]);
  await expect(page.getByRole("switch", { name: /Block local IPv6/ })).toBeEnabled();
  await expect(page.getByRole("switch", { name: /Block traffic/ })).toBeEnabled();
});

test("fixed extra routes are listed in Subnet mode", async ({ page }) => {
  await open(page, org([{ ...office, mode: "subnet", routes: ["10.20.0.0/16", "172.16.5.0/24"], managed: ["route_mode"] }]), "light", settingsReplies);
  await expect(page.getByRole("region", { name: "Managed by your organisation" }).locator("dd")).toHaveText(["Subnet", "10.20.0.0/16172.16.5.0/24"]);
});
