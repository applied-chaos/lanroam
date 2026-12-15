import { expect, test } from "@playwright/test";

const base = { daemon: "ok", daemon_message: "", version: "1.0.2", min_version: "1.1.0", signed_in: true, networks: [], update: "none", signin: { phase: "idle" } };
const home = { id: "a", name: "Home LAN", address: "100.96.0.2", state: "connected", mode: "full", lan_address: "192.168.1.84", latency_ms: 18 };
const studio = { id: "b", name: "Studio", address: "100.96.1.2", state: "disabled", mode: "full", lan_address: null, latency_ms: null };

// Mocks Tauri's IPC: get_state returns window.__state; every other command is recorded in window.__calls.
async function open(page, state, scheme = "light") {
  await page.emulateMedia({ colorScheme: scheme });
  await page.addInitScript((s) => {
    window.__state = s;
    window.__calls = [];
    window.__TAURI_INTERNALS__ = {
      invoke: async (cmd, args) => {
        if (cmd === "get_state") return window.__state;
        window.__calls.push([cmd, args]);
        if (window.__fail) throw window.__fail;
      },
    };
  }, state);
  await page.goto("/");
}
const calls = (page) => page.evaluate(() => window.__calls);

for (const scheme of ["light", "dark"]) {
  test.describe(scheme, () => {
    test("service not installed shows the install command", async ({ page }) => {
      await open(page, { ...base, daemon: "not_installed", signed_in: false }, scheme);
      await expect(page.getByRole("heading", { name: "Service not installed" })).toBeVisible();
      await expect(page.locator("#install-cmd")).toContainText("curl -fsSL");
      await expect(page.getByText("Only the service runs as root, not the app.")).toBeVisible();
      await page.getByRole("button", { name: "Check again" }).click();
    });

    test("service not running shows the start commands", async ({ page }) => {
      await open(page, { ...base, daemon: "not_running", signed_in: false }, scheme);
      await expect(page.getByRole("heading", { name: "Service not running" })).toBeVisible();
      await expect(page.locator("#start-cmd")).toHaveText("sudo systemctl start lanroamd");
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

    test("a failed sign-in shows why and offers another try", async ({ page }) => {
      await open(page, { ...base, signed_in: false, signin: { phase: "failed", message: "sign-in timed out" } }, scheme);
      await expect(page.getByRole("alert")).toContainText("sign-in timed out");
      await expect(page.getByRole("button", { name: "Sign in with browser" })).toBeVisible();
    });

    test("networks list connects, disconnects and joins another", async ({ page }) => {
      const other = { ...home, id: "c", name: "Office", state: "offline", latency_ms: null };
      await open(page, { ...base, networks: [home, other, studio] }, scheme);
      await expect(page.getByRole("heading", { name: "Networks" })).toBeVisible();
      await expect(page.getByText("LAN 192.168.1.84 · 18 ms")).toBeVisible();
      await expect(page.getByText("Enable this device in Admin to connect.")).toBeVisible();
      const rows = page.getByRole("listitem").filter({ hasText: /Home LAN|Office|Studio/ });
      await expect(rows.nth(2).getByRole("button")).toBeDisabled();
      await rows.nth(1).getByRole("button", { name: "Connect" }).click();
      await rows.nth(0).getByRole("button", { name: "Disconnect" }).click();
      await page.getByRole("button", { name: "Join another network" }).click();
      expect(await calls(page)).toEqual([["connect", { network: "c" }], ["disconnect", { network: "a" }], ["sign_in", {}]]);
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
      await page.getByRole("button", { name: "Account menu" }).click();
      await page.getByRole("menuitem", { name: "Sign out" }).click();
      expect(await calls(page)).toEqual([["sign_out", {}]]);
    });
  });
}

test("names from the daemon are escaped", async ({ page }) => {
  await open(page, { ...base, networks: [{ ...home, name: "<img src=x onerror=alert(1)>" }] });
  await expect(page.getByText("<img src=x onerror=alert(1)>")).toBeVisible();
});
