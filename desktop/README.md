# LANRoam desktop

Tauri v2 tray and window app. It is unprivileged and talks to `lanroamd` over its Unix socket (`LANROAM_SOCKET` overrides `/var/run/lanroam.sock`).

- `core/`: GUI-free Rust logic: PKCE, the loopback redirect listener, the daemon socket client and the view model that drives the tray menu and windows.
- `src-tauri/`: the Tauri shell: tray, window and commands.
- `core/src/install.rs` builds the root script (install on macOS, repair of the packaged service on Linux) and the elevation command (`osascript` or `pkexec`); `src-tauri/` runs it from the Install button. On macOS the script refuses files LANRoam did not sign; `docs/desktop-release.md` covers unsigned development builds.
- An app update replaces only the app bundle. At start, when the running `lanroamd` reports an older version than the app, the app reinstalls its bundled service once per app version (one administrator prompt); after that a banner offers "Update service". A newer or dev-build service is left alone.
- `ui/`: the window, plain HTML and JS built on the Applied Entropy library from npm; `npm ci` then `npm run ae` copies it into the gitignored `ui/ae/` (Tauri and Playwright run `npm run ae` themselves).
- `tests/`: Playwright against `ui/` with Tauri's IPC mocked.

Settings, Diagnostics (logs and diagnostics export) and About are windows of the same UI. Notifications and the tray come from `core/src/notify.rs` and `core/src/model.rs`; `core/src/org.rs` derives what an Account asks for (an update or a sign-in). What has been notified is kept in `settings.json`, so a restart does not repeat it. Releases and signing: `docs/desktop-release.md`.

Browser sign-in: the app creates a PKCE verifier, state and nonce, binds `127.0.0.1:PORT`, asks the daemon for the Admin authorize URL, and opens it. When the browser redirects to `/callback` with a matching state, the app hands the code, verifier and nonce to the daemon, which exchanges them and enrols the Device. `core/src/attempt.rs` holds where the sign-in has got to, and ignores what an attempt reports after it was cancelled or replaced.

```
cargo test             # core logic
npm ci && npx playwright install chromium && npx playwright test
npm run dev            # needs a running lanroamd
```
