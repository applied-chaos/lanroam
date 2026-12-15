# Desktop app releases

`.github/workflows/release.yml` builds the desktop app next to the daemon on every `v*` tag, with `scripts/desktop-build.sh`:

- Linux: `lanroam-desktop_VER_ARCH.deb` and `lanroam-desktop-VER-1.ARCH.rpm`, both depending on the `lanroam` package.
- macOS: `lanroam-desktop_VER_darwin_universal.app.tar.gz`, one universal arm64 + x86_64 bundle; the updater manifest points both darwin platforms at it.
- `latest.json`, the updater manifest the app reads from the latest release, once the updater key is set.

The files are in `SHA256SUMS` and attested like the daemon builds.

## Signing

Nothing is signed until these repository secrets exist. Each step is skipped when its secret is empty, so the build works without them.

| Secret | Used for |
| --- | --- |
| `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Signs the macOS update tarball. The matching public key is in `desktop/src-tauri/tauri.conf.json`. Without it no `latest.json` is published and the app cannot self-update. |
| `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY` | Developer ID signing of the `.app` (certificate as base64 `.p12`). |
| `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID` | Notarisation (an app-specific password). |

Create the updater key pair with `npx tauri signer generate -w updater.key` in `desktop/`. Put the `.pub` contents in `plugins.updater.pubkey`. Keep the private key out of the repository.

## Updates

On macOS the app checks `releases/latest/download/latest.json` once a day (Settings turns that off), installs the new tarball and restarts. On Linux the packages are the update path, so the app only reports that Admin wants a newer version and opens the releases page.
