# Desktop app releases

`.github/workflows/release.yml` builds the desktop app next to the daemon on every `v*` tag, with `scripts/desktop-build.sh`:

- Linux: `lanroam-desktop_VER_ARCH.deb` and `lanroam-desktop-VER-1.ARCH.rpm`, each carrying `lanroam`, `lanroamd` and the systemd unit, with the `lanroam` package's postinst and prerm, so installing one starts the service. They conflict with and replace the `lanroam` package, so install one or the other.
- macOS: `lanroam-desktop_VER_darwin_universal.app.tar.gz`, one universal arm64 + x86_64 bundle that also holds lanroam, lanroamd and the launchd plist in `Contents/Resources/install`; the updater manifest points both darwin platforms at it.
- `latest.json`, the updater manifest the app reads from the latest release, once the updater key is set.

The files are in `SHA256SUMS` and attested like the daemon builds.

## Installing the service

The app is unprivileged. Its Install button (shown when the service is missing, and as Repair when it is stopped) runs one script as root through the OS prompt: `osascript` with administrator privileges on macOS, `pkexec` on Linux. On macOS the script copies `lanroamd` to the root-owned `/Library/Application Support/LANRoam/bin` (removing any old `/usr/local/bin/lanroamd`) and `lanroam` to `/usr/local/bin`, writes the launchd plist, creates the `lanroam` group, adds the current user and bootstraps the daemon. On Linux it adds the user, enables and restarts `lanroamd`, and copies bundled binaries first if the app ships them (a tarball install). It is safe to run again, so it upgrades and repairs too. The daemon socket is open to every local user and the daemon checks each peer's user id against the `lanroam` group as it is now, so a new group member needs no new login. The Admin server (Settings, Advanced) is saved in the daemon's state; it can only change while no network is enrolled.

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
