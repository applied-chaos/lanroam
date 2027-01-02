# Desktop app releases

`.github/workflows/release.yml` builds the desktop app next to the daemon on every `v*` tag, with `scripts/desktop-build.sh`:

- Linux: `lanroam-desktop_VER_ARCH.deb` and `lanroam-desktop-VER-1.ARCH.rpm`, each carrying `lanroam`, `lanroamd` and the systemd unit, with the `lanroam` package's postinst and prerm, so installing one starts the service. They conflict with and replace the `lanroam` package, so install one or the other.
- macOS: one universal arm64 + x86_64 app that also holds lanroam and lanroamd in `Contents/Resources/install`, published twice. `lanroam-desktop_VER_darwin_universal.dmg` is the download: open it and drag LANRoam to Applications. `lanroam-desktop_VER_darwin_universal.app.tar.gz` is for the updater; the manifest points both darwin platforms at it.
- Windows: `lanroam-desktop_VER_windows_amd64.exe`, Tauri's NSIS installer, per machine under Program Files. `packaging/windows/hooks.nsh` adds our steps: it stops a running service before copying, then runs `lanroamd install`, which creates the group, adapter and service and puts `cli\` on PATH. Uninstalling runs `lanroamd uninstall` first. `scripts/fetch-tap.sh` downloads the pinned tap-windows6 driver and its source; the source archive is a release file because the driver is GPLv2. `scripts/windows-installer-check.ps1` installs, upgrades and uninstalls the result; it needs elevation and a PC without LANRoam. Uninstalling removes shortcuts to the app from the shared Desktop and Start menu and from those of the account that answered the administrator prompt. If that was not the person signed in, shortcuts they made themselves stay.
- `latest.json`, the manifest from which the macOS and Windows apps update, once the updater key is set.

The files are in `SHA256SUMS` and attested like the daemon builds. The first line of `SHA256SUMS`, `# version X.Y.Z`, is signed with the checksums; installers refuse a release whose signed version is not the one they asked for.

## Installing the service

The app is unprivileged. Its Install button (shown when the service is missing, and as Repair when it is stopped) runs one script as root through the OS prompt: `osascript` with administrator privileges on macOS, `pkexec` on Linux. On macOS the script first copies `lanroam` and `lanroamd` into a new folder that only root can open and checks there that both carry LANRoam's Developer ID signature and are the files this app was built with, so an older signed `lanroamd` is refused. If either check fails, it stops with a message and leaves the installed service as it was. It then moves those same copies into place: `lanroamd` to the root-owned `/Library/Application Support/LANRoam/bin` (removing any old `/usr/local/bin/lanroamd`) and `lanroam` to `/usr/local/bin`. It writes the launchd plist, which is built into the app, creates the `lanroam` group, adds the current user and bootstraps the daemon. On Linux the script copies nothing: it adds the user to the group, then enables and restarts the `lanroamd` that the .deb or .rpm installed. Without that package the app asks for it and offers no Install button. It is safe to run again, so it upgrades and repairs too. The daemon socket is open to every local user and the daemon checks each peer's user id against the `lanroam` group as it is now, so a new group member needs no new login. The Admin server (Settings, Advanced) is saved in the daemon's state; it can only change while no network is enrolled.

## Signing

The macOS app, the disk image and the `lanroam` and `lanroamd` binaries (in the app and in the darwin tarballs) are signed with a Developer ID certificate and the hardened runtime, then notarised by Apple. The app and the disk image carry the stapled ticket, so they open offline; a bare binary cannot, so macOS looks its ticket up online. `scripts/macos-sign.sh` signs the binaries and notarises the tarball contents and the disk image; Tauri signs and notarises the app. The script types the Apple password at `notarytool`'s prompt, so that it is not in the process list; Tauri passes it as an argument, so notarise only on a computer whose other users you trust.

The secrets live in the `release` environment. It admits only `v*` tags and needs a reviewer's approval, so the `darwin`, `windows` and `release` jobs wait for that on each tag. A tag build in this repository fails if an Apple secret, `TAURI_SIGNING_PRIVATE_KEY` or `MINISIGN_SECRET_KEY` is missing. Forks and manual runs build unsigned.

| Secret | Used for |
| --- | --- |
| `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Signs the macOS update tarball and the Windows installer for the updater. The matching public key is in `desktop/src-tauri/tauri.conf.json`. Without it no `latest.json` is published and the app cannot self-update. |
| `APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY` | Developer ID signing of the app, disk image and binaries (certificate and private key as base64 `.p12`; the identity is `Developer ID Application: NAME (TEAMID)`). |
| `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID` | Notarisation (an app-specific password). |
| `MINISIGN_SECRET_KEY` | Signs `SHA256SUMS` as `SHA256SUMS.minisig` for `lanroam update` and the install scripts. The matching public key is pinned in `internal/update`. |

Windows files are unsigned until `WINDOWS_CERTIFICATE` (a base64 `.pfx`) and `WINDOWS_CERTIFICATE_PASSWORD` are set. `scripts/windows-sign.ps1` then signs the app, both binaries, the installer and the uninstaller; a cloud signing service would replace that one script.

To sign a local build, set `APPLE_SIGNING_IDENTITY` to an identity in your keychain and run `scripts/desktop-build.sh darwin universal v0.0.0-dev`; add the three notarisation variables to notarise it too. The build needs the rustup toolchain ahead of any Homebrew `cargo` on `PATH`, for the second architecture.

The Install button refuses a service that LANRoam did not sign, so an unsigned or differently signed macOS build cannot install its own by default. For development, build with the check left out:

```
LANROAM_UNSIGNED_SERVICE=1 scripts/desktop-build.sh darwin universal v0.0.0-dev
```

The choice is fixed when the app is built; setting the variable when running the app does nothing. Never publish such a build. A fork that ships its own signed app changes the team ID in `desktop/core/src/install.rs`.

Create the updater key pair with `npx tauri signer generate -w updater.key` in `desktop/`. Put the `.pub` contents in `plugins.updater.pubkey`. Keep the private key out of the repository.

## Updates

On macOS and Windows the app checks `releases/latest/download/latest.json` once a day (Settings turns that off), so it offers the latest stable release on GitHub whatever version Admin recommends. With **Get release candidates** on, it lists the GitHub releases instead and takes the highest version that has a `latest.json`, release candidate or stable. **Install update** on macOS installs the new tarball and restarts. On Windows it downloads the signed installer that `latest.json` names and runs it. Windows asks for an administrator, then the new version opens. On Linux the packages are the update path, so the app only reports that Admin wants a newer version and opens the releases page.
