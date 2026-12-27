# Privacy Panel

An app (Rust) that finds the privacy settings of a Linux or Windows computer, shows
them in one place, and lets you change them one by one, per app, or all at once. Every
change is recorded and can be undone. Linux uses GTK4/libadwaita; Windows uses a native
egui window.

## What it covers on Windows

- **Browsers and mail, per profile:** Firefox, LibreWolf, Floorp, Waterfox, Zen and
  Thunderbird (telemetry, studies, sponsored content, tracking protection, HTTPS-only,
  WebRTC, DNS over HTTPS and more). Brave, Chrome, Chromium, Vivaldi, Edge and Opera
  (metrics, background mode, Brave P3A and usage ping, suggestions, preloading, WebRTC,
  cookies). Profiles are found under `%APPDATA%` and `%LOCALAPPDATA%`; rows the browser
  overwrites while running are locked with "Close ... first".
- **Browser policies (all users, HKEY_LOCAL_MACHINE, UAC):** optional policies for
  Firefox, Brave, Chrome, Chromium and Edge under `SOFTWARE\Policies`. Turning a policy
  on writes the enforcing value for every user and every profile; turning it off removes
  the value again.
- **App settings (from `data/apps/*.toml`):** VLC, LibreOffice, GIMP, Audacity,
  Transmission, Heroic, FileZilla, VS Code and VSCodium, edited in their own
  configuration files under `%APPDATA%` and `%LOCALAPPDATA%`.
- **Other installed apps:** every other app with a Start menu shortcut is listed too.
  When Privacy Panel knows no settings for an app, it says so; it never guesses.
- **Windows Settings (your account, HKEY_CURRENT_USER):** advertising ID, tailored
  experiences, feedback frequency, activity history (local and upload), recent files and
  apps, clipboard history, Explorer sync notifications, Start and lock screen
  suggestions, suggested app installs, web results in Search, search highlights, Game
  DVR, and the account-wide location, camera, microphone, contacts and calendar switches.
- **Group Policy (all users, HKEY_LOCAL_MACHINE, UAC):** diagnostic data level, device
  name in diagnostics, feedback notifications, Cortana, Search location and web results,
  cloud search, search highlights, Microsoft consumer features, cloud content, Spotlight,
  soft landing, CEIP, Windows Error Reporting (including keeping reports in the local
  queue without uploading them), application inventory, Game DVR, Delivery Optimization
  (each mode says whether Windows Update still works), Remote Desktop and Remote
  Assistance, Defender sample submission, active network connectivity checks
  (NoActiveProbe), and the camera, microphone, location, contacts and calendar app
  policies.
- **App permissions:** the device-wide camera, microphone, location, contacts and
  calendar switches for all users, plus the per-app switches Windows keeps for this
  account: camera, microphone, location, contacts, calendar, email, phone calls and
  notification access (listed from what is already recorded, never added for apps that
  never asked).
- **Crash dumps:** what Windows writes when it crashes (none, small, kernel, complete or
  automatic), so a full memory dump cannot keep documents and passwords on disk.
- **Services and network:** DiagTrack, dmwappushservice, MapsBroker, Remote Registry,
  Routing and Remote Access, Windows Search, Bluetooth Support Service, OpenSSH SSH
  Server, Mobile broadband, Geolocation Service, network discovery publication and SSDP
  discovery; SMBv1, Remote Assistance and Remote Desktop switches.

Values the app knows nothing about are shown as they are, with no change offered; it
never guesses. Non-editable rows display the value Windows has recorded.

## What it covers on Linux

- **Desktop:** KDE Plasma (file indexing, KDE feedback/telemetry, activity history,
  recent documents, clipboard history, screen locking, KWallet), KDE Connect (per paired
  device), GNOME (privacy, location, problem reporting, lock screen), GTK recent files,
  plus clean-up actions (recent files list, thumbnail cache).
- **Browsers:** Firefox, LibreWolf, Floorp, Waterfox, Zen and Thunderbird per profile
  (telemetry, studies, sponsored content, tracking protection, HTTPS-only, WebRTC, DNS
  over HTTPS and more). Brave, Chrome, Chromium, Vivaldi, Edge and Opera per profile
  (metrics, background mode, Brave P3A and usage ping, suggestions, preloading, WebRTC,
  cookies). Optional policies for all users (Firefox, Brave, Chrome, Chromium, Edge).
- **Apps** (from `data/apps/*.toml`): VLC, LibreOffice, GIMP, Audacity, Transmission,
  Heroic, FileZilla, VS Code, VSCodium.
- **Permissions:** camera, microphone, location, screenshots, background and so on that
  were granted through the desktop portal; Flatpak sandbox permissions (as user
  overrides, like `flatpak override --user`); Snap interface connections.
- **System (administrator password):** Avahi, cups-browsed, Bluetooth, SSH, GeoClue,
  ModemManager, pkgstats, Apport, Whoopsie, ABRT; NetworkManager MAC address
  randomisation, connectivity check, sending the host name, IPv6 privacy addresses;
  journald storage and retention; core dumps; Debian/Ubuntu popularity contest and
  motd news.
- **Every other installed app** is listed too. When Privacy Panel knows no settings for
  an app, it says so; it never guesses.

Settings that the app overwrites while running (browsers, VLC, LibreOffice,
Transmission...) are locked with "Close ... first" until the app is closed.

## Download (AppImage)

Get `Privacy_Panel-<version>-x86_64.AppImage` from
[Releases](https://github.com/frebergguru/privacy-panel/releases), then:

```sh
chmod +x Privacy_Panel-*-x86_64.AppImage
./Privacy_Panel-*-x86_64.AppImage
```

The AppImage carries GTK, libadwaita and its own C library, so it runs on old
distributions too (tested on Ubuntu 18.04 and 20.04 and Fedora 36). Nothing needs to be
installed. It draws in software (no GPU needed); set `GSK_RENDERER=gl` to use the GPU.

System settings ask for the administrator password through `pkexec`. Because root
cannot read inside a running AppImage, the root helper is first copied to
`$XDG_RUNTIME_DIR/privacy-panel/` (a folder only you can write to) and run from there.

Build it yourself (needs Docker): `tools/build-appimage.sh`, then
`tools/test-appimage.sh` to start it on old distributions in containers.

## Portable Windows exe

`dist\Privacy_Panel-<version>-x86_64.exe` is one file with no installer and nothing to
install first: the C runtime is linked in (no Visual C++ redistributable needed), the
exe is stripped, and it starts its own elevated copy for the UAC prompt. Copy it to any
folder or a USB stick and run it; history and undo stay in `%LOCALAPPDATA%\privacy-panel`
on the computer where it runs.

Build it with the MSVC Rust toolchain:

```powershell
powershell -ExecutionPolicy Bypass -File tools\build-windows-exe.ps1
```

Each run cleans the Windows build tree and old portable exes first. The script stops if
the exe has debug info, imports the Visual C++ runtime, or does not start and find the
Windows privacy settings; it prints the size, imports and SHA-256 at the end.

## Build and run

Needs Rust 1.87 or newer, GTK 4.14+ and libadwaita 1.6+ (development files) on Linux.
On Windows no extra libraries are needed beyond the MSVC Rust toolchain (eframe brings
its own window and drawing code).

```sh
cargo build --release
./target/release/privacy-panel          # privacy-panel.exe on Windows
```

Install system-wide on Linux (binary, root helper, polkit policy, menu entry):

```sh
./install.sh            # or: ./install.sh uninstall
```

### Windows notes

- User settings are written directly to HKEY_CURRENT_USER. Rows under Group Policy,
  device-wide, browser policies and services are in HKEY_LOCAL_MACHINE and need
  administrator approval: the app starts a second, elevated copy of itself through the
  UAC prompt, with `--elevated-helper <request file>`.
- Browser profiles and app settings are edited in place: only the one value concerned
  changes and the rest of the file is kept, as on Linux. Before a file is changed, a copy
  goes to `%LOCALAPPDATA%\privacy-panel\backups\`.
- The request and answer files live in `%LOCALAPPDATA%\privacy-panel\elevated`; the
  elevated copy only accepts a request file directly inside that folder and only
  operations listed in the fixed Windows table in `crates/core/src/windows.rs`.
- History and undo use `%LOCALAPPDATA%\privacy-panel\history.jsonl`.
- Only what is installed or already recorded is shown: browser rows appear only for
  browsers that are present, and per-app permission rows only for apps Windows has a
  record for. Nothing is created for apps that never asked for a permission.
- Release builds are windowed (no console); run `--dump-json` from a debug build to see
  what is found. For testing, set `PRIVACY_PANEL_ADMIN_DRY_RUN=1` to run administrator
  operations without UAC and without writing anything.

## Adding an app

Copy one of `data/apps/*.toml` to `~/.local/share/privacy-panel/apps/myapp.toml` and
change it. Formats: `ini`, `json` (comments are kept), `xcu`, `gimprc`, `xmlsetting`.
Built-in files are compiled in; rebuild after editing them.

On Windows the same files are used with a few extra fields: `windows_paths` lists the
places the program is installed (`$LOCALAPPDATA/...` or `/Program Files/...`),
`windows_processes` lists the process names that lock the rows while running, and
`files_windows` lists the configuration files read on Windows instead of `files`. Paths
may start with `$APPDATA`, `$LOCALAPPDATA`, `$USERPROFILE` or `/` (the system drive).

## How changes are made

- User settings are edited in place: only the one line or value concerned changes, and
  comments, order and formatting elsewhere are kept. Symbolic links (dotfile managers)
  are written through, not replaced. Firefox prefs go into a marked block in
  `user.js` plus `prefs.js`.
- Before a file is changed, a copy goes to `~/.local/state/privacy-panel/backups/`.
- History with before/after values: `~/.local/state/privacy-panel/history.jsonl`.
  Menu, History and undo: undo one change, or restore everything.
- System settings go through `privacy-panel-helper`, run with `pkexec` (one password
  prompt per batch). The helper only accepts the exact settings and values listed in
  `crates/core/src/admin.rs`; it never takes a file path or command from the request.

## Tests

```sh
cargo test                     # backends, helper whitelist, app catalogues, fake-home end to end (Linux)
./target/debug/privacy-panel --dump-json      # what it finds on this computer (read only)
PRIVACY_PANEL_ADMIN_DRY_RUN=1 ./target/debug/privacy-panel   # system changes only logged
```

`crates/core/tests/linux_catalogue.rs` checks the Linux provider catalogue and
`crates/core/tests/windows_catalogue.rs` checks the Windows one: browser and mail
profiles with their policy rows, the app files at Windows paths, Start menu apps that
have no settings, services, crash dumps, the elevated helper whitelist, and that a fake
environment never touches the real registry. On Windows the end-to-end fake-home test is
skipped; the Windows catalogue, its whitelist and "What is this?" texts are covered by
these tests and unit tests in the core crate.

Headless screenshots: `GDK_BACKEND=broadway` with `gtk4-broadwayd`, then
`privacy-panel --selftest-screenshot DIR`.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
