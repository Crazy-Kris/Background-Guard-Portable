![Background Guard cover](cover.png)

# Background Guard

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11-blue.svg)](#requirements)
[![Portable](https://img.shields.io/badge/Portable-No%20installer-brightgreen.svg)](#download)
[![Built with Go](https://img.shields.io/badge/Built%20with-Go-00ADD8.svg)](#build-from-source)
[![Release](https://img.shields.io/github/v/release/Crazy-Kris/Background-Guard-Portable)](https://github.com/Crazy-Kris/Background-Guard-Portable/releases)

**Portable Windows app to close unnecessary background apps, manage startup
programs, and free up RAM — no installer.**

![Background Guard screenshot](docs/screenshot.png)

Background Guard lists the apps running in your Windows session, folds each
app's helper/tab processes into a single row with its total RAM, and sorts
everything into **Safe to Close**, **Caution**, and **Protected**. Select the
apps you do not need, close them in one click, and stop them from coming back
at startup — while protected apps stay locked and are never closed.

## Download

Get the latest portable build from
[GitHub Releases](https://github.com/Crazy-Kris/Background-Guard-Portable/releases):

1. Download `Background-Guard-Portable-v1.0.0.zip`.
2. Extract it anywhere (Desktop, USB stick, a tools folder…).
3. Double-click `BackgroundGuard.exe`. That is all — no installer, no
   service, and Background Guard does not add itself to Windows startup.

You can verify the download against `SHA256SUMS.txt` on the release page.

> **SmartScreen note:** the executable is not code-signed yet, so Windows
> SmartScreen may show “Windows protected your PC” on first run. Choose
> **More info → Run anyway** if you downloaded it from this repository's
> Releases page and the SHA256 matches.

## Features

- **Grouped background app list** — helper, renderer, and tab processes are
  folded into one row per app, with total RAM, process count, executable
  path, real app icons, and window/background state.
- **Safe / Caution / Protected classification** with search and filter tabs.
  Unknown apps default to Caution, never Safe.
- **Close Selected Apps** — confirmation first, graceful close for windowed
  apps (apps asking to save are left open), optional **Force close** toggle,
  and a per-app success/failure report.
- **Startup manager** — enable/disable real Windows startup entries (Run
  registry keys and Startup folders) exactly the way Task Manager does,
  without deleting the original commands, so everything is reversible.
  Per-app toggles in the list plus a dedicated Startup page.
- **Profiles** — Work / Design / Gaming preselect apps to close; save your
  own selection as a custom profile.
- **Whitelist** — protect any app so Background Guard never closes it.
- **Dashboard** — background RAM totals, top RAM apps, recent close results.
- **Portable settings** — saved as JSON beside the exe when that folder is
  writable, otherwise in `%APPDATA%\BackgroundGuard\`. Delete the file to
  reset everything.

## Safe, Caution, Protected — what do they mean?

| Category | Meaning | Examples |
| --- | --- | --- |
| **Safe to Close** | Optional helpers you can close when you are not using them. | Docker Desktop, AgentRoom, Internet Download Manager, MEmu Service, Snipping Tool, FxSound |
| **Caution** | Apps that may hold a session, connection, or unsaved work. Closing is allowed, but think first. Unknown apps land here by default. | Browsers, VPN clients, chat apps, creative/office apps, AI/dev tools |
| **Protected** | Locked. Background Guard will never close these — the backend refuses even if the UI is tampered with. | Sangfor aTrust, Transsioner, KeyMagic, Windows components, your whitelist |

Before closing anything, the backend re-enumerates processes and
re-validates both the protection status and the process identity
(PID + creation time), so a recycled PID can never cause the wrong app to
be closed.

## How to use

1. Open Background Guard and look at the **Background Apps** page. The cards
   at the top show total background RAM, how many apps are safe to close,
   and how many are protected.
2. Tick the apps you do not need (or pick a **Work / Design / Gaming**
   profile in Clean Mode to preselect them). The panel shows how much RAM
   you would free.
3. Click **Close Selected Apps** and confirm. Turn on **Force close if
   needed** only when an app refuses to close — unsaved work in force-closed
   apps can be lost.
4. To stop an app from returning after reboot, use its **Start at Startup**
   toggle or select it and click **Disable at Startup**. Entries marked
   “Admin” need Background Guard to be run as administrator to change.
5. Add anything you always want kept to the **Whitelist** page.

## Privacy and safety

- **Local only.** No account, no telemetry, no analytics, no network
  features. Your process list never leaves your PC.
- **Protected apps are never closed**, and Windows services/drivers are
  never stopped. Background Guard only closes apps in your own session.
- **Confirmation before closing** (can be turned off in Settings if you
  prefer), graceful close first, force close only when you ask for it.
- **Startup changes are reversible** and match Task Manager's mechanism;
  original startup commands are preserved.

## Requirements

- Windows 10 or 11, 64-bit.
- Microsoft Edge **WebView2 Runtime** (already included with Windows 11 and
  most Windows 10 installs). If it is missing, Background Guard shows a
  message with the free download page:
  <https://developer.microsoft.com/microsoft-edge/webview2/>

## Limitations

- The v1.0.0 build was developed and unit-tested with a Windows
  cross-compile; the UI was screenshot-checked and the frontend self-tested
  headlessly. Actual process closing, startup registry writes, icon
  extraction, and the WebView2 window still need confirmation on real
  Windows PCs — please report anything odd as an
  [issue](https://github.com/Crazy-Kris/Background-Guard-Portable/issues).
- RAM figures are summed working sets, so shared pages can be counted more
  than once; treat “estimated RAM freed” as an estimate.
- Apps running elevated or as another user may refuse to close unless
  Background Guard itself is run as administrator.
- The executable is unsigned (see the SmartScreen note above).

## Build from source

Requirements: [Go](https://go.dev/dl/) (see `go.mod`) and
[`rsrc`](https://github.com/akavel/rsrc) for embedding the icon/manifest:

```bash
go install github.com/akavel/rsrc@latest
```

Linux/macOS (cross-compile for Windows):

```bash
./build.sh
```

Windows PowerShell:

```powershell
.\build.ps1
```

Both run the tests first, then produce a single portable
`BackgroundGuard.exe` (Windows amd64, GUI subsystem, no console window).

Run the tests on their own:

```bash
go test ./...
go vet ./...
GOOS=windows go vet ./...
```

## Project structure

| File | Purpose |
| --- | --- |
| `ui.html` | Embedded single-file frontend (offline; mock mode in a browser) |
| `core.go` | Classification, grouping, settings, startup parsing (unit-tested) |
| `core_test.go` | Tests for the core logic |
| `proc_windows.go` | Process enumeration, icons, graceful/force close |
| `startup_windows.go` | Run keys, StartupApproved flags, Startup folders |
| `main_windows.go` | WebView2 window, JS bindings, scan cache, async jobs |
| `app.manifest` | DPI awareness manifest |
| `backgroundguard.ico` / `icon.png` | App icon |
| `build.sh` / `build.ps1` | Portable build scripts |
| `docs/screenshot.png` | README screenshot |

## Contributing

Bug reports, feature requests, and pull requests are welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). For security problems, please follow
[SECURITY.md](SECURITY.md). Participation is covered by the
[Code of Conduct](CODE_OF_CONDUCT.md).

## မြန်မာဘာသာ အကျဉ်းချုပ်

Background Guard သည် Windows PC မှာ နောက်ကွယ်က run နေတဲ့ မလိုအပ်တဲ့
App တွေကို တစ်ချက်နှိပ်ပြီး ပိတ်နိုင်တဲ့ Portable program ဖြစ်ပါတယ်။
Installer မလိုပါ၊ `BackgroundGuard.exe` ကို double-click နှိပ်ပြီး
တိုက်ရိုက် run လို့ရပါတယ်။ App တွေကို **Safe to Close** (စိတ်ချလက်ချ
ပိတ်လို့ရတာ)၊ **Caution** (သတိထားပိတ်ရတာ)၊ **Protected** (လုံးဝ
မပိတ်တာ) ဆိုပြီး ခွဲပြထားပြီး aTrust, Transsioner, KeyMagic တို့လို
အရေးကြီး App တွေကို သော့ခတ်ကာကွယ်ထားပါတယ်။ PC ဖွင့်တိုင်း
အလိုအလျောက် တက်လာတဲ့ Startup App တွေကိုပါ ပိတ်ထားလို့ရပြီး
Work / Design / Gaming profile တွေနဲ့ Whitelist လည်း ပါပါတယ်။
အချက်အလက်အားလုံး ကိုယ့် PC ထဲမှာပဲ ရှိပြီး အင်တာနက်ဆီ ဘာမှ
မပို့ပါ။

## License

[MIT License](LICENSE) — Copyright (c) 2026 Crazy-Kris.
