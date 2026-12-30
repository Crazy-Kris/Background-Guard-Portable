Background Guard v1.0.0 — Portable
==================================

Double-click BackgroundGuard.exe to run. No installer, no service,
nothing is added to Windows startup by Background Guard itself.

What it does
------------
- Lists apps running in the background, grouped by app (helper/tab
  processes are folded together), with total RAM per app.
- Classifies each app:
    Safe to Close  — optional helpers (Docker Desktop, AgentRoom,
                     Internet Download Manager, MEmu, Snipping Tool…)
    Caution        — browsers, VPN, chat, creative/office apps and
                     unknown apps that may hold a session or unsaved work
    Protected      — Sangfor aTrust, Transsioner, KeyMagic, Windows
                     components and your whitelist. These are locked
                     and are never closed.
- Close Selected Apps: asks for confirmation first (can be turned off
  in Settings), closes windowed apps gracefully, and only force-closes
  when you turn on "Force close if needed".
- Startup page + per-app toggles: enable/disable real Windows startup
  entries (Run registry keys and Startup folders) the same way Task
  Manager does, without deleting them. Entries marked "Admin" need
  Background Guard to be run as administrator to change.
- Profiles: Work / Design / Gaming preselect apps to close; you can
  also save your own selection as a profile.
- Whitelist: protect any app so Background Guard never closes it.
- Settings are saved beside the exe (BackgroundGuard.settings.json)
  when that folder is writable, otherwise in
  %APPDATA%\BackgroundGuard\settings.json. Delete that file to reset.

Requirements
------------
- Windows 10/11 64-bit.
- Microsoft Edge WebView2 Runtime (already included with Windows 11
  and most Windows 10 installs). If it is missing, Background Guard
  shows a message with the free download page:
  microsoft.com/edge/webview2

Notes
-----
- The exe is not code-signed, so Windows SmartScreen may show a
  "Windows protected your PC" prompt the first time: choose
  "More info" -> "Run anyway".
- Background Guard only closes apps in your own Windows session.
  It does not stop Windows services or drivers, and it never closes
  protected apps such as Sangfor aTrust.
- Closing an app with unsaved work: without Force close, Background
  Guard leaves it open and tells you. With Force close, unsaved work
  in that app can be lost.
