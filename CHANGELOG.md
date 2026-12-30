# Changelog

All notable changes to Background Guard are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-30

### Added

- Initial public release.
- Background app list grouped by app (helper/tab processes folded together)
  with total RAM, process count, and window/background state per app.
- Safe to Close / Caution / Protected classification with search and filters.
  Protected apps are locked and are never closed; the backend re-validates
  protection and process identity before closing anything.
- Close Selected Apps with confirmation, graceful close for windowed apps,
  and an optional Force close toggle.
- Startup manager: enable/disable real Windows startup entries (Run registry
  keys and Startup folders) the same way Task Manager does, without deleting
  the original entries.
- Work / Design / Gaming profiles plus custom saved profiles.
- Whitelist to protect any app from being closed.
- Dashboard with totals, top RAM apps, and recent close results.
- Portable settings JSON beside the exe (AppData fallback); no installer,
  no service, no telemetry.

[1.0.0]: https://github.com/Crazy-Kris/Background-Guard-Portable/releases/tag/v1.0.0
