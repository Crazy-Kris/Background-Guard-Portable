# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a vulnerability

Please do **not** open a public issue for security problems.

Instead, report privately through GitHub:

1. Go to the repository's **Security** tab:
   <https://github.com/Crazy-Kris/Background-Guard-Portable/security>
2. Choose **Report a vulnerability** (private vulnerability reporting /
   security advisories) and describe the problem, the affected version, and
   steps to reproduce it.

If private reporting is unavailable, open a minimal public issue that only
says you have a security report and asks for a private channel — do not
include exploit details, personal data, or credentials in the public issue.

## Safety design notes

- Background Guard runs entirely locally. It has no telemetry, no account,
  and no network features of its own.
- Protected and whitelisted apps are locked in the UI and re-validated in
  the backend before any close action; process identity (PID + creation
  time) is checked to avoid closing the wrong process.
- Startup entries are enabled/disabled the same way Task Manager does it;
  the original commands are not deleted.
- The release executable is not code-signed yet, so Windows SmartScreen may
  warn on first run. Verify downloads against `SHA256SUMS.txt` on the
  release page.
