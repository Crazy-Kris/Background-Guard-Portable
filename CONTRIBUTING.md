# Contributing to Background Guard

Thanks for your interest in improving Background Guard!

## Reporting bugs and requesting features

Please open a [GitHub issue](https://github.com/Crazy-Kris/Background-Guard-Portable/issues)
with:

- Your Windows version (for example Windows 11 24H2, 64-bit).
- The Background Guard version (shown in the sidebar).
- What you did, what you expected, and what actually happened.
- A screenshot if the problem is visual. Please blur or remove anything
  private (user names, file paths, chat content) before posting.

For security problems, see [SECURITY.md](SECURITY.md) instead of a public issue.

## Development setup

Requirements:

- Go (see `go.mod` for the version).
- [`rsrc`](https://github.com/akavel/rsrc) to embed the icon and manifest:
  `go install github.com/akavel/rsrc@latest`
- A Windows 10/11 machine or VM for real runtime testing. The app can be
  cross-compiled from Linux, but process closing, startup registry writes,
  icon extraction, and the WebView2 window can only be verified on Windows.

Build and test:

```bash
go test ./...
go vet ./...
./build.sh          # cross-compiles BackgroundGuard.exe for Windows amd64
```

On Windows PowerShell:

```powershell
go test ./...
.\build.ps1
```

## Pull requests

- Keep changes focused; one fix or feature per pull request.
- Add or update tests in `core_test.go` for classification, grouping, or
  startup-parsing changes.
- Never weaken the Protected-app safeguards: protected and whitelisted apps
  must remain impossible to close from both the UI and the backend, and
  process identity must be re-validated before anything is terminated.
- Do not commit built binaries, settings files, or personal data. Release
  assets are published on GitHub Releases.
- By contributing, you agree that your contributions are licensed under the
  [MIT License](LICENSE).
