# Contributing to ScanBlocker

Thanks for your interest in contributing.

## Before You Start

- ScanBlocker is a **Windows-only** security tool (WPF panel + Windows service + MSI installer).
- Changes can affect firewall rules, Windows services, and security auditing. Test carefully.
- For security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Development Setup

### Prerequisites

- Windows 10/11 x64
- .NET SDK 10 (see `global.json`; `rollForward` allows latest feature band)
- PowerShell 7+ recommended
- Visual Studio 2022 / VS Code / Rider (optional)
- WiX Toolset v6 (only for building MSI installer)

### Build & Test

```powershell
# Build solution
dotnet build ScanBlocker.slnx -c Release

# Run tests
dotnet test ScanBlocker.slnx -c Release -v q

# Build installer (needs WiX v6)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File installer\Build-Installer.ps1
```

## Branching & Pull Requests

- Default branch: `main`
- Create a feature branch from `main`: `feat/...`, `fix/...`, `docs/...`, `chore/...`
- Keep PRs focused and small when possible.
- Include in PR description:
  - What changed and why
  - Risk/impact (service, firewall, installer, UI)
  - How it was tested (commands, Windows version)
  - Screenshots for UI changes

## Commit Messages

Use Conventional Commits where practical:

- `feat:` new capability
- `fix:` bug fix
- `docs:` documentation only
- `refactor:` no behavior change
- `test:` tests only
- `build:` build/deps/tooling
- `ci:` CI workflows
- `chore:` maintenance

## Versioning

User-visible product changes follow the project's versioning rule in [AGENTS.md](AGENTS.md). When bumping version, update all relevant locations together (Directory.Build.props files, installer Package.wxs, installer Build-Installer.ps1, installer .wixproj output name, and UI fallback if needed).

## Coding Guidelines

- Follow existing C#/.NET style and nullable settings.
- Keep changes minimal and consistent with surrounding code.
- Add/update tests for behavior changes.
- Do not commit secrets, certificates, local machine artifacts, or generated installer outputs.
- Prefer clear error handling; do not silently swallow security-relevant failures.

## Documentation

- Update `README.md` for user-facing changes.
- Update `CHANGELOG.md` under `[Unreleased]`.
- Put Persian/internal historical docs under `docs/fa/` when adding them.
