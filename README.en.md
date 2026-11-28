<a href="./README.md">🇮🇷 نسخه فارسی</a>

# ScanBlocker

ScanBlocker is a Windows host-protection tool that detects inbound port scans and reacts to them. It is built from three parts that ship together in a single MSI installer:

- **Windows service** (`src/ScanBlocker.Service`) that reads Windows Filtering Platform (WFP) events from the Security log and manages temporary firewall blocks.
- **WPF control panel** (`ScanBlocker-Panel-v1`) with a glass-themed dashboard, alerts, history, policy settings, and a live packet view.
- **MSI installer** (`installer/`) built with WiX v6 that installs the service, panel, shortcuts, and startup task.

The panel and service talk over a restricted named pipe (Administrators + LocalSystem only). The service runs as `LocalSystem` and is the only component that changes firewall rules.

> [!IMPORTANT]
> ScanBlocker changes Windows Firewall rules, enables security auditing, and installs a LocalSystem service. Test it in a lab or on a non-critical machine before using it on production traffic. See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## Features

- Inbound scan detection based on distinct ports, attempt count, denied ports, and time window.
- Separate policy for internal (private) vs public sources: internal scans raise an alert and require your approval to block; public scans can be blocked automatically.
- Trusted/UDP-conservative handling so common services are observed and alerted instead of being blacklisted immediately.
- Temporary blocks with expiry, optional escalation for repeat offenders, and an allowlist (IP and CIDR).
- Failed-logon detection for RDP (Security 4625, logon type 10), SQL Server (Application 18456), and FTP/cleartext (Security 4625, logon type 8), each with independent settings and an observe-only default.
- Searchable history (up to 400 recent service log lines) with CSV export.
- Health diagnostics for the service, firewall, Event Log, and audit policy.
- Emergency disarm script that removes only rules owned by ScanBlocker.

## Requirements

- Windows 10/11 or Windows Server on x64 or x86 where .NET 10 for Windows is supported (Windows ARM is not supported/tested); pick the installer matching your architecture.
- To build: .NET SDK 10 (pinned via `global.json`), PowerShell 7+ recommended, WiX Toolset v6 for the MSI.
- To run the installed app: Administrator rights are required for firewall/service changes (UAC prompt).

## Install

Download the latest release from [GitHub Releases](https://github.com/mohrmmst/ScanBlocker/releases) and run the MSI matching your architecture. Approve the UAC prompt.

- `ScanBlocker-<version>-x64.msi` — 64-bit Windows 10/11 and Windows Server (x64).
- `ScanBlocker-<version>-x86.msi` — 32-bit Windows 10/11 and Windows Server (x86).

Both artifacts are published per release together with `ScanBlocker-Setup-x64.exe` / `ScanBlocker-Setup-x86.exe` and one combined `SHA256SUMS.txt` checksum file covering all artifacts. Windows Server is supported on matching architecture wherever .NET 10 for Windows is supported.

The installer:

- Installs and starts the `ScanBlockerDefender` service (LocalSystem, automatic start, auto-restart on failure).
- Installs the panel under `Program Files\ScanBlocker` (x64) or `Program Files (x86)\ScanBlocker` (x86) and creates Start Menu + Desktop shortcuts.
- Registers `ScanBlockerTray` to launch the panel at logon for Administrators.

Uninstall via Windows Settings → Apps, or `msiexec /x {ProductCode}`. Uninstall removes the service and installed files but keeps `%ProgramData%\ScanBlocker` data and any active firewall rules; remove blocks from the panel before uninstalling.

## Build from source

```powershell
# Build
dotnet build ScanBlocker.slnx -c Release

# Test
dotnet test ScanBlocker.slnx -c Release -v q

# Build installer (requires WiX v6); -Arch x64 (default) or -Arch x86
powershell.exe -NoProfile -ExecutionPolicy Bypass -File installer\Build-Installer.ps1 -Arch x64
powershell.exe -NoProfile -ExecutionPolicy Bypass -File installer\Build-Installer.ps1 -Arch x86
```

Installer outputs land in `installer/output/` (`ScanBlocker-Setup-<arch>.exe` and `ScanBlocker-<version>-<arch>.msi`, i.e. `ScanBlocker-<version>-x64.msi` + `ScanBlocker-<version>-x86.msi`; MSIs are also left in `installer/bin/<arch>/Release/`). CI builds and tests on `windows-latest` for every push and PR; tagged releases build both x64 and x86 MSIs and publish a GitHub Release with a combined `SHA256SUMS.txt`.

## Repository layout

```
src/ScanBlocker.Service/     Windows service (detection, enforcement, named pipe server)
src/ScanBlocker.Contracts/   Shared contracts and decision policy
src/ScanBlocker.Tests/       Unit tests
src/Transport/               Named-pipe transport helpers
ScanBlocker-Panel-v1/        WPF control panel
installer/                   WiX MSI + build script
tools/                       Operational and diagnostic PowerShell scripts
docs/                        Stability, testing, and historical notes
.github/                     CI, CodeQL, templates, Dependabot
```

Legacy/reference code (`ScanBlocker.Host`, `ScanBlocker.Engine`, `Harness`, `ScanBlocker.ps1`) is kept for history and is not part of the shipping product.

## Documentation

- [CONTRIBUTING.md](CONTRIBUTING.md) — dev setup, build/test, PR and commit conventions.
- [SECURITY.md](SECURITY.md) — how to report vulnerabilities.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — community expectations.
- [CHANGELOG.md](CHANGELOG.md) — release notes.
- [docs/](docs/) — stability reports and historical Persian notes (`docs/fa/`).

## License

[MIT](LICENSE) © 2026 mohrmmst