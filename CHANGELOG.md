# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows the versioning policy described in [AGENTS.md](AGENTS.md).

## [Unreleased]

### Added
- GitHub-ready repository standards: LICENSE, CONTRIBUTING, SECURITY, Code of Conduct, editorconfig, global.json.
- GitHub Actions CI for build/test and CodeQL analysis.
- Issue/PR templates and Dependabot configuration.

### Changed
- README rewritten for public GitHub usage.
- Repository documentation layout cleaned up under `docs/`.

## [2.2.0] - 2026-11-28

### Added
- 32-bit x86 release artifacts: `ScanBlocker-<version>-x86.msi` and `ScanBlocker-Setup-x86.exe` published alongside x64 in GitHub Releases; one combined `SHA256SUMS.txt` checksum file covers both architectures.
- Release workflow (`release.yml`) builds both x64 and x86 installers via `installer/Build-Installer.ps1 -Arch`.
- README documents both MSI artifacts, architecture selection, and Windows Server support.

### Changed
- Product/installer version bumped to 2.2.0.
- MSI `Package/@Version` is now taken from `Directory.Build.props` `<Version>` (passed to WiX as `$(var.Version)`, overridable with `-p:Version=...`); removed hardcoded `2.1.0`.

## [2.1.0] - 2026-11-28

### Added
- SQL Server failed-logon detection (Application event 18456) settings, alerts, and block action in panel.
- FTP/cleartext failed-logon detection (Security 4625, logon type 8) settings, alerts, and block action in panel.

### Changed
- Product/installer version bumped to 2.1.0.

## [1.9.0] and earlier

See historical notes in `docs/fa/` and git history.
