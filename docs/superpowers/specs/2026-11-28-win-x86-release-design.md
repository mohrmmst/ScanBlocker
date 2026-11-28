# Win-x86 Release Design

## Goal
Add a 32-bit (`win-x86`) ScanBlocker release alongside the existing `win-x64` release, publish both on GitHub Releases, and keep installers working on supported Windows Server machines.

## Approved Direction
- Build and publish **both** `x64` and `x86` artifacts.
- Keep x64 behavior intact.
- Produce separate installer artifacts per architecture.

## Scope
- Parameterize build/publish/installer scripts for architecture (`win-x64`, `win-x86`).
- Update WiX MSI to build per-architecture (ProgramFiles folder, platform, output name, arch-specific component GUIDs where needed).
- Update GitHub release workflow to build/upload both architectures and checksums.
- Keep .NET self-contained publish so runtime dependencies are included.
- Verify build/tests and installer outputs.

## Design

### Build/Publish
- `installer/Build-Installer.ps1` gets `-Arch` (`x64`|`x86`, default `x64`) and builds payload + Setup + MSI for that arch. Output names include arch and version from `Directory.Build.props` (e.g. `ScanBlocker-2.1.0-x64.msi`, `ScanBlocker-Setup-x64.exe`).
- `dotnet publish` uses `-r win-x64`/`win-x86` and `--self-contained true`.
- Remove hardcoded `RuntimeIdentifier` from `ScanBlocker.Service.csproj` and `ScanBlocker.Setup.csproj`; pass RID at publish time so both archs build from same projects.
- Panel WPF native dependency copy in build script uses arch-specific publish/runtime path.

### MSI (WiX v6)
- `ScanBlocker.Msi.wixproj`: accept `Platform` (`x64`/`x86`) and arch-aware `OutputName`.
- `Package.wxs`: use `ProgramFiles6432Folder` or platform-conditioned directory for install location; set arch-appropriate package/platform settings. Component GUIDs parameterized per architecture to avoid x86/x64 component identity conflicts.
- Service install, shortcuts, custom actions remain the same.

### CI / Release
- `release.yml`: build both archs (matrix or sequential steps), collect all MSI/EXE/SHA256SUMS into `installer/output`, publish all on tag.
- `ci.yml`: keep existing x64 build/test; optional x86 build check can be added, but x64 remains primary test gate unless cheap to add.

### Windows Server compatibility
- Self-contained .NET 10 Windows publish includes required runtime.
- Per-machine MSI, LocalSystem service, ProgramFiles install remain supported.
- x86 MSI installs on x64 Windows Server; x64 MSI requires x64 OS. Document arch selection in README/release notes.

## Files Expected to Change
- `installer/Build-Installer.ps1`
- `installer/ScanBlocker.Msi.wixproj`
- `installer/Package.wxs`
- `installer/ScanBlocker.Setup.csproj`
- `src/ScanBlocker.Service/ScanBlocker.Service.csproj`
- `.github/workflows/release.yml` (and possibly `ci.yml`)
- `README.md` / changelog/release notes as needed
- any scripts with hardcoded `win-x64` used by release path

## Verification
- `dotnet build ScanBlocker.slnx -c Release`
- `dotnet test ScanBlocker.slnx -c Release -v q`
- Build installer for `x64` and `x86`; confirm expected artifacts exist.
- Confirm MSI metadata/paths for each arch.
- Confirm release workflow includes both artifact sets.
- After approval/implementation, create tag and push so GitHub Release publishes artifacts.

## Risks / Notes
- WPF/.NET native files must be present for both archs; build script must copy from correct arch publish output.
- Hardcoded version strings in installer names/scripts must be made version-aware.
- If any dependency is x64-only, x86 build will fail; fix by arch-specific handling or replacement. (Initial scan shows standard .NET/WiX/WPF stack.)