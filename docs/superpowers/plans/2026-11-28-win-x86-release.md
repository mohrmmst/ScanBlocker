# Win-x86 Release Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `win-x86` build/release artifacts alongside `win-x64`, publish both on GitHub Releases, and keep installers working on supported Windows Server systems.

**Architecture:** Parameterize the existing .NET self-contained publish + WiX v6 MSI pipeline by architecture. Keep one codebase and produce arch-specific payloads/installers (`x64`, `x86`) from the same projects and installer definition.

**Tech Stack:** .NET 10 (`net10.0-windows`), PowerShell, WiX Toolset v6, GitHub Actions, Windows Service/WPF.

**Spec:** `docs/superpowers/specs/2026-11-28-win-x86-release-design.md`

## Global Constraints

- Keep existing `win-x64` behavior working; x64 is not removed.
- Release artifacts must include **both** `x64` and `x86`.
- Installers must remain self-contained (bundle .NET/runtime dependencies).
- MSI/service install remains per-machine, LocalSystem service `ScanBlockerDefender`.
- Do not commit secrets/tokens; use existing `gh`/git auth already configured.
- Version source is `Directory.Build.props` (`Version` currently `2.1.0`).

## Review Focus

- **WPF native DLL copy on x86** - build script must copy x86 WPF natives from the correct publish/runtime path; missing DLLs break panel startup.
- **WiX install folder/bitness mismatch** - x86 MSI must use 32-bit ProgramFiles location and x86 package platform; wrong bitness causes install/runtime issues on Windows Server.
- **Hardcoded x64 artifact names** - release workflow/checksums/docs must pick up both arch outputs; missing glob leaves x86 out of GitHub Release.
- **RuntimeIdentifier hardcoded in csproj** - blocks `win-x86` publish unless overridden; both arch publishes must succeed from same project files.
- **Version drift** - MSI/output names must match `Directory.Build.props` version; hardcoded `2.1` strings cause stale artifact names.

---

### Task 1: Make project publish arch-agnostic

**Files:**
- Modify: `src/ScanBlocker.Service/ScanBlocker.Service.csproj`
- Modify: `installer/ScanBlocker.Setup.csproj`
- Modify: `ScanBlocker-Panel-v1/Publish-Panel.ps1`
- Test: command-line publish/build checks

**Interfaces:**
- Consumes: existing project files and `Directory.Build.props`.
- Produces: projects publishable with `dotnet publish -r win-x64` and `-r win-x86` without editing project files.

- [ ] **Step 1: Write failing/verification checks for both RIDs**

Run:
```powershell
cd D:\ScanBlocker
dotnet publish src/ScanBlocker.Service/ScanBlocker.Service.csproj -c Release -r win-x86 --self-contained true -o $env:TEMP\sb-svc-x86-check
```
Expected before fix: may succeed or be constrained by hardcoded RID; confirm current behavior and record. After fix, both win-x64/win-x86 must succeed.

- [ ] **Step 2: Remove hardcoded `RuntimeIdentifier` from Service/Setup csproj**

In `src/ScanBlocker.Service/ScanBlocker.Service.csproj` and `installer/ScanBlocker.Setup.csproj`, remove `<RuntimeIdentifier>win-x64</RuntimeIdentifier>` (or make it conditional only if needed). Keep target framework/output settings unchanged.

- [ ] **Step 3: Update `ScanBlocker-Panel-v1/Publish-Panel.ps1` to accept arch**

Add param `[ValidateSet('win-x64','win-x86')][string]$Runtime='win-x64'` and use it in publish command/output path.

- [ ] **Step 4: Verify both arch publishes for service/setup/panel**

Run:
```powershell
cd D:\ScanBlocker
dotnet publish src/ScanBlocker.Service/ScanBlocker.Service.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:PublishTrimmed=false -o $env:TEMP\sb-svc-x64
dotnet publish src/ScanBlocker.Service/ScanBlocker.Service.csproj -c Release -r win-x86 --self-contained true -p:PublishSingleFile=true -p:PublishTrimmed=false -o $env:TEMP\sb-svc-x86
dotnet publish ScanBlocker-Panel-v1/ScanBlocker.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:PublishTrimmed=false -o $env:TEMP\sb-panel-x64
dotnet publish ScanBlocker-Panel-v1/ScanBlocker.csproj -c Release -r win-x86 --self-contained true -p:PublishSingleFile=true -p:PublishTrimmed=false -o $env:TEMP\sb-panel-x86
```
Expected: PASS for all four.

- [ ] **Step 5: Commit**

```powershell
cd D:\ScanBlocker
git add src/ScanBlocker.Service/ScanBlocker.Service.csproj installer/ScanBlocker.Setup.csproj ScanBlocker-Panel-v1/Publish-Panel.ps1
git commit -m "build: make publish targets architecture-agnostic"
```

### Task 2: Parameterize installer build script

**Files:**
- Modify: `installer/Build-Installer.ps1`
- Test: run script for x64 and x86

**Interfaces:**
- Consumes: arch-agnostic projects from Task 1.
- Produces: `installer/output/ScanBlocker-Setup-<arch>.exe` and `installer/output/ScanBlocker-<version>-<arch>.msi` for requested arch.

- [ ] **Step 1: Add failing check for x86 build path**

Run:
```powershell
cd D:\ScanBlocker
powershell -NoProfile -ExecutionPolicy Bypass -File installer\Build-Installer.ps1 -Arch x86
```
Expected before Task 2 complete: FAIL because script has no `-Arch`/x86 support.

- [ ] **Step 2: Implement `-Arch` parameter and arch-aware paths**

In `installer/Build-Installer.ps1`:
- Add `[ValidateSet('x64','x86')][string]$Arch = 'x64'`.
- Map `$rid = "win-$Arch"`, `$platform = $Arch`, `$programFiles = ...` as needed for naming only.
- Read version from `Directory.Build.props` (`<Version>`).
- Use arch-specific payload dirs (`installer/payload-$Arch` or clean `payload` per arch) to avoid cross-arch contamination.
- Publish service/panel/setup with `-r $rid`.
- Copy WPF native DLLs from `ScanBlocker-Panel-v1/bin/Release/net10.0-windows/$rid`.
- Build MSI with `dotnet build installer/ScanBlocker.Msi.wixproj -c Release -p:Platform=$Arch -p:Version=$version -p:OutputName=ScanBlocker-$version-$Arch`.
- Copy output as `ScanBlocker-$version-$Arch.msi` and `ScanBlocker-Setup-$Arch.exe` (or include version consistently; document chosen names).

- [ ] **Step 3: Verify script for x64**

Run:
```powershell
cd D:\ScanBlocker
powershell -NoProfile -ExecutionPolicy Bypass -File installer\Build-Installer.ps1 -Arch x64
```
Expected: PASS; x64 artifacts created.

- [ ] **Step 4: Verify script for x86**

Run same with `-Arch x86`. Expected: PASS; x86 artifacts created.

- [ ] **Step 5: Commit**

```powershell
cd D:\ScanBlocker
git add installer/Build-Installer.ps1
git commit -m "build: parameterize installer build by architecture"
```

### Task 3: Make WiX MSI arch-aware

**Files:**
- Modify: `installer/ScanBlocker.Msi.wixproj`
- Modify: `installer/Package.wxs`
- Test: MSI build for x64 and x86

**Interfaces:**
- Consumes: arch-specific payload from Task 2.
- Produces: valid x64 and x86 MSIs with correct install location/bitness.

- [ ] **Step 1: Add failing x86 MSI build check**

Run:
```powershell
cd D:\ScanBlocker
dotnet build installer/ScanBlocker.Msi.wixproj -c Release -p:Platform=x86
```
Expected before fix: FAIL or wrong output due to hardcoded x64 settings.

- [ ] **Step 2: Update `ScanBlocker.Msi.wixproj` for platform/name/version**

Make `Platform` defaultable but overridable; remove hardcoded `OutputName` or compute from passed properties. Keep `WixToolset.Util.wixext` reference.

- [ ] **Step 3: Update `Package.wxs` for arch**

- Replace `ProgramFiles64Folder` with `ProgramFiles6432Folder` (WiX v4+ arch-aware) or condition by `$(sys.BUILDARCH)`.
- Keep same `UpgradeCode` unless there is a strong reason not to; ensure package bitness follows platform.
- Parameterize component GUIDs by arch if needed to avoid x64/x86 component identity collisions. Use preprocessor conditionals:
  - x64 keeps existing GUIDs for continuity.
  - x86 gets new stable GUIDs.
- Keep service name/install/actions unchanged.

- [ ] **Step 4: Verify both MSI builds**

Run:
```powershell
cd D:\ScanBlocker
dotnet build installer/ScanBlocker.Msi.wixproj -c Release -p:Platform=x64 -p:OutputName=ScanBlocker-test-x64
dotnet build installer/ScanBlocker.Msi.wixproj -c Release -p:Platform=x86 -p:OutputName=ScanBlocker-test-x86
```
Expected: PASS; outputs in `installer/bin/x64/Release` and `installer/bin/x86/Release` (or configured paths).

- [ ] **Step 5: Commit**

```powershell
cd D:\ScanBlocker
git add installer/ScanBlocker.Msi.wixproj installer/Package.wxs
git commit -m "build: support x86 and x64 WiX installers"
```

### Task 4: Update versioning, release/CI workflows, and docs

**Files:**
- Modify: `Directory.Build.props` (version bump for release, if releasing)
- Modify: `installer/Package.wxs` (version should be parameterized/passed, not hardcoded drift)
- Modify: `.github/workflows/release.yml`
- Modify: `.github/workflows/ci.yml` (only if adding cheap x86 build check; optional)
- Modify: `README.md`
- Modify: `CHANGELOG.md`
- Test: workflow YAML sanity / local command parity

**Interfaces:**
- Consumes: arch-aware installer script from Tasks 2-3.
- Produces: version-consistent artifacts and GitHub Release workflow that publishes x64+x86 artifacts and checksums.

- [ ] **Step 1: Bump version consistently**

Update `Directory.Build.props` `Version/AssemblyVersion/FileVersion` (e.g. `2.2.0` / `2.2.0.0`) and make installer naming read from it. Remove hardcoded `2.1`/`2.1.0` from Build-Installer/wixproj/Package.wxs or wire them to version property.

- [ ] **Step 2: Add failing expectation checklist**

Confirm current release workflow only builds once via `Build-Installer.ps1` (x64). Expected gap: no x86 artifacts.

- [ ] **Step 3: Update `release.yml` to build both archs**

After tests/build, run installer script for `x64` and `x86`. Collect all `*.msi`, `*.exe`, `SHA256SUMS.txt` (include both archs; generate one combined checksum file). Upload and release all files.

- [ ] **Step 4: Update README/CHANGELOG**

README: state both x64 and x86 MSI artifacts, Windows Server supported where .NET 10 Windows is supported, and architecture selection. CHANGELOG: add entry for x86 installer/release artifacts.

- [ ] **Step 5: Verify workflow/script references locally**

Run:
```powershell
cd D:\ScanBlocker
Get-Content .github/workflows/release.yml | Select-String x86,x64,Build-Installer
```
Expected: both archs present.

- [ ] **Step 6: Commit**

```powershell
cd D:\ScanBlocker
git add .github/workflows/release.yml README.md CHANGELOG.md
git commit -m "ci: publish x64 and x86 release artifacts"
```

### Task 5: End-to-end verification, push, and GitHub release

**Files:**
- Modify/Create: none expected (unless fixes needed)
- Test: build, test, installer outputs, git push/tag

**Interfaces:**
- Consumes: all previous tasks.
- Produces: pushed commits and GitHub tag/release with x64+x86 artifacts.

- [ ] **Step 1: Run solution build and tests**

Run:
```powershell
cd D:\ScanBlocker
dotnet build ScanBlocker.slnx -c Release
dotnet test ScanBlocker.slnx -c Release -v q
```
Expected: PASS.

- [ ] **Step 2: Build both installers locally**

Run:
```powershell
cd D:\ScanBlocker
powershell -NoProfile -ExecutionPolicy Bypass -File installer\Build-Installer.ps1 -Arch x64
powershell -NoProfile -ExecutionPolicy Bypass -File installer\Build-Installer.ps1 -Arch x86
Get-ChildItem installer\output | Select Name,Length
```
Expected: x64 and x86 MSI/EXE present.

- [ ] **Step 3: Smoke-check MSI metadata**

Run:
```powershell
cd D:\ScanBlocker
# confirm file names contain arch and version
Get-ChildItem installer\output\*.msi,installer\output\*.exe | Select Name
```
Expected: names include `x64` and `x86`.

- [ ] **Step 4: Commit any verification fixes and push**

```powershell
cd D:\ScanBlocker
git status
git push origin main
```
Expected: push succeeds.

- [ ] **Step 5: Tag and push release**

Determine next version/tag (if releasing now). Create annotated tag and push:
```powershell
cd D:\ScanBlocker
git tag v2.2.0
git push origin v2.2.0
```
Expected: GitHub Actions release workflow triggers and publishes x64+x86 artifacts. Monitor with `gh run list` / `gh run watch`.

- [ ] **Step 6: Verify GitHub Release assets**

Run:
```powershell
cd D:\ScanBlocker
& "$env:USERPROFILE\tools\bin\gh.exe" release view v2.2.0 --json tagName,assets,url
```
Expected: assets include both x64 and x86 MSI/EXE and SHA256SUMS.