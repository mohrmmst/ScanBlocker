$ErrorActionPreference = 'Stop'

$roots = @(
    'C:\Users\Asus\Desktop\Scan Blocker\ScanBlocker.Host-package',
    'C:\Users\Asus\Desktop\Scan Blocker\ScanBlocker.Host',
    'C:\Users\Asus\Desktop\Scan Blocker\pkg',
    'C:\Users\Asus\Desktop\Scan Blocker'
) | Where-Object {
    Test-Path -LiteralPath $_
} | Select-Object -Unique

if ($roots.Count -eq 0) {
    throw 'هیچ مسیر معتبر پروژه پیدا نشد.'
}

$serviceFiles = @(
    foreach ($root in $roots) {
        Get-ChildItem -LiteralPath $root `
            -Filter 'WindowsFirewallBlockRemovalService.cs' `
            -File -Recurse `
            -ErrorAction SilentlyContinue
    }
) | Sort-Object FullName -Unique

$programFiles = @(
    foreach ($root in $roots) {
        Get-ChildItem -LiteralPath $root `
            -Filter 'Program.cs' `
            -File -Recurse `
            -ErrorAction SilentlyContinue
    }
) | Where-Object {
    $_.FullName -match '\\(Host|pkg)\\'
} | Sort-Object FullName -Unique

$projects = @(
    foreach ($root in $roots) {
        Get-ChildItem -LiteralPath $root `
            -Filter 'ScanBlocker.Host.csproj' `
            -File -Recurse `
            -ErrorAction SilentlyContinue
    }
) | Sort-Object FullName -Unique

if ($projects.Count -eq 0) {
    throw 'ScanBlocker.Host.csproj پیدا نشد.'
}

$project = $projects |
    Where-Object {
        $_.FullName -like '*\ScanBlocker.Host-package\Host\ScanBlocker.Host.csproj'
    } |
    Select-Object -First 1

if ($null -eq $project) {
    $project = $projects |
        Where-Object {
            $_.FullName -like '*\pkg\Host\ScanBlocker.Host.csproj'
        } |
        Select-Object -First 1
}

if ($null -eq $project) {
    $project = $projects | Select-Object -First 1
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

function Save-PatchedFile {
    param(
        [Parameter(Mandatory)]
        [string] $Path,

        [Parameter(Mandatory)]
        [string] $Text
    )

    Copy-Item -LiteralPath $Path `
        -Destination "$Path.$stamp.bak" `
        -Force

    [System.IO.File]::WriteAllText(
        $Path,
        $Text,
        [System.Text.UTF8Encoding]::new($false)
    )
}

# CS0103 در WindowsFirewallBlockRemovalService.cs
foreach ($file in $serviceFiles) {
    $path = $file.FullName
    $text = Get-Content -LiteralPath $path -Raw
    $original = $text

    # حذف ارجاع اشتباه به psi.Trim()
    $text = $text -replace `
        'psi\.Trim\(\)\.Length\s*==\s*0', `
        'string.IsNullOrWhiteSpace(stderr)'

    # اگر stderr تعریف نشده باشد، آن را بلافاصله بعد از WaitForExit اضافه کن.
    if (
        $text -match 'string\.IsNullOrWhiteSpace\(stderr\)' -and
        $text -notmatch '(?m)^\s*(var|string)\s+stderr\s*='
    ) {
        $text = [regex]::Replace(
            $text,
            '(?m)^([ \t]*process\.WaitForExit\(\);\s*)$',
            '$1' + [Environment]::NewLine +
            '            var stderr = process.StandardError.ReadToEnd();',
            1
        )
    }

    # اگر الگوی بالا به دلیل فاصله یا ساختار متفاوت پیدا نشد،
    # تعریف stderr را قبل از response.Message قرار بده.
    if (
        $text -match 'string\.IsNullOrWhiteSpace\(stderr\)' -and
        $text -notmatch '(?m)^\s*(var|string)\s+stderr\s*='
    ) {
        $text = [regex]::Replace(
            $text,
            '(?m)^([ \t]*response\.Message\s*=)',
            '            var stderr = process.StandardError.ReadToEnd();' +
            [Environment]::NewLine +
            '$1',
            1
        )
    }

    if ($text -ne $original) {
        Save-PatchedFile -Path $path -Text $text
        Write-Host "Service patched: $path" -ForegroundColor Green
    }
}

# CS8602 در Program.cs
foreach ($file in $programFiles) {
    $path = $file.FullName
    $text = Get-Content -LiteralPath $path -Raw
    $original = $text

    # نسخه nullable-safe برای IdentityReferenceCollection
    $text = $text -replace `
        'client\.Groups\s*\?\?\s*Array\.Empty<IdentityReference>\(\)', `
        'client.Groups ?? throw new InvalidOperationException("Client groups are unavailable.")'

    $text = $text -replace `
        'foreach\s*\(\s*IdentityReference\s+group\s+in\s+client\.Groups\s*\)', `
        'foreach (IdentityReference group in client.Groups ?? throw new InvalidOperationException("Client groups are unavailable."))'

    if ($text -ne $original) {
        Save-PatchedFile -Path $path -Text $text
        Write-Host "Program patched: $path" -ForegroundColor Green
    }
}

Write-Host ''
Write-Host "Building project: $($project.FullName)" -ForegroundColor Cyan

$log = Join-Path (Split-Path -Parent $project.FullName) 'build_errors-fixed.txt'

dotnet build $project.FullName `
    --configuration Debug `
    --no-restore *> $log

$exitCode = $LASTEXITCODE

Get-Content -LiteralPath $log

if ($exitCode -ne 0) {
    Write-Host ''
    Write-Host "BUILD FAILED - ExitCode=$exitCode" -ForegroundColor Red
    Write-Host "Log: $log"
    exit $exitCode
}

Write-Host ''
Write-Host 'BUILD SUCCEEDED' -ForegroundColor Green
