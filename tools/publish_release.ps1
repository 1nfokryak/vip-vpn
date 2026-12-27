param(
    [string]$Version = "",
    [string]$NotesFile = "",
    [switch]$SkipPush
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Fail([string]$Message) {
    Write-Error $Message
    exit 1
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    # 1. Determine version from Cargo.toml if not provided.
    $cargoPath = Join-Path $RepoRoot "Cargo.toml"
    if (-not (Test-Path $cargoPath)) {
        Fail "Cargo.toml not found at $cargoPath"
    }
    $cargoText = [System.IO.File]::ReadAllText($cargoPath, [System.Text.Encoding]::UTF8)
    $cargoMatch = [regex]::Match($cargoText, '(?m)^version\s*=\s*"([^"]+)"')
    if (-not $cargoMatch.Success) {
        Fail "Could not parse version from Cargo.toml"
    }
    $cargoVersion = $cargoMatch.Groups[1].Value
    if ([string]::IsNullOrWhiteSpace($Version)) {
        $Version = $cargoVersion
    } elseif ($Version -ne $cargoVersion) {
        Fail "Requested version ($Version) does not match Cargo.toml ($cargoVersion)"
    }
    if ($Version -notmatch '^\d+\.\d+\.\d+$') {
        Fail "Version must be X.Y.Z, got: $Version"
    }

    # 2. Verify Android versionName and versionCode match.
    $gradlePath = Join-Path $RepoRoot "android\app\build.gradle.kts"
    if (-not (Test-Path $gradlePath)) {
        Fail "Android build.gradle.kts not found at $gradlePath"
    }
    $gradleText = [System.IO.File]::ReadAllText($gradlePath, [System.Text.Encoding]::UTF8)
    $vNameMatch = [regex]::Match($gradleText, 'versionName\s*=\s*"([^"]+)"')
    $vCodeMatch = [regex]::Match($gradleText, 'versionCode\s*=\s*(\d+)')
    if (-not $vNameMatch.Success -or -not $vCodeMatch.Success) {
        Fail "Could not parse versionName/versionCode from android/app/build.gradle.kts"
    }
    $androidVersion = $vNameMatch.Groups[1].Value
    $androidCode = [int]$vCodeMatch.Groups[1].Value
    if ($androidVersion -ne $Version) {
        Fail "Android versionName ($androidVersion) does not match version ($Version)"
    }
    $parts = $Version.Split('.')
    $expectedCode = ([int]$parts[0] * 100) + ([int]$parts[1] * 10) + [int]$parts[2]
    if ($androidCode -ne $expectedCode) {
        Fail "Android versionCode ($androidCode) does not match expected ($expectedCode) for version $Version"
    }

    # 3. Verify all 6 release artifacts and SHA-256 checksums.
    $releaseDir = Join-Path $RepoRoot "dist\release-$Version"
    if (-not (Test-Path $releaseDir)) {
        Fail "Release directory not found: $releaseDir"
    }
    $binaries = @(
        "VIP.VPN.by.mistmanager.exe",
        "VIP-VPN-by-mistmanager-win64.zip",
        "VIP-VPN-Android-$Version.apk"
    )
    $assetPaths = @()
    foreach ($bin in $binaries) {
        $binPath = Join-Path $releaseDir $bin
        $shaPath = "$binPath.sha256"
        if (-not (Test-Path $binPath)) {
            Fail "Missing release binary: $binPath"
        }
        if (-not (Test-Path $shaPath)) {
            Fail "Missing SHA-256 file: $shaPath"
        }
        $shaLine = ([System.IO.File]::ReadAllText($shaPath, [System.Text.Encoding]::UTF8)).Trim()
        if ($shaLine -notmatch '^([0-9a-fA-F]{64})\b') {
            Fail "Invalid SHA-256 file format: $shaPath ($shaLine)"
        }
        $expectedHash = $Matches[1].ToLowerInvariant()
        $actualHash = (Get-FileHash -Path $binPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            Fail "SHA-256 mismatch for $bin`: expected $expectedHash, actual $actualHash"
        }
        $assetPaths += $binPath
        $assetPaths += $shaPath
    }
    Write-Host "Artifacts and SHA-256 verified for v$Version in $releaseDir"

    # 4. Verify GitHub CLI auth and clean working tree.
    gh auth status | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Fail "GitHub CLI (gh) is not authenticated."
    }
    $dirty = git status --short
    if ($LASTEXITCODE -ne 0) {
        Fail "git status failed."
    }
    if ($dirty) {
        Fail "Working tree is not clean. Commit all changes first:`n$($dirty -join "`n")"
    }

    $tag = "v$Version"
    $title = "VIP VPN by mistmanager $Version"

    if ($SkipPush) {
        Write-Host "SkipPush enabled: dry-check passed for $tag ($title)."
        exit 0
    }

    # 5. Create annotated tag if missing.
    git rev-parse -q --verify "refs/tags/$tag" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        git tag -a $tag -m $title
        if ($LASTEXITCODE -ne 0) {
            Fail "Failed to create tag $tag"
        }
    } else {
        Write-Host "Tag $tag already exists locally."
    }

    # 6. Push main and tag.
    git push origin main
    if ($LASTEXITCODE -ne 0) {
        Fail "Failed to push origin main"
    }
    git push origin $tag
    if ($LASTEXITCODE -ne 0) {
        Fail "Failed to push tag $tag"
    }

    # 7. Prepare release notes.
    $tempNotes = $null
    $resolvedNotes = $NotesFile
    if ([string]::IsNullOrWhiteSpace($resolvedNotes)) {
        $tempNotes = [System.IO.Path]::GetTempFileName()
        $defaultNotes = @"
## $title

### Файлы релиза
- ``VIP-VPN-Android-$Version.apk`` (+ ``.sha256``) — Android APK
- ``VIP.VPN.by.mistmanager.exe`` (+ ``.sha256``) — портативный клиент Windows x64
- ``VIP-VPN-by-mistmanager-win64.zip`` (+ ``.sha256``) — архив для Windows x64
"@
        [System.IO.File]::WriteAllText($tempNotes, $defaultNotes, (New-Object System.Text.UTF8Encoding($false)))
        $resolvedNotes = $tempNotes
    } elseif (-not (Test-Path $resolvedNotes)) {
        Fail "NotesFile not found: $resolvedNotes"
    }

    try {
        gh release view $tag --json tagName | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Fail "GitHub release $tag already exists. Refusing to overwrite silently."
        }

        $ghArgs = @(
            "release", "create", $tag
        ) + $assetPaths + @(
            "--title", $title,
            "--notes-file", $resolvedNotes,
            "--latest"
        )
        & gh @ghArgs
        if ($LASTEXITCODE -ne 0) {
            Fail "gh release create failed for $tag"
        }
    } finally {
        if ($tempNotes -and (Test-Path $tempNotes)) {
            Remove-Item -Force $tempNotes
        }
    }

    # 8. Verify uploaded release assets.
    Write-Host "=== Published Release ==="
    gh release view $tag --json tagName,name,isDraft,isPrerelease,url,assets
    if ($LASTEXITCODE -ne 0) {
        Fail "Failed to verify published release $tag"
    }
} finally {
    Pop-Location
}
