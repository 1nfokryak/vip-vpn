#requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$Offline,
    [switch]$Isolated
)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Write-Sha256File([string]$FilePath, [string]$OutPath) {
    $digest = (Get-FileHash -LiteralPath $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $leaf = Split-Path -Leaf $FilePath
    [System.IO.File]::WriteAllText($OutPath, "$digest  $leaf`r`n", [System.Text.Encoding]::ASCII)
}

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
Push-Location -LiteralPath $root
try {
    $cargoText = Get-Content -LiteralPath 'Cargo.toml' -Raw -Encoding utf8
    if ($cargoText -notmatch '(?ms)^\[package\].*?^version\s*=\s*"([^"]+)"') {
        throw 'Could not read [package].version from Cargo.toml'
    }
    $ver = $Matches[1]
    $core = 'core\sing-box.exe'
    $expectedZip = '8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405'
    $expectedBinary = '221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6'
    $coreName = 'sing-box-1.14.11-windows-amd64'
    $archive = "target\$coreName.zip"
    $name = 'VIP VPN by mistmanager'
    # Не трогаем установленный клиент в dist при выпуске обновления из активной сети.
    $stage = if ($Isolated) { "target\release-stage-$ver" } else { 'dist' }
    $dir = "$stage\$name"
    $exe = "$dir\$name.exe"
    $stagingResolved = [System.IO.Path]::GetFullPath((Join-Path $root $dir))
    $distRoot = [System.IO.Path]::GetFullPath((Join-Path $root $stage))
    if ($stagingResolved.StartsWith($distRoot + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $stagingResolved)) {
        Remove-Item -LiteralPath $stagingResolved -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path 'core','target','dist',"$dir\core" | Out-Null
    if (!(Test-Path -LiteralPath $core)) {
        if (!(Test-Path -LiteralPath $archive)) {
            Invoke-WebRequest "https://github.com/SagerNet/sing-box/releases/download/v1.14.11/$coreName.zip" -UseBasicParsing -OutFile $archive
        }
        if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expectedZip) {
            Remove-Item -LiteralPath $archive -Force -ErrorAction SilentlyContinue
            throw 'SHA-256 mismatch (archive)'
        }
        Expand-Archive -LiteralPath $archive -DestinationPath 'target' -Force
        Copy-Item -LiteralPath "target\$coreName\sing-box.exe" -Destination 'core'
    }
    if ((Get-FileHash -LiteralPath $core -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expectedBinary) { throw 'SHA-256 mismatch (sing-box.exe)' }
    if (!$SkipBuild) {
        $cargoArgs = @('build', '--release', '--locked', '--features', 'standalone')
        if ($Offline) { $cargoArgs += '--offline' }
        & cargo @cargoArgs
        if ($LASTEXITCODE -ne 0) { throw 'Cargo build failed' }
    }
    $built = 'target\release\vip-vpn.exe'
    $builtItem = Get-Item -LiteralPath $built
    if ($builtItem.Length -lt 20MB) { throw 'Expected a standalone build. Run without -SkipBuild.' }
    $fileVersion = $builtItem.VersionInfo.FileVersion
    if ($fileVersion -ne $ver) {
        throw "PE FileVersion mismatch: expected '$ver', got '$fileVersion'. Run without -SkipBuild."
    }
    Copy-Item -LiteralPath $built -Destination $exe -Force
    Copy-Item -LiteralPath 'core\LICENSE','core\COPYING.txt' -Destination "$dir\core" -Force
    Copy-Item -LiteralPath 'README.md' -Destination "$dir\README.txt" -Force
    Copy-Item -LiteralPath 'assets\forum\SOURCES.txt' -Destination "$dir\GIF-SOURCES.txt" -Force
    $licenses = @()
    $meta = cargo metadata --format-version 1 --locked --features standalone --filter-platform x86_64-pc-windows-msvc --offline | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Cargo metadata failed' }
    foreach ($package in ($meta.packages | Sort-Object -Property name,version)) {
        if ($package.name -eq 'vip-vpn') { continue }
        $licenses += "===== $($package.name) $($package.version) | $($package.license) ====="
        $licenses += "https://crates.io/crates/$($package.name)/$($package.version)"
        $src = Split-Path -Path $package.manifest_path -Parent
        foreach ($notice in (Get-ChildItem -LiteralPath $src -File | Where-Object { $_.Name -match '^(LICENSE|COPYING|NOTICE)([-._].*)?$' })) {
            $licenses += Get-Content -LiteralPath $notice.FullName -Raw -Encoding utf8
        }
    }
    $licenses | Set-Content -LiteralPath "$dir\THIRD-PARTY.txt" -Encoding utf8
    $zip = "dist\VIP-VPN-by-mistmanager-win64.zip"
    $files = @($exe,"$dir\core\LICENSE","$dir\core\COPYING.txt","$dir\README.txt","$dir\THIRD-PARTY.txt","$dir\GIF-SOURCES.txt")
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $stream = [System.IO.File]::Open((Join-Path $root $zip), [System.IO.FileMode]::Create)
    try {
        $packageZip = [System.IO.Compression.ZipArchive]::new($stream,[System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($file in $files) {
                $rel = $file.Substring($stage.Length + 1).Replace('\','/')
                [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($packageZip, (Join-Path $root $file),$rel,[System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
            }
        } finally { $packageZip.Dispose() }
    } finally { $stream.Dispose() }
    Write-Sha256File (Join-Path $root $exe) (Join-Path $root "$exe.sha256")
    Write-Sha256File (Join-Path $root $zip) (Join-Path $root "$zip.sha256")

    $releaseDir = "dist\release-$ver"
    New-Item -ItemType Directory -Force -Path $releaseDir | Out-Null
    $releaseExe = "$releaseDir\VIP.VPN.by.mistmanager.exe"
    $releaseZip = "$releaseDir\VIP-VPN-by-mistmanager-win64.zip"
    Copy-Item -LiteralPath $exe -Destination $releaseExe -Force
    Copy-Item -LiteralPath $zip -Destination $releaseZip -Force
    Write-Sha256File (Join-Path $root $releaseExe) (Join-Path $root "$releaseExe.sha256")
    Write-Sha256File (Join-Path $root $releaseZip) (Join-Path $root "$releaseZip.sha256")

    $signingKey = 'keys\windows-update-ed25519.pk8'
    if (!(Test-Path -LiteralPath $signingKey)) {
        throw "Signing key not found: $signingKey. Run 'cargo run --bin sign-release -- keygen $signingKey' first."
    }
    $releaseSig = "$releaseExe.sig"
    & cargo run --locked --offline --bin sign-release -- sign $signingKey "v$ver" $releaseExe $releaseSig
    if ($LASTEXITCODE -ne 0) {
        throw 'Failed to sign release EXE with sign-release'
    }
    if (!(Test-Path -LiteralPath $releaseSig)) {
        throw "Signature file was not created: $releaseSig"
    }

    Get-Item -LiteralPath $exe,$zip,$releaseExe,$releaseSig,$releaseZip | Select-Object FullName,Length
} finally {
    Pop-Location
}
