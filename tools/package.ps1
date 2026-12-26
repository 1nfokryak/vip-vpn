#requires -Version 5.1
[CmdletBinding()]
param([switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
Push-Location -LiteralPath $root
try {
    $core = 'core\sing-box.exe'
    $expectedZip = '8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405'
    $expectedBinary = '221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6'
    $coreName = 'sing-box-1.14.11-windows-amd64'
    $archive = "target\$coreName.zip"
    $name = 'VIP VPN by mistmanager'
    $dir = "dist\$name"
    $exe = "$dir\$name.exe"
    New-Item -ItemType Directory -Force -Path 'core','target',"$dir\core" | Out-Null
    if (!(Test-Path -LiteralPath $core)) {
        if (!(Test-Path -LiteralPath $archive)) {
            Invoke-WebRequest "https://github.com/SagerNet/sing-box/releases/download/v1.14.11/$coreName.zip" -UseBasicParsing -OutFile $archive
        }
        if ((Get-FileHash -LiteralPath $archive).Hash -ne $expectedZip) { throw 'SHA-256 mismatch (archive)' }
        Expand-Archive -LiteralPath $archive -DestinationPath 'target' -Force
        Copy-Item -LiteralPath "target\$coreName\sing-box.exe" -Destination 'core'
    }
    if ((Get-FileHash -LiteralPath $core).Hash -ne $expectedBinary) { throw 'SHA-256 mismatch (sing-box.exe)' }
    if (!$SkipBuild) {
        cargo build --release --locked --features standalone
        if ($LASTEXITCODE -ne 0) { throw 'Cargo build failed' }
    }
    $built = 'target\release\vip-vpn.exe'
    if ((Get-Item -LiteralPath $built).Length -lt 20MB) { throw 'Expected a standalone build. Run without -SkipBuild.' }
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
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $stream = [System.IO.File]::Open((Join-Path $root $zip), [System.IO.FileMode]::Create)
    try {
        $packageZip = [System.IO.Compression.ZipArchive]::new($stream,[System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($file in $files) {
                $rel = $file.Substring(5).Replace('\','/')
                [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($packageZip, (Join-Path $root $file),$rel,[System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
            }
        } finally { $packageZip.Dispose() }
    } finally { $stream.Dispose() }
    $hash = (Get-FileHash -LiteralPath $zip).Hash
    "$((Get-FileHash -LiteralPath $exe).Hash)  $(Split-Path -Leaf $exe)" | Set-Content -LiteralPath "$exe.sha256" -Encoding ascii
    "$hash  $(Split-Path -Leaf $zip)" | Set-Content -LiteralPath "$zip.sha256" -Encoding ascii
    Get-Item -LiteralPath $exe,$zip | Select-Object Name,Length
} finally {
    Pop-Location
}
