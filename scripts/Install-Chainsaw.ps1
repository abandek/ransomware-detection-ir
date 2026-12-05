<#
.SYNOPSIS
  Downloads the latest Chainsaw release (binary + Sigma mapping files) into .\tools\chainsaw.
.EXAMPLE
  .\scripts\Install-Chainsaw.ps1
#>
[CmdletBinding()]
param(
    [string]$Destination  # default set below: $PSScriptRoot is empty in param defaults under 'powershell -File' (PS 5.1)
)
$ErrorActionPreference = 'Stop'
if (-not $Destination) { $Destination = Join-Path $PSScriptRoot '..\tools\chainsaw' }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Destination = [IO.Path]::GetFullPath($Destination)
New-Item -ItemType Directory -Force -Path $Destination | Out-Null

Write-Host '[*] Looking up the latest Chainsaw release on GitHub...'
$release = Invoke-RestMethod 'https://api.github.com/repos/WithSecureLabs/chainsaw/releases/latest' `
    -Headers @{ 'User-Agent' = 'ransomware-detection-lab' }

# The "all_platforms+rules" bundle contains the mappings folder we need.
$asset = $release.assets | Where-Object { $_.name -like '*all_platforms*rules*.zip' } | Select-Object -First 1
if (-not $asset) {
    $asset = $release.assets | Where-Object { $_.name -like '*x86_64-pc-windows-msvc*.zip' } | Select-Object -First 1
}
if (-not $asset) { throw 'Could not find a Windows Chainsaw asset in the latest release.' }

$zip = Join-Path $env:TEMP $asset.name
Write-Host "[*] Downloading $($asset.name) ($($release.tag_name))..."
Invoke-WebRequest $asset.browser_download_url -OutFile $zip -UseBasicParsing

Write-Host "[*] Extracting to $Destination"
# Extract entry by entry instead of Expand-Archive: a few SigmaHQ regression-test files in the
# bundle exceed Windows' 260-char path limit, and Expand-Archive rolls back everything on one failure.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::OpenRead($zip)
$skipped = @()
try {
    foreach ($entry in $archive.Entries) {
        if (-not $entry.Name) { continue }   # directory entry
        $target = [IO.Path]::GetFullPath((Join-Path $Destination $entry.FullName))
        if (-not $target.StartsWith($Destination, [StringComparison]::OrdinalIgnoreCase)) { continue }  # zip-slip guard
        try {
            New-Item -ItemType Directory -Force -Path (Split-Path $target) | Out-Null
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $true)
        } catch { $skipped += $entry.FullName }
    }
} finally { $archive.Dispose() }
Remove-Item $zip -Force
if ($skipped) {
    Write-Warning "$($skipped.Count) file(s) could not be extracted (usually paths over 260 chars; not needed by this project):"
    $skipped | ForEach-Object { Write-Warning "  $_" }
}

$exe = Get-ChildItem $Destination -Recurse -File |
    Where-Object { $_.Name -like 'chainsaw*windows*.exe' -or $_.Name -eq 'chainsaw.exe' } |
    Select-Object -First 1
$mapping = Get-ChildItem $Destination -Recurse -Filter 'sigma-event-logs-all.yml' | Select-Object -First 1

if (-not $exe)     { throw 'chainsaw.exe not found after extraction.' }
if (-not $mapping) { throw 'sigma-event-logs-all.yml mapping not found after extraction.' }

Write-Host "[+] Chainsaw : $($exe.FullName)" -ForegroundColor Green
Write-Host "[+] Mapping  : $($mapping.FullName)" -ForegroundColor Green
& $exe.FullName --version
