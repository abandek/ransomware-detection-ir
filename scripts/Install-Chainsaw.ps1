<#
.SYNOPSIS
  Downloads the latest Chainsaw release (binary + Sigma mapping files) into .\tools\chainsaw.
.EXAMPLE
  .\scripts\Install-Chainsaw.ps1
#>
[CmdletBinding()]
param(
    [string]$Destination = (Join-Path $PSScriptRoot '..\tools\chainsaw')
)
$ErrorActionPreference = 'Stop'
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
Expand-Archive -Path $zip -DestinationPath $Destination -Force
Remove-Item $zip -Force

$exe = Get-ChildItem $Destination -Recurse -File |
    Where-Object { $_.Name -like 'chainsaw*windows*.exe' -or $_.Name -eq 'chainsaw.exe' } |
    Select-Object -First 1
$mapping = Get-ChildItem $Destination -Recurse -Filter 'sigma-event-logs-all.yml' | Select-Object -First 1

if (-not $exe)     { throw 'chainsaw.exe not found after extraction.' }
if (-not $mapping) { throw 'sigma-event-logs-all.yml mapping not found after extraction.' }

Write-Host "[+] Chainsaw : $($exe.FullName)" -ForegroundColor Green
Write-Host "[+] Mapping  : $($mapping.FullName)" -ForegroundColor Green
& $exe.FullName --version
