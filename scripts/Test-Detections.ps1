<#
.SYNOPSIS
  End-to-end test: run the simulation, hunt the Sysmon log with Chainsaw, and score every
  test case (true positive / false negative / false positive).

.EXAMPLE
  .\scripts\Test-Detections.ps1                 # simulate + hunt + score
  .\scripts\Test-Detections.ps1 -SkipSimulation # re-score the last simulation run
#>
[CmdletBinding()]
param(
    [switch]$SkipSimulation,
    [switch]$Destructive,
    [string]$ManifestPath  # default set below: $PSScriptRoot is empty in param defaults under 'powershell -File' (PS 5.1)
)
$ErrorActionPreference = 'Stop'
if (-not $ManifestPath) { $ManifestPath = Join-Path $PSScriptRoot '..\output\simulation_manifest.json' }

if (-not $SkipSimulation) {
    & (Join-Path $PSScriptRoot 'Invoke-RansomwareSimulation.ps1') -Destructive:$Destructive -ManifestPath $ManifestPath
    Write-Host '[*] Waiting for Sysmon to flush events...'
    Start-Sleep -Seconds 5
}
if (-not (Test-Path $ManifestPath)) { throw "No manifest at $ManifestPath. Run without -SkipSimulation." }

$manifest = Get-Content $ManifestPath -Raw | ConvertFrom-Json
$since = ([datetime]$manifest.Started).AddSeconds(-5)

Write-Host "[*] Hunting events since $since"
$raw = & (Join-Path $PSScriptRoot 'Invoke-Hunt.ps1') -Since $since -Json | Out-String
$hits = @()
if ($raw.Trim()) { $hits = @($raw | ConvertFrom-Json | ForEach-Object { $_ }) }
Write-Host "[*] Chainsaw returned $($hits.Count) detection(s)"

# Flatten each hit to searchable text so we can tie it back to a test case.
$hitText = foreach ($h in $hits) {
    [pscustomobject]@{ Rule = $h.name; Text = ($h | ConvertTo-Json -Depth 20 -Compress) }
}

$results = foreach ($c in $manifest.Cases) {
    $related = @($hitText | Where-Object { $_.Text -like "*$($c.Match)*" })
    $rules   = ($related.Rule | Sort-Object -Unique) -join '; '
    $verdict =
        if ($c.Skipped)                                   { 'SKIPPED' }
        elseif ($c.Expected -and ($related.Rule -contains $c.Expected)) { 'TRUE POSITIVE' }
        elseif ($c.Expected)                              { 'FALSE NEGATIVE' }
        elseif ($related.Count -gt 0)                     { 'FALSE POSITIVE' }
        else                                              { 'TRUE NEGATIVE' }
    [pscustomobject]@{
        Id = $c.Id; Technique = $c.Technique; Command = "$($c.Exe) $($c.Args)"
        Expected = $(if ($c.Expected) { $c.Expected } else { '(no alert)' })
        Fired = $(if ($rules) { $rules } else { '-' }); Verdict = $verdict
    }
}

$results | Format-Table Id, Technique, Verdict, Command, Fired -AutoSize -Wrap

$attacks = @($results | Where-Object { $_.Expected -ne '(no alert)' -and $_.Verdict -ne 'SKIPPED' })
$benign  = @($results | Where-Object { $_.Expected -eq '(no alert)' -and $_.Verdict -ne 'SKIPPED' })
$tp = @($attacks | Where-Object Verdict -eq 'TRUE POSITIVE').Count
$fp = @($benign  | Where-Object Verdict -eq 'FALSE POSITIVE').Count

$out = Join-Path (Split-Path $ManifestPath) ("test_results_{0:yyyyMMdd_HHmmss}.csv" -f (Get-Date))
$results | Export-Csv $out -NoTypeInformation

Write-Host ''
Write-Host ("Detection rate : {0}/{1} attack commands detected" -f $tp, $attacks.Count)
Write-Host ("False positives: {0}/{1} benign commands alerted" -f $fp, $benign.Count)
Write-Host "Results saved  : $out"

if ($tp -eq $attacks.Count -and $fp -eq 0) {
    Write-Host 'PASS' -ForegroundColor Green; exit 0
} else {
    Write-Host 'FAIL' -ForegroundColor Red; exit 1
}
