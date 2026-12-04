<#
.SYNOPSIS
  Compares the persistence points this program found with Sysinternals autorunsc (M3-5, task book §5.3).

.DESCRIPTION
  Development and CI only: autorunsc is downloaded here and never shipped (its licence limits
  redistribution). Reads /api/inventory/persistence from a running page, runs autorunsc for all
  entry types, and lists the autorunsc entries with no matching item, per category. An entry
  matches when its image path is one of our targets or paths, or when its name is the name or the
  last part of the key of one of our items.

  Exits 1 when a P0 category (logon, services, drivers, scheduled tasks, Winlogon, image hijacks, boot execute)
  has entries we miss, unless -ReportOnly.
#>
param(
  [Parameter(Mandatory)] [string] $Base,
  [Parameter(Mandatory)] [string] $Token,
  [string] $OutDir = $env:RUNNER_TEMP,
  [switch] $ReportOnly
)

$ErrorActionPreference = "Stop"
$h = @{ "X-Srv-Token" = $Token }
$work = Join-Path $OutDir "autoruns"
New-Item -ItemType Directory -Path $work -Force | Out-Null

$zip = Join-Path $work "Autoruns.zip"
if (-not (Test-Path (Join-Path $work "autorunsc64.exe"))) {
  Invoke-WebRequest "https://download.sysinternals.com/files/Autoruns.zip" -OutFile $zip -UseBasicParsing -TimeoutSec 120
  Expand-Archive $zip -DestinationPath $work -Force
}
$exe = Join-Path $work "autorunsc64.exe"

# Tab-separated, all entry types, all users, no banner; the output is UTF-16 when redirected to a file.
$raw = Join-Path $work "autoruns.tsv"
$p = Start-Process $exe -ArgumentList "-accepteula", "-nobanner", "-a", "*", "-ct", "*" -NoNewWindow -Wait -PassThru -RedirectStandardOutput $raw
if ($p.ExitCode -ne 0) { Write-Host "autorunsc exited with $($p.ExitCode)" }
$bytes = [IO.File]::ReadAllBytes($raw)
$text = if ($bytes.Length -gt 1 -and (($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) -or $bytes[1] -eq 0)) { [Text.Encoding]::Unicode.GetString($bytes) } else { [Text.Encoding]::UTF8.GetString($bytes) }
# Skip anything before the header line (blank lines, a banner).
$lines = $text.TrimStart([char]0xFEFF) -split "`r?`n"
$start = [Array]::FindIndex($lines, [Predicate[string]] { param($l) $l -match "Entry Location" })
if ($start -lt 0) {
  Write-Host "no header in autorunsc output; first lines:"; $lines | Select-Object -First 5 | ForEach-Object { Write-Host "  $_" }
  exit 2
}
$rows = @($lines[$start..($lines.Count - 1)] | Where-Object { $_.Trim().Length -gt 0 } | ConvertFrom-Csv -Delimiter "`t")
Write-Host "autorunsc: $($rows.Count) entries; columns: $($rows[0].PSObject.Properties.Name -join ', ')"
if (-not ($rows[0].PSObject.Properties.Name -contains "Category")) { Write-Host "no Category column"; exit 2 }

$ours = @(Invoke-RestMethod "$Base/api/inventory/persistence" -Headers $h | ForEach-Object { $_ })
$paths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($i in $ours) {
  foreach ($v in $i.target, $i.path) { if ($v) { [void]$paths.Add([Environment]::ExpandEnvironmentVariables($v.Trim('"'))) } }
  if ($i.name) { [void]$names.Add($i.name) }
  if ($i.key) { [void]$names.Add(($i.key -split '\\')[-1]) }
}
Write-Host "ours: $($ours.Count) items, $($paths.Count) paths"

$p0 = @("Logon", "Services", "Drivers", "Scheduled Tasks", "Winlogon", "Image Hijacks", "Boot Execute")
$missing = @()
$byCategory = @{}
foreach ($r in $rows) {
  $category = $r.Category
  if (-not $category -or -not $r.Entry) { continue }
  $image = "$($r.'Image Path')".Trim()
  $entry = "$($r.Entry)".Trim()
  $hit = ($image -and ($paths.Contains($image) -or ($paths | Where-Object { $_ -like "*$image*" } | Select-Object -First 1))) `
    -or $names.Contains($entry) -or $names.Contains(($entry -split '\\')[-1])
  if (-not $byCategory.ContainsKey($category)) { $byCategory[$category] = @{ total = 0; missing = 0 } }
  $byCategory[$category].total++
  if (-not $hit) {
    $byCategory[$category].missing++
    $missing += [pscustomobject]@{ Category = $category; Location = $r.'Entry Location'; Entry = $entry; Image = $image; Enabled = $r.Enabled }
  }
}

$lines = @("## autorunsc 对照", "", "| 类别 | autorunsc 条目 | 本程序没有 |", "| --- | ---: | ---: |")
foreach ($c in $byCategory.Keys | Sort-Object) { $lines += "| $c$(if ($p0 -contains $c) { ' (P0)' }) | $($byCategory[$c].total) | $($byCategory[$c].missing) |" }
$lines += "", "### 遗漏（最多 200 条）", "", "| 类别 | 位置 | 条目 | 程序 |", "| --- | --- | --- | --- |"
foreach ($m in $missing | Sort-Object Category, Location | Select-Object -First 200) { $lines += "| $($m.Category) | $($m.Location) | $($m.Entry) | $($m.Image) |" }
$report = Join-Path $OutDir "autoruns-compare.md"
$lines | Set-Content $report -Encoding utf8
$missing | Export-Csv (Join-Path $OutDir "autoruns-missing.csv") -NoTypeInformation -Encoding utf8
if ($env:GITHUB_STEP_SUMMARY) { $lines | Add-Content $env:GITHUB_STEP_SUMMARY -Encoding utf8 }
$lines | Select-Object -First 30 | ForEach-Object { Write-Host $_ }

$p0Missing = @($missing | Where-Object { $p0 -contains $_.Category })
Write-Host "P0 entries autorunsc has and we do not: $($p0Missing.Count)"
foreach ($m in $p0Missing | Select-Object -First 50) { Write-Host "  [$($m.Category)] $($m.Location) | $($m.Entry) | $($m.Image)" }
if ($p0Missing.Count -gt 0 -and -not $ReportOnly) { exit 1 }
