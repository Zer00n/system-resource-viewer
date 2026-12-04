# Runs the published single-file exe alone in an empty folder, the way a user gets it from a release:
# a short collection, then app mode serving the page, the version and the embedded Sysmon config.
# Needs an elevated shell (GitHub's Windows runners are).
param(
    [Parameter(Mandatory)] [string] $Exe,
    [string] $Version,
    [int] $Port = 5301
)
$ErrorActionPreference = 'Stop'

$solo = Join-Path ([IO.Path]::GetTempPath()) ("srv-solo-" + [Guid]::NewGuid().ToString("N"))
New-Item $solo -ItemType Directory | Out-Null
$copy = Join-Path $solo "srv.exe"
Copy-Item $Exe $copy
Write-Host ("exe: {0:N1} MB, folder: {1}" -f ((Get-Item $copy).Length / 1MB), $solo)
$db = Join-Path $solo "data"

$jsonl = Join-Path $solo "solo.jsonl"
$p = Start-Process $copy -ArgumentList "collect","--interval","5","--duration","20","--jsonl",$jsonl,"--data-dir",$db -NoNewWindow -PassThru -Wait
if ($p.ExitCode -ne 0) { throw "single-file collect exited with $($p.ExitCode)" }
$windows = @(Get-Content $jsonl | ForEach-Object { $_ | ConvertFrom-Json })
Write-Host "windows: $($windows.Count), rundown names: $($windows[0].lastRundownNames), cpu: $($windows[-1].cpuPercent)"
if ($windows.Count -lt 2) { throw "single-file exe wrote fewer than 2 windows" }
if ($windows[0].lastRundownNames -le 0) { throw "single-file exe: rundown reported no file names" }
if ($null -eq $windows[-1].cpuPercent) { throw "single-file exe: no CPU sample" }

$app = Start-Process $copy -ArgumentList "--no-browser","--data-dir",$db,"--port",$Port -NoNewWindow -PassThru
try {
    $token = $null
    for ($i = 0; $i -lt 40 -and -not $token; $i++) {
        Start-Sleep -Milliseconds 500
        $file = Join-Path $db "web-token.txt"
        if (Test-Path $file) { $token = (Get-Content $file -Raw).Trim() }
    }
    if (-not $token) { throw "web-token.txt was not written" }
    $h = @{ "X-Srv-Token" = $token }
    $base = "http://127.0.0.1:$Port"
    $info = $null
    for ($i = 0; $i -lt 40 -and -not $info; $i++) {
        try { $info = Invoke-RestMethod "$base/api/info" -Headers $h } catch { Start-Sleep -Milliseconds 500 }
    }
    if (-not $info) { throw "app mode did not answer" }
    Write-Host "version: $($info.version)"
    if ($Version -and -not $info.version.StartsWith($Version)) { throw "expected version $Version, got $($info.version)" }
    $page = Invoke-WebRequest "$base/" -Headers $h
    if ($page.Content -notmatch "echarts") { throw "embedded index.html not served" }
    foreach ($f in "app.js", "programs.js", "export.js", "lib/echarts-5.6.0.min.js") {
        $r = Invoke-WebRequest "$base/$f" -Headers $h -SkipHttpErrorCheck
        if ($r.StatusCode -ne 200) { throw "$f not served: $($r.StatusCode)" }
    }
    $cfg = Invoke-WebRequest "$base/api/sysmon/recommended" -Headers $h
    if ($cfg.Content -notmatch "<Sysmon") { throw "embedded Sysmon config not served" }
    $health = Invoke-RestMethod "$base/api/health" -Headers $h
    Write-Host ("own memory: {0:N0} MB" -f ($health.self.privateBytes / 1MB))
    Write-Host "single-file exe OK"
} finally {
    Stop-Process -Id $app.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    Remove-Item $solo -Recurse -Force -ErrorAction SilentlyContinue
}
