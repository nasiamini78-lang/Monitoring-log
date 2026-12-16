@echo off
setlocal
title Didban client check
cd /d "%~dp0"
net session >nul 2>&1
if errorlevel 1 (
  echo Requesting administrator rights...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -Command "$t=[IO.File]::ReadAllText('%~f0'); $i=$t.IndexOf('#PS'+'-START'); Invoke-Expression $t.Substring($i)"
echo.
pause
exit /b
#PS-START
$ErrorActionPreference = 'Continue'
$script:ok = 0; $script:warn = 0; $script:bad = 0
$report = New-Object System.Collections.ArrayList
function Say([string]$lvl, [string]$msg) {
    $color = @{ OK = 'Green'; WARN = 'Yellow'; FAIL = 'Red'; INFO = 'Gray' }[$lvl]
    Write-Host ('[{0,-4}] {1}' -f $lvl, $msg) -ForegroundColor $color
    [void]$report.Add(('[{0}] {1}' -f $lvl, $msg))
    if ($lvl -eq 'OK') { $script:ok++ } elseif ($lvl -eq 'WARN') { $script:warn++ } elseif ($lvl -eq 'FAIL') { $script:bad++ }
}
function Finish {
    Write-Host ''
    if ($script:bad -gt 0) { $verdict = 'RESULT: PROBLEMS FOUND - this computer is NOT reliably sending logs'; $c = 'Red' }
    elseif ($script:warn -gt 0) { $verdict = 'RESULT: WORKING, with warnings - read the WARN lines'; $c = 'Yellow' }
    else { $verdict = 'RESULT: ALL OK - this computer is sending logs to Didban'; $c = 'Green' }
    Write-Host $verdict -ForegroundColor $c
    [void]$report.Add($verdict)
    try {
        $file = Join-Path ([Environment]::GetFolderPath('Desktop')) ("Didban-Check-{0}.txt" -f $env:COMPUTERNAME)
        $report | Set-Content -LiteralPath $file -Encoding UTF8
        Write-Host "Report saved: $file" -ForegroundColor Cyan
    } catch {}
    exit
}
Write-Host ("Didban client check  |  {0}  |  {1}" -f $env:COMPUTERNAME, (Get-Date)) -ForegroundColor Cyan
Write-Host ''
$root = Join-Path $env:ProgramFiles 'DidbanSender'
$cfgFile = Join-Path $root 'sender.json'
$scriptFile = Join-Path $root 'Install-DidbanSender.ps1'
$errFile = Join-Path $root 'last-error.txt'

# 1) installation
if (-not (Test-Path -LiteralPath $cfgFile)) {
    Say FAIL 'Didban sender is NOT installed here. Install it from the enrollment ZIP (Install-This-Computer.cmd).'
    Finish
}
Say OK 'Sender is installed'
try { $cfg = Get-Content -LiteralPath $cfgFile -Raw | ConvertFrom-Json } catch { Say FAIL 'sender.json is unreadable'; Finish }
$server = [string]$cfg.server
Say INFO "Server: $server"
$sourceText = ''
if (Test-Path -LiteralPath $scriptFile) { $sourceText = Get-Content -LiteralPath $scriptFile -Raw }
$isNew = $sourceText -match 'SecurityUsb'
if ($isNew) { Say OK 'Sender version: new (separate USB queue, fast)' }
else { Say WARN 'Sender version: OLD (single slow queue, logs can be delayed ~1 hour). Run Update-Sender.ps1' }

# 2) scheduled task
$task = Get-ScheduledTask -TaskName 'Didban-Sender' -ErrorAction SilentlyContinue
if (-not $task) {
    Say FAIL 'Scheduled task Didban-Sender is missing (logs are never sent automatically)'
} else {
    if ($task.State -eq 'Disabled') { Say FAIL 'Scheduled task is DISABLED' } else { Say OK ('Scheduled task state: {0}' -f $task.State) }
    $info = Get-ScheduledTaskInfo -TaskName 'Didban-Sender'
    if ($info.LastRunTime -gt [datetime]'2000-01-01') {
        $age = ((Get-Date) - $info.LastRunTime).TotalMinutes
        if ($age -le 3) { Say OK ('Task last ran {0:N1} minutes ago' -f $age) }
        else { Say FAIL ('Task last ran {0:N0} minutes ago - automatic runs are NOT happening' -f $age) }
    } else { Say FAIL 'Task has never run automatically' }
    $res = $info.LastTaskResult
    if ($res -eq 0 -or $res -eq 267009) { Say OK ('Last task result: {0} (success)' -f $res) }
    elseif ($res -eq 2147946720) { Say WARN 'Last result 0x800710E0: the previous run was still busy when the next minute came (large backlog). Normal while a backlog drains.' }
    else { Say FAIL ('Last task result: {0} (0 means success)' -f $res) }
    $taskArgs = [string]$task.Actions[0].Arguments
    if ($taskArgs -match 'ExecutionPolicy\s+Bypass') { Say OK 'Task runs with ExecutionPolicy Bypass' }
    else { Say WARN 'Task has no ExecutionPolicy Bypass - may be blocked by policy. Run Update-Sender.ps1' }
    $repeating = @($task.Triggers | Where-Object { $_.Repetition -and $_.Repetition.Interval })
    if ($repeating.Count) { Say OK 'Task repeats every minute' } else { Say WARN 'Task has no repeating trigger' }
}

# 3) network and clock
$uri = $null
try { $uri = [uri]$server } catch {}
if ($uri) {
    try {
        $tcp = New-Object Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect($uri.Host, $uri.Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne(4000) -and $tcp.Connected) { Say OK ('Server {0}:{1} is reachable' -f $uri.Host, $uri.Port) }
        else { Say FAIL ('Cannot reach {0}:{1} (firewall / network / wrong server name)' -f $uri.Host, $uri.Port) }
        $tcp.Close()
    } catch { Say FAIL ('Network test failed: ' + $_.Exception.Message) }
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
        $resp = $null
        try { $resp = ([Net.HttpWebRequest]::Create($server)).GetResponse() }
        catch [Net.WebException] { $resp = $_.Exception.Response }
        if ($resp -and $resp.Headers['Date']) {
            $serverTime = [datetime]::Parse($resp.Headers['Date']).ToUniversalTime()
            $skew = [math]::Abs(((Get-Date).ToUniversalTime() - $serverTime).TotalSeconds)
            if ($skew -le 120) { Say OK ('Clock difference with server: {0:N0} s' -f $skew) }
            else { Say FAIL ('Clock differs from server by {0:N0} s - logs are rejected. Fix the date/time.' -f $skew) }
            $resp.Close()
        }
    } catch { Say INFO ('Clock check skipped: ' + $_.Exception.Message) }
}

# 4) Windows audit policy that produces the logs
function Test-Audit([string]$guid, [string]$name, [bool]$required) {
    $text = (& auditpol.exe /get /subcategory:$guid /r 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { Say INFO "Audit '$name': could not read"; return }
    if ($text -match 'No Auditing') {
        if ($required) { Say FAIL "Audit '$name' is OFF" } else { Say WARN "Audit '$name' is off (optional feature)" }
    } elseif ($text -match 'Success') { Say OK "Audit '$name' is on" }
    else { Say INFO "Audit '$name': $($text.Trim().Split("`n")[-1])" }
}
Test-Audit '{0CCE9215-69AE-11D9-BED3-505054503030}' 'Logon' $true
Test-Audit '{0CCE9248-69AE-11D9-BED3-505054503030}' 'Plug and Play (USB 6416)' $true
Test-Audit '{0CCE9245-69AE-11D9-BED3-505054503030}' 'Removable Storage (file names on flash)' $false
Test-Audit '{0CCE921D-69AE-11D9-BED3-505054503030}' 'File System' $false
Test-Audit '{0CCE9224-69AE-11D9-BED3-505054503030}' 'File Share' $false
Test-Audit '{0CCE922B-69AE-11D9-BED3-505054503030}' 'Process Creation' $false
try {
    $sec = Get-WinEvent -ListLog Security
    $mb = [math]::Round($sec.MaximumSizeInBytes / 1MB)
    if ($mb -ge 200) { Say OK "Security log size: $mb MB" } else { Say WARN "Security log is only $mb MB - old events may be overwritten. Run Enable-ExtraLogging.ps1" }
} catch {}

function Count-Events($filter) { try { return @(Get-WinEvent -FilterHashtable $filter -MaxEvents 5 -ErrorAction Stop).Count } catch { return 0 } }
if ((Count-Events @{ LogName = 'Security'; Id = 6416; StartTime = (Get-Date).AddDays(-7) }) -gt 0) { Say OK 'Windows has recorded USB device events (6416) in the last 7 days' }
else { Say WARN 'No USB device events (6416) in the last 7 days - normal only if no flash drive was used' }

# 5) real send test
function Invoke-SendTest {
    if (-not (Test-Path -LiteralPath $scriptFile)) { return $false }
    Remove-Item -LiteralPath $errFile -ErrorAction SilentlyContinue
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $scriptFile + '"'), '-Run') -Wait -PassThru -WindowStyle Hidden
    return ($p.ExitCode -eq 0 -and -not (Test-Path -LiteralPath $errFile))
}
Write-Host ''
Write-Host 'Running a real send test (up to a minute)...' -ForegroundColor Cyan
if (Invoke-SendTest) { Say OK 'Send test succeeded: the server accepted this computer' }
else {
    Say FAIL 'Send test FAILED - the server did not accept this computer'
    if (Test-Path -LiteralPath $errFile) { Get-Content -LiteralPath $errFile -TotalCount 8 | ForEach-Object { Say INFO ('  ' + $_) } }
}

# 6) delivery lag
function Get-Lag {
    $lines = @(& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptFile -Run -Diagnose 2>&1 | ForEach-Object { [string]$_ })
    return $lines
}
if ($isNew) {
    Write-Host 'Checking delivery lag...' -ForegroundColor Cyan
    foreach ($line in (Get-Lag)) {
        if ($line -match '^\s{4}\S') { Say INFO ('   ' + $line.Trim()); continue }
        if ($line -match '^(\S+)\s+pending=\s*(\d+)\s+oldest=(.*)$') {
            $name = $Matches[1]; $count = [int]$Matches[2]; $oldest = $Matches[3].Trim()
            if ($count -eq 0) { Say OK ("{0}: nothing waiting" -f $name) }
            else {
                $minutes = 0
                try { $minutes = ((Get-Date) - [datetime]::ParseExact($oldest, 'yyyy-MM-dd HH:mm:ss', $null)).TotalMinutes } catch {}
                if ($minutes -gt 10) { Say WARN ("{0}: {1}+ events waiting, oldest {2:N0} min ago (delay)" -f $name, $count, $minutes) }
                else { Say OK ("{0}: {1} events waiting (normal, sent next minute)" -f $name, $count) }
            }
        }
    }
} else { Say INFO 'Lag check needs the new sender (run Update-Sender.ps1)' }

# 8) share sync task and file-operation self-test
Write-Host ''
Write-Host 'Checking shared folders and file auditing...' -ForegroundColor Cyan
$syncTask = Get-ScheduledTask -TaskName 'Didban-ShareSync' -ErrorAction SilentlyContinue
if ($syncTask) { Say OK 'Share auto-discovery task exists (new shared folders are detected every 5 minutes)' }
else { Say WARN 'Share auto-discovery task is missing - new shared folders will NOT be detected. Run Update-Sender.ps1 / Fix-Didban.cmd' }
$syncLog = Join-Path $root 'share-sync.log'
if (Test-Path -LiteralPath $syncLog) {
    $last = @(Get-Content -LiteralPath $syncLog -Tail 3)
    foreach ($l in $last) { if ($l -match 'ERROR') { Say WARN ('Share sync: ' + $l) } else { Say INFO ('Share sync: ' + $l) } }
}
$testShare = $null
try {
    $testShare = Get-SmbShare -ErrorAction Stop | Where-Object {
        -not $_.Special -and $_.Path -and (Test-Path -LiteralPath $_.Path -PathType Container) -and
        $_.Path.TrimEnd('\') -ne [IO.Path]::GetPathRoot($_.Path).TrimEnd('\') -and
        -not $_.Path.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase) -and
        -not $_.Path.StartsWith($env:ProgramFiles, [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
} catch {}
if (-not $testShare) { Say INFO 'File self-test skipped: this computer has no regular shared folder' }
else {
    $name = 'Didban-Test-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $folder = $testShare.Path
    $start = (Get-Date).AddSeconds(-2)
    $f1 = Join-Path $folder ($name + '.txt')
    $f2 = Join-Path $folder ($name + '-renamed.txt')
    $copyOut = Join-Path $env:TEMP ($name + '-copy.txt')
    try {
        Set-Content -LiteralPath $f1 -Value 'didban self-test'
        $null = Get-Content -LiteralPath $f1
        Copy-Item -LiteralPath $f1 -Destination $copyOut
        Rename-Item -LiteralPath $f1 -NewName ($name + '-renamed.txt')
        Remove-Item -LiteralPath $f2 -Force
        Say INFO ('Test file created, read, copied, renamed and deleted in share "{0}" ({1}): {2}' -f $testShare.Name, $folder, $name)
    } catch { Say WARN ('File self-test could not run: ' + $_.Exception.Message) }
    Remove-Item -LiteralPath $copyOut -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 4
    $seen = @{ write = $false; read = $false; delete = $false; removed = $false }
    $handles = @()
    try {
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4663, 4660; StartTime = $start } -ErrorAction Stop)) {
            $data = ([xml]$e.ToXml()).Event.EventData.Data
            $object = ($data | Where-Object { $_.Name -eq 'ObjectName' } | Select-Object -First 1).'#text'
            $handle = ($data | Where-Object { $_.Name -eq 'HandleId' } | Select-Object -First 1).'#text'
            if ($e.Id -eq 4663 -and $object -and $object.Contains($name)) {
                $mask = [Convert]::ToInt32((($data | Where-Object { $_.Name -eq 'AccessMask' } | Select-Object -First 1).'#text'), 16)
                if ($mask -band 6) { $seen.write = $true }
                if ($mask -band 1) { $seen.read = $true }
                if ($mask -band 0x10000) { $seen.delete = $true; $handles += $handle }
            } elseif ($e.Id -eq 4660 -and $handles -contains $handle) { $seen.removed = $true }
        }
    } catch {}
    if ($seen.write) { Say OK 'Creating/writing a file in the shared folder IS logged' } else { Say FAIL 'Creating/writing a file in the shared folder was NOT logged (audit rule missing on this folder - wait 5 minutes or run Fix-Didban.cmd)' }
    if ($seen.read) { Say OK 'Reading / copying a file out of the shared folder IS logged' } else { Say WARN 'Reading / copying files is NOT logged (read auditing is off or not applied yet). Set auditReads=true in sender.json and run Update-Sender.ps1' }
    if ($seen.delete -and $seen.removed) { Say OK 'Deleting a file IS logged (access + confirmed deletion)' }
    elseif ($seen.delete) { Say WARN 'Delete access was logged but the final deletion record (4660) was not seen' }
    else { Say FAIL 'Deleting a file was NOT logged' }
    Say INFO ('In the web panel open the trace tab and search: ' + $name)
}

# 7) optional live USB test
Write-Host ''
$start = Get-Date
$null = Read-Host 'OPTIONAL USB test: plug in a flash drive now, then press Enter (or press Enter to skip)'
Start-Sleep -Seconds 4
if ((Count-Events @{ LogName = 'Security'; Id = 6416; StartTime = $start }) -gt 0) {
    Say OK 'Windows logged the flash drive (event 6416)'
    if (Invoke-SendTest) {
        $left = 0
        if ($isNew) { foreach ($line in (Get-Lag)) { if ($line -match '^SecurityUsb\s+pending=\s*(\d+)') { $left = [int]$Matches[1] } } }
        if ($left -eq 0) { Say OK 'The USB event was delivered to the server - check the USB tab in the web panel now' }
        else { Say WARN "$left USB events are still waiting to be sent" }
    } else { Say FAIL 'Could not deliver the USB event to the server' }
} else { Say INFO 'USB test skipped (no new USB event seen)' }
Finish
