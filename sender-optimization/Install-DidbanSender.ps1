#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(DefaultParameterSetName='Install')]
param(
    [Parameter(Mandatory,ParameterSetName='Install')] [string]$Server,
    [Parameter(Mandatory,ParameterSetName='Install')] [ValidatePattern('^[a-fA-F0-9]{64}$')] [string]$CertificatePin,
    [Parameter(Mandatory,ParameterSetName='Install')] [ValidatePattern('^[A-Za-z0-9_-]{43}$')] [string]$EnrollmentCode,
    [Parameter(Mandatory,ParameterSetName='Run')] [switch]$Run,
    [Parameter(Mandatory,ParameterSetName='Sync')] [switch]$SyncShares,
    [Parameter(ParameterSetName='Run')] [switch]$Diagnose,
    [Parameter(ParameterSetName='Install')] [switch]$DiscoverShares
)
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles 'DidbanSender'
$configFile = Join-Path $root 'sender.json'
$cursorFile = Join-Path $root 'cursor.json'
$errorFile = Join-Path $root 'last-error.txt'
$taskName = 'Didban-Sender'
if (-not ('DidbanProbeCertificate' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Net.Security;
using System.Linq;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

public static class DidbanProbeCertificate {
    private static byte[] Der(byte tag, byte[] value) {
        var length = value.Length;
        byte[] prefix = length < 128 ? new byte[] {(byte)length} :
            length < 256 ? new byte[] {0x81, (byte)length} :
            new byte[] {0x82, (byte)(length >> 8), (byte)length};
        return new[] {tag}.Concat(prefix).Concat(value).ToArray();
    }
    public static string Fetch(string host, int port, string pin) {
        using (var tcp = new TcpClient()) {
            var pending = tcp.BeginConnect(host, port, null, null);
            using (var ready = pending.AsyncWaitHandle) {
                if (!ready.WaitOne(12000)) throw new TimeoutException("TCP connection timed out.");
                tcp.EndConnect(pending);
            }
            using (var tls = new SslStream(tcp.GetStream(), false, (source, certificate, chain, errors) => {
                if (certificate == null || (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != 0)
                    return false;
                using (var leaf = new X509Certificate2(certificate))
                using (var sha = SHA256.Create()) {
                    var now = DateTime.UtcNow;
                    return now >= leaf.NotBefore.ToUniversalTime() && now <= leaf.NotAfter.ToUniversalTime() &&
                        String.Equals(BitConverter.ToString(sha.ComputeHash(leaf.RawData)).Replace("-", ""),
                                      pin, StringComparison.OrdinalIgnoreCase);
                }
            })) {
                tls.ReadTimeout = 15000;
                tls.WriteTimeout = 15000;
                tls.AuthenticateAsClient(host, null, SslProtocols.Tls12, false);
                using (var leaf = new X509Certificate2(tls.RemoteCertificate))
                using (var sha = SHA256.Create()) {
                    if (leaf.PublicKey.Oid.Value != "1.2.840.113549.1.1.1")
                        throw new NotSupportedException("Didban probe requires an RSA certificate.");
                    byte[] rsaAlgorithm = {0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00};
                    var bits = Der(3, new byte[] {0}.Concat(leaf.GetPublicKey()).ToArray());
                    var spki = Der(48, rsaAlgorithm.Concat(bits).ToArray());
                    return "sha256//" + Convert.ToBase64String(sha.ComputeHash(spki));
                }
            }
        }
    }
}
"@
}
function ConvertTo-CurlConfigValue([string]$Value) {
    return '"' + $Value.Replace('\', '\\').Replace('"', '\"').Replace("`r", '\r').Replace("`n", '\n').Replace("`t", '\t') + '"'
}

function Invoke-DidbanPost([string]$Address, [string]$CertificatePin, [string]$Secret, [string]$Json) {
    $uri = [uri]$Address
    if ($uri.Scheme -ne 'https' -or $Secret -notmatch '^[A-Za-z0-9_-]{43}$') {
        throw 'Invalid Didban HTTPS address or sender credential.'
    }
    $identity = $uri.GetLeftPart([UriPartial]::Authority) + '|' + $CertificatePin
    if ($script:didbanPeerIdentity -ne $identity) {
        $script:didbanPeerKey = [DidbanProbeCertificate]::Fetch($uri.DnsSafeHost, $uri.Port, $CertificatePin)
        $script:didbanPeerIdentity = $identity
    }
    $config = @(
        ('url = ' + (ConvertTo-CurlConfigValue $uri.AbsoluteUri))
        ('pinnedpubkey = ' + (ConvertTo-CurlConfigValue $script:didbanPeerKey))
        ('header = ' + (ConvertTo-CurlConfigValue ('Authorization: Bearer ' + $Secret)))
        'header = "Content-Type: application/json; charset=utf-8"'
        ('data-binary = ' + (ConvertTo-CurlConfigValue $Json))
    ) -join "`n"

    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = Join-Path $env:SystemRoot 'System32\curl.exe'
    $start.Arguments = '-q --silent --show-error --noproxy "*" --insecure --http1.0 --tlsv1.2 --tls-max 1.2 --max-time 25 --write-out "\n%{http_code}" --config -'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    $process = [Diagnostics.Process]::Start($start)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        $bytes = [Text.Encoding]::UTF8.GetBytes($config + "`n")
        $inputStream = $process.StandardInput.BaseStream
        $inputStream.Write($bytes, 0, $bytes.Length)
        $inputStream.Close()
        if (-not $process.WaitForExit(30000)) {
            $process.Kill()
            throw 'Didban curl timed out.'
        }
        if ($process.ExitCode -ne 0) {
            throw ('Didban curl failed (' + $process.ExitCode + '): ' + $errors.Result.Trim())
        }
        $reply = $output.Result
        $separator = $reply.LastIndexOf([char]10)
        if ($separator -lt 0) { throw 'Didban curl returned no HTTP status.' }
        $status = $reply.Substring($separator + 1)
        if ($status -ne '200') { throw ('Didban server returned HTTP ' + $status + '.') }
        return $reply.Substring(0, $separator)
    } finally {
        $process.Dispose()
    }
}

if ($SyncShares) {
    # هر ۵ دقیقه: شیرفولدرهای تازه را پیدا کن، قانون ممیزی را روی آن‌ها بگذار و فهرست را به دیدبان بفرست.
    $syncLog = Join-Path $root 'share-sync.log'
    $syncState = Join-Path $root 'share-sync.json'
    $publishStamp = Join-Path $root 'share-publish.stamp'
    function Write-SyncLog([string]$text) {
        try {
            if ((Test-Path -LiteralPath $syncLog) -and (Get-Item -LiteralPath $syncLog).Length -gt 1MB) { Remove-Item -LiteralPath $syncLog -Force }
            Add-Content -LiteralPath $syncLog -Value ('{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $text) -Encoding UTF8
        } catch {}
    }
    try {
        $syncSettings = $null
        if (Test-Path -LiteralPath $configFile) { $syncSettings = Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json }
        $auditReads = $true
        if ($syncSettings -and $syncSettings.PSObject.Properties['auditReads']) { $auditReads = [bool]$syncSettings.auditReads }
        $shares = @(Get-SmbShare -IncludeHidden -ErrorAction Stop | Where-Object {
            -not $_.Special -and $_.Path -and (Test-Path -LiteralPath $_.Path -PathType Container) })
        foreach ($sub in @('{0CCE921D-69AE-11D9-BED3-505054503030}', '{0CCE9224-69AE-11D9-BED3-505054503030}')) {
            & auditpol.exe /set "/subcategory:$sub" /success:enable | Out-Null
        }
        $rights = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
        if ($auditReads) { $rights = $rights -bor [Security.AccessControl.FileSystemRights]::ReadData }
        $everyone = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
        $rule = [Security.AccessControl.FileSystemAuditRule]::new($everyone, $rights, 'ContainerInherit,ObjectInherit', 'None', 'Success')
        $known = @{}
        if (Test-Path -LiteralPath $syncState) {
            try { (Get-Content -LiteralPath $syncState -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $known[$_.Name] = [string]$_.Value } } catch {}
        }
        $blocked = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData) | Where-Object { $_ }
        foreach ($share in $shares) {
            $path = $share.Path
            $isSystem = $false
            foreach ($prefix in $blocked) { if ($path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { $isSystem = $true } }
            if ($isSystem -or $path.TrimEnd('\') -eq [IO.Path]::GetPathRoot($path).TrimEnd('\') -or
                ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
            $signature = $path + '|' + [int]$rights
            if ($known[$share.Name] -eq $signature) { continue }
            $acl = Get-Acl -LiteralPath $path -Audit
            $matching = $acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) | Where-Object {
                $_.IdentityReference -eq $everyone -and $_.AuditFlags -eq $rule.AuditFlags -and
                $_.InheritanceFlags -eq $rule.InheritanceFlags -and $_.PropagationFlags -eq $rule.PropagationFlags -and
                ($_.FileSystemRights -band $rights) -eq $rights }
            if (-not $matching) {
                $acl.AddAuditRule($rule)
                Set-Acl -LiteralPath $path -AclObject $acl
                Write-SyncLog ('audit rule added for share {0} ({1}), reads={2}' -f $share.Name, $path, $auditReads)
            }
            $known[$share.Name] = $signature
        }
        ($known | ConvertTo-Json) | Set-Content -LiteralPath $syncState -Encoding UTF8
        $names = (($shares | Sort-Object Name | ForEach-Object { $_.Name + '=' + $_.Path }) -join ';')
        $publish = $true
        if (Test-Path -LiteralPath $publishStamp) {
            $old = (Get-Content -LiteralPath $publishStamp -Raw).Trim().Split('|', 2)
            $age = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - [long]$old[0]
            if ($old.Count -eq 2 -and $old[1] -eq $names -and $age -lt 1500) { $publish = $false }
        }
        if ($publish) {
            $source = 'DidbanInventory'
            if (-not [Diagnostics.EventLog]::SourceExists($source)) { New-EventLog -LogName Application -Source $source }
            foreach ($share in $shares) {
                $entries = @(Get-SmbShareAccess -Name $share.Name | ForEach-Object {
                    $sid = ''
                    try { $sid = [Security.Principal.NTAccount]::new($_.AccountName).Translate([Security.Principal.SecurityIdentifier]).Value } catch {}
                    @{ account = $_.AccountName; sid = $sid; right = $_.AccessRight.ToString(); type = $_.AccessControlType.ToString() }
                })
                $message = @{ share = $share.Name; path = $share.Path; acl = $entries } | ConvertTo-Json -Depth 5 -Compress
                Write-EventLog -LogName Application -Source $source -EventId 901 -EntryType Information -Message $message
            }
            $snapshot = @{ snapshot = @($shares | ForEach-Object Name) } | ConvertTo-Json -Compress
            Write-EventLog -LogName Application -Source $source -EventId 901 -EntryType Information -Message $snapshot
            ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds().ToString() + '|' + $names) | Set-Content -LiteralPath $publishStamp -Encoding UTF8
            Write-SyncLog ('inventory published: {0} shares' -f $shares.Count)
        }
    } catch {
        Write-SyncLog ('ERROR: ' + $_.Exception.Message)
        throw
    }
    return
}
if (-not $Run) {
    $uri = [uri]$Server
    if (-not $uri.IsAbsoluteUri -or $uri.Scheme -ne 'https' -or $uri.UserInfo -or
        $uri.AbsolutePath -ne '/' -or $uri.Query -or $uri.Fragment) {
        throw 'Use the HTTPS server address from the dashboard.'
    }
    if ((Test-Path -LiteralPath $root) -and
        ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The installation folder is a reparse point.'
    }
    New-Item -Path $root -ItemType Directory -Force | Out-Null
    & icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)(F)' '*S-1-5-32-544:(OI)(CI)(F)' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not set permissions on $root." }
    $base = $uri.GetLeftPart([UriPartial]::Authority)
    $body = @{computer=$env:COMPUTERNAME} | ConvertTo-Json -Compress
    $answer = Invoke-DidbanPost "$base/api/sender/enroll" $CertificatePin $EnrollmentCode $body |
        ConvertFrom-Json
    $installed = Join-Path $root 'Install-DidbanSender.ps1'
    if ($PSCommandPath -ne $installed) {
        Copy-Item -LiteralPath $PSCommandPath -Destination $installed -Force
    }
    @{server=$base; pin=$CertificatePin; secret=$answer.secret} | ConvertTo-Json |
        Set-Content -LiteralPath $configFile -Encoding UTF8
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $action = New-ScheduledTaskAction -Execute $exe -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $installed + '" -Run')
    $triggers = @(
        (New-ScheduledTaskTrigger -AtStartup)
        (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Days 3650))
    )
    $identity = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount
    $options = @{StartWhenAvailable=$true; AllowStartIfOnBatteries=$true; DontStopIfGoingOnBatteries=$true;
                 MultipleInstances='IgnoreNew'; ExecutionTimeLimit=(New-TimeSpan -Minutes 2)}
    $settings = New-ScheduledTaskSettingsSet @options
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $triggers -Principal $identity -Settings $settings -Force | Out-Null
    $syncAction = New-ScheduledTaskAction -Execute $exe -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $installed + '" -SyncShares')
    $syncTriggers = @(
        (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)),
        (New-ScheduledTaskTrigger -AtStartup))
    $syncOptions = @{StartWhenAvailable=$true; AllowStartIfOnBatteries=$true; DontStopIfGoingOnBatteries=$true;
                     MultipleInstances='IgnoreNew'; ExecutionTimeLimit=(New-TimeSpan -Hours 2)}
    Register-ScheduledTask -TaskName 'Didban-ShareSync' -Action $syncAction -Trigger $syncTriggers -Principal $identity -Settings (New-ScheduledTaskSettingsSet @syncOptions) -Force | Out-Null
    & auditpol.exe /set '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' /success:enable /failure:enable
    if ($LASTEXITCODE) { Write-Warning 'Could not enable Audit Logon.' }
    foreach ($extra in @(
        @{Id='{0CCE9216-69AE-11D9-BED3-505054503030}'; Name='Logoff'; Failure=$false},
        @{Id='{0CCE9217-69AE-11D9-BED3-505054503030}'; Name='Account Lockout'; Failure=$true},
        @{Id='{0CCE921C-69AE-11D9-BED3-505054503030}'; Name='Other Logon/Logoff Events'; Failure=$false},
        @{Id='{0CCE9248-69AE-11D9-BED3-505054503030}'; Name='Plug and Play Events'; Failure=$false},
        @{Id='{0CCE9245-69AE-11D9-BED3-505054503030}'; Name='Removable Storage'; Failure=$false})) {
        $arguments = @("/subcategory:$($extra.Id)", '/success:enable')
        if ($extra.Failure) { $arguments += '/failure:enable' }
        & auditpol.exe /set @arguments | Out-Null
        if ($LASTEXITCODE) { Write-Warning "Could not enable Audit $($extra.Name)." }
    }
    $extraLogging = Join-Path $PSScriptRoot 'Enable-ExtraLogging.ps1'
    if (Test-Path -LiteralPath $extraLogging) {
        try { & $extraLogging } catch { Write-Warning "Extra logging: $($_.Exception.Message)" }
    }
    if ($DiscoverShares) {
        if (-not (Get-ScheduledTask -TaskName 'Didban-ShareInventory' -ErrorAction SilentlyContinue)) {
            & (Join-Path $PSScriptRoot 'Register-ShareInventoryTask.ps1')
        }
        & (Join-Path $PSScriptRoot 'Publish-ShareInventory.ps1')
    }
    Start-ScheduledTask -TaskName $taskName
    Write-Output "Didban Sender installed for $($answer.name). Refresh the Devices page."
    return
}

$settings = Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json
# IPهایی که لاگشان ارسال نمی‌شود (سرور آنتی‌ویروس). برای تغییر: کلید ignoreIps در sender.json
$ignoreIps = @('10.1.10.13', '10.1.10.14')
if ($settings.PSObject.Properties['ignoreIps']) { $ignoreIps = @($settings.ignoreIps) }
$ipFilter = ''
$safeIps = @($ignoreIps | Where-Object { $_ -match '^[0-9a-fA-F:.]{3,45}$' })
if ($safeIps.Count) { $ipFilter = 'not(' + (($safeIps | ForEach-Object { "Data[@Name='IpAddress']='$_'" }) -join ' or ') + ')' }
# رخدادهای فایل بی‌ارزش (نرم‌افزارهای سیستمی و مدیریتی) روی خود کلاینت حذف می‌شوند. قابل تغییر در sender.json:
# ignoreFilePaths و ignoreProcesses
$sysDrive = $env:SystemDrive
$ignorePaths = @("$sysDrive\Program Files", "$sysDrive\Program Files (x86)", "$sysDrive\Windows", "$sysDrive\ProgramData")
if ($settings.PSObject.Properties['ignoreFilePaths']) { $ignorePaths = @($settings.ignoreFilePaths) }
$ignoreUsers = @()
if ($settings.PSObject.Properties['ignoreUsers']) { $ignoreUsers = @($settings.ignoreUsers) }
$ignoreProcs = @('\ManageEngine\', '\WmiPrvSE.exe', '\MsMpEng.exe', '\TiWorker.exe', '\TrustedInstaller.exe', '\SearchIndexer.exe')
if ($settings.PSObject.Properties['ignoreProcesses']) { $ignoreProcs = @($settings.ignoreProcesses) }
function Test-Noise([string]$xml) {
    $m = [regex]::Match($xml, "<Data Name=['""]ObjectName['""]>([^<]*)</Data>")
    if ($m.Success) {
        $path = $m.Groups[1].Value
        foreach ($p in $ignorePaths) {
            if ($path.Equals($p, [StringComparison]::OrdinalIgnoreCase) -or $path.StartsWith($p + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
        }
    }
    $m = [regex]::Match($xml, "<Data Name=['""]ProcessName['""]>([^<]*)</Data>")
    if ($m.Success) {
        $proc = $m.Groups[1].Value
        foreach ($p in $ignoreProcs) { if ($proc.IndexOf($p, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
    }
    $m = [regex]::Match($xml, "<Data Name=['""]SubjectUserName['""]>([^<]*)</Data>")
    if ($m.Success) {
        $account = $m.Groups[1].Value
        if ($account.EndsWith('$')) { return $true }
        foreach ($u in $ignoreUsers) { if ($account -ieq $u) { return $true } }
    }
    return $false
}
$sec = 'Security'
# ترتیب مهم است: رخدادهای حیاتی (فلش، پاک‌شدن لاگ، حساب و گروه) اول و جدا از سیل ورودها خوانده می‌شوند.
$streams = [ordered]@{
    SecurityUsb = @{ Log=$sec; Filter='(EventID=6416 or EventID=1102 or EventID=4698 or EventID=4719 or EventID=4720 or EventID=4728 or EventID=4732 or EventID=4740 or EventID=4756)' }
    Application = @{ Log='Application'; Filter="(EventID=901 and Provider[@Name='DidbanInventory'])" }
    System = @{ Log='System'; Filter="(EventID=7045 and Provider[@Name='Service Control Manager'])" }
    SecurityPriority = @{ Log=$sec; Filter='(EventID=4624 or EventID=4625 or EventID=4634 or EventID=4647 or EventID=4800)'; Extra=$ipFilter }
    SecurityFiles = @{ Log=$sec; Filter='(EventID=4660 or EventID=4663 or EventID=4670 or EventID=5142 or EventID=5143 or EventID=5144 or EventID=5145)'; Extra=$ipFilter; Cap=24000; Batch=50; Skip=$true }
    SecurityExtra = @{ Log=$sec; Optional=$true; Extra=$ipFilter
        Filter='(EventID=1100 or EventID=1104 or EventID=4616 or EventID=4648 or EventID=4697 or EventID=4702 or EventID=4722 or EventID=4723 or EventID=4724 or EventID=4725 or EventID=4726 or EventID=4727 or EventID=4729 or EventID=4730 or EventID=4731 or EventID=4733 or EventID=4734 or EventID=4735 or EventID=4737 or EventID=4738 or EventID=4767 or EventID=4768 or EventID=4771 or EventID=4776 or EventID=4946 or EventID=4947 or EventID=4948 or EventID=5140 or EventID=6419 or EventID=6420 or EventID=6421 or EventID=6422 or EventID=6423 or EventID=6424)' }
    SystemExtra = @{ Log='System'; Optional=$true; Filter='(EventID=104 or EventID=1074 or EventID=6005 or EventID=6006 or EventID=6008)' }
    SystemServices = @{ Log='System'; Optional=$true; Filter="(EventID=7036 or EventID=7040)"
        Extra="Data[contains(.,'Event Log') or contains(.,'Defender') or contains(.,'Windows Firewall') or contains(.,'WinDefend') or contains(.,'Security Center') or contains(.,'Remote Management') or contains(.,'Windows Time') or contains(.,'MpsSvc') or contains(.,'wscsvc') or contains(.,'Sysmon')]" }
    Defender = @{ Log='Microsoft-Windows-Windows Defender/Operational'; Optional=$true; Filter='(EventID=1116 or EventID=1117 or EventID=5001)' }
    PowerShell = @{ Log='Microsoft-Windows-PowerShell/Operational'; Optional=$true; Filter='(EventID=4104)'
        Extra="Data[contains(.,'DownloadString') or contains(.,'FromBase64String') or contains(.,'Invoke-Expression') or contains(.,'IEX') or contains(.,'Net.WebClient') or contains(.,'Invoke-WebRequest') or contains(.,'-EncodedCommand') or contains(.,'Set-MpPreference') or contains(.,'Add-MpPreference') or contains(.,'Invoke-Mimikatz')]" }
    RdpLocal = @{ Log='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Optional=$true; Filter='(EventID=21 or EventID=23 or EventID=24 or EventID=25)' }
    RdpRemote = @{ Log='Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'; Optional=$true; Filter='(EventID=1149)' }
    Print = @{ Log='Microsoft-Windows-PrintService/Operational'; Optional=$true; Filter='(EventID=307)' }
}
# اجرای ابزارهای حساس (4688) با فیلتر مسیر روی خود کلاینت، تا حجم لاگ کم بماند.
$watch = @('cmd.exe','powershell.exe','wscript.exe','cscript.exe','mshta.exe','rundll32.exe','regsvr32.exe','certutil.exe','bitsadmin.exe','schtasks.exe','sc.exe','net.exe','net1.exe','whoami.exe','wmic.exe','WMIC.exe','vssadmin.exe','bcdedit.exe','wevtutil.exe','reg.exe','netsh.exe','nltest.exe','robocopy.exe','xcopy.exe','curl.exe','msiexec.exe','forfiles.exe','cmstp.exe','taskkill.exe','cipher.exe')
$part = 0
for ($n = 0; $n -lt $watch.Count; $n += 10) {
    $names = $watch[$n..([Math]::Min($n + 9, $watch.Count - 1))]
    $part++
    $parts = ($names | ForEach-Object { "contains(.,'\$_')" }) -join ' or '
    $streams["Process$part"] = @{ Log=$sec; Optional=$true; Filter='(EventID=4688)'; Extra="Data[@Name='NewProcessName'][$parts]" }
}
$baseNames = @('Application', 'System', 'SecurityPriority', 'SecurityFiles')
$legacyCursor = @('SecurityUsb', 'SecurityPriority', 'SecurityFiles')
$perStream = 300
$batchSize = 25
$state = @{}
if (Test-Path -LiteralPath $cursorFile) {
    $saved = Get-Content -LiteralPath $cursorFile -Raw | ConvertFrom-Json
    foreach ($item in $saved.PSObject.Properties) { $state[$item.Name] = [long]$item.Value }
}
function Send-Batch($Events, $Queue = $null) {
    $payload = @{events=@($Events)}
    if ($null -ne $Queue) { $payload.queue = $Queue }
    $body = $payload | ConvertTo-Json -Depth 3 -Compress
    [void](Invoke-DidbanPost "$($settings.server)/api/sender/events" $settings.pin $settings.secret $body)
}
function Save-Cursor {
    $temporary = "$cursorFile.tmp"
    $state | ConvertTo-Json | Set-Content -LiteralPath $temporary -Encoding UTF8
    if (Test-Path -LiteralPath $cursorFile) {
        [IO.File]::Replace($temporary, $cursorFile, "$cursorFile.bak")
    } else {
        [IO.File]::Move($temporary, $cursorFile)
    }
}
function Get-Pending($stream, [int]$Max) {
    $definition = $streams[$stream]
    $last = $state[$stream]
    if ($null -eq $last -and $legacyCursor -contains $stream) { $last = $state['Security'] }
    if ($null -ne $last) {
        $head = Get-WinEvent -LogName $definition.Log -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($head -and $head.RecordId -lt $last) { $last = $null }
    }
    $window = if ($null -eq $last) { 'TimeCreated[timediff(@SystemTime) <= 86400000]' }
        else { "EventRecordID > $last" }
    $extra = if ($definition.Extra) { ' and EventData[' + $definition.Extra + ']' } else { '' }
    $query = "*[System[$($definition.Filter) and $window]$extra]"
    try {
        return @(Get-WinEvent -LogName $definition.Log -FilterXPath $query -Oldest -MaxEvents $Max -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }
        if ($definition.Extra -and -not $definition.Optional) {
            # اگر فیلتر IP روی این ویندوز پذیرفته نشد، بدون آن ادامه بده تا ارسال لاگ قطع نشود.
            try { return @(Get-WinEvent -LogName $definition.Log -FilterXPath "*[System[$($definition.Filter) and $window]]" -Oldest -MaxEvents $Max -ErrorAction Stop) }
            catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return @() }; throw }
        }
        if ($definition.Optional) { return @() }
        throw
    }
}
# DidbanFileQueueV2: keep the original filter and checkpoint only processed records.
function Open-DidbanFileReader {
    $definition = $streams['SecurityFiles']
    $last = $state['SecurityFiles']
    if ($null -eq $last) { $last = $state['Security'] }
    if ($null -ne $last) {
        $head = Get-WinEvent -LogName $definition.Log -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($head -and $head.RecordId -lt $last) { $last = $null }
    }
    $window = if ($null -eq $last) { 'TimeCreated[timediff(@SystemTime) <= 86400000]' }
        else { "EventRecordID > $last" }
    $base = "*[System[$($definition.Filter) and $window]"
    $queries = @()
    if ($definition.Extra) { $queries += "$base and EventData[$($definition.Extra)]]" }
    $queries += "$base]"
    for ($i = 0; $i -lt $queries.Count; $i++) {
        $reader = $null
        try {
            $query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new(
                $definition.Log, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $queries[$i])
            $query.ReverseDirection = $false
            $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
            $reader.BatchSize = 512
            # Validate the query on the first read, before any cursor can change.
            $first = $reader.ReadEvent()
            return [pscustomobject]@{ Reader = $reader; First = $first }
        } catch {
            if ($reader) { $reader.Dispose() }
            if ($i -eq ($queries.Count - 1)) { throw }
        }
    }
}

function Save-DidbanFileBatch {
    param([AllowEmptyCollection()][System.Collections.Generic.List[string]]$Buffer, [long]$LastProcessed)
    # Do not advance on an unsuccessful network call. A restart can replay
    # a confirmed batch if a crash happened before the atomic cursor write.
    if ($Buffer.Count -gt 0) { Send-Batch ($Buffer.ToArray()) }
    $state['SecurityFiles'] = $LastProcessed
    Save-Cursor
    $Buffer.Clear()
}

function Invoke-DidbanFileQueue {
    param([Diagnostics.Stopwatch]$Deadline)
    $definition = $streams['SecurityFiles']
    $fileBudget = [Math]::Min(45.0, $Deadline.Elapsed.TotalSeconds + 25.0)
    $opened = Open-DidbanFileReader
    $reader = $opened.Reader
    $event = $opened.First
    $buffer = New-Object 'System.Collections.Generic.List[string]'
    $scanned = 0
    $sinceCheckpoint = 0
    $lastProcessed = [long]0
    $remaining = 0
    try {
        while ($null -ne $event -and $scanned -lt $definition.Cap -and
               $Deadline.Elapsed.TotalSeconds -lt $fileBudget) {
            $record = $event
            $event = $null
            try {
                $xml = $record.ToXml()
                if (-not (Test-Noise $xml)) { $buffer.Add($xml) }
                $lastProcessed = [long]$record.RecordId
                $scanned++
                $sinceCheckpoint++
            } finally { $record.Dispose() }
            # Network batches contain useful records only. Noise-only ranges
            # are checkpointed every 1000 raw records, not every 50.
            if ($buffer.Count -ge $definition.Batch -or $sinceCheckpoint -ge 1000) {
                Save-DidbanFileBatch -Buffer $buffer -LastProcessed $lastProcessed
                $sinceCheckpoint = 0
            }
            $event = $reader.ReadEvent()
        }
        if ($sinceCheckpoint -gt 0) {
            Save-DidbanFileBatch -Buffer $buffer -LastProcessed $lastProcessed
        }
        # The queue indicator is a bounded count of raw records still waiting.
        # Look-ahead records are never checkpointed, so the next run sees them.
        while ($null -ne $event -and $remaining -lt 101) {
            $remaining++
            $event.Dispose()
            $event = $null
            if ($remaining -lt 101) { $event = $reader.ReadEvent() }
        }
        return $remaining
    } finally {
        if ($null -ne $event) { $event.Dispose() }
        $reader.Dispose()
    }
}

if ($Diagnose) {
    foreach ($stream in $streams.Keys) {
        $sampleLimit = if ($stream -eq 'SecurityFiles') { 1000 } else { 5000 }
        $pending = @(Get-Pending $stream $sampleLimit)
        $rawCount = $pending.Count
        $noise = 0
        if ($streams[$stream].Skip) {
            $kept = @($pending | Where-Object { -not (Test-Noise $_.ToXml()) })
            $noise = $pending.Count - $kept.Count
            $pending = $kept
        }
        $oldest = if ($pending.Count) { $pending[0].TimeCreated.ToString('yyyy-MM-dd HH:mm:ss') } else { '-' }
        '{0,-18} pending={1,5}  oldest={2}' -f $stream, $pending.Count, $oldest
        if ($noise) { '    noise skipped in this sample: {0} (ManageEngine, Windows, Program Files ...)' -f $noise }
        if ($rawCount -ge $sampleLimit) { '    raw sample limit reached: {0}; actual backlog may be larger' -f $sampleLimit }
        if ($pending.Count -gt 1000) {
            $ids = $pending | Group-Object Id | Sort-Object Count -Descending | Select-Object -First 4 | ForEach-Object { "$($_.Name)=$($_.Count)" }
            '    event ids: ' + ($ids -join ', ')
            $top = $pending | Select-Object -First 1500 | ForEach-Object {
                $d = ([xml]$_.ToXml()).Event.EventData.Data
                $obj = ($d | Where-Object { $_.Name -eq 'ObjectName' } | Select-Object -First 1).'#text'
                $proc = ($d | Where-Object { $_.Name -eq 'ProcessName' } | Select-Object -First 1).'#text'
                if ($obj) { $obj = $obj.Substring(0, [Math]::Min(45, $obj.Length)) }
                "$obj  <-  $proc"
            } | Group-Object | Sort-Object Count -Descending | Select-Object -First 4
            foreach ($row in $top) { '    top: {0} x {1}' -f $row.Count, $row.Name }
        }
    }
    return
}
try {
    Send-Batch @()
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    $queue = @{}
    foreach ($name in $baseNames) { $queue[$name] = 0 }
    foreach ($stream in $streams.Keys) {
        if ($deadline.Elapsed.TotalSeconds -ge 45) { break }
        if ($stream -eq 'SecurityFiles') {
            $queue[$stream] = Invoke-DidbanFileQueue -Deadline $deadline
            continue
        }
        $cap = if ($streams[$stream].Cap) { [int]$streams[$stream].Cap } else { $perStream }
        $size = if ($streams[$stream].Batch) { [int]$streams[$stream].Batch } else { $batchSize }
        $events = @(Get-Pending $stream ($cap + 1))
        $limit = [Math]::Min($cap, $events.Count)
        $sent = 0
        for ($index = 0; $index -lt $limit; $index += $size) {
            if ($deadline.Elapsed.TotalSeconds -ge 45) { break }
            $end = [Math]::Min($index + $size - 1, $limit - 1)
            $xmls = @($events[$index..$end] | ForEach-Object { $_.ToXml() })
            if ($streams[$stream].Skip) { $xmls = @($xmls | Where-Object { -not (Test-Noise $_) }) }
            if ($xmls.Count) { Send-Batch $xmls }
            $state[$stream] = $events[$end].RecordId
            Save-Cursor
            $sent = $end + 1
        }
        if ($baseNames -contains $stream) { $queue[$stream] = [Math]::Min(101, $events.Count - $sent) }
    }
    Send-Batch @() $queue
    Remove-Item -LiteralPath $errorFile -ErrorAction SilentlyContinue
} catch {
    $_ | Out-String | Set-Content -LiteralPath $errorFile -Encoding UTF8
    throw
}
