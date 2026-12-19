#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$root = Join-Path $env:ProgramFiles 'DidbanSender'
$installed = Join-Path $root 'Install-DidbanSender.ps1'
if (-not (Test-Path -LiteralPath $installed) -or
    (Get-FileHash -LiteralPath $installed -Algorithm SHA256).Hash -ine 'af6bb1419b886aed382ddfd1aa8c5eba0e992312ed88db78fd841c3862c640cc') {
    throw 'Install the reviewed outbound SMB Sender before enabling this pilot.'
}
# This audit setting is machine-wide and can generate many Security events.
# Do not deploy to servers/DCs before measuring Security log volume.
& auditpol.exe /set '/subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}' /success:enable
if ($LASTEXITCODE -ne 0) { throw 'Could not enable Filtering Platform Connection success auditing.' }
$marker = Join-Path $root 'outbound-smb.enabled'
if (-not (Test-Path -LiteralPath $marker)) {
    [IO.File]::WriteAllText($marker, 'Outbound SMB pilot enabled')
}
& auditpol.exe /get '/subcategory:{0CCE9226-69AE-11D9-BED3-505054503030}'
Start-ScheduledTask -TaskName 'Didban-Sender'
Write-Host 'Pilot enabled. Check Security 5156 and the Didban Network Access page.'
