param(
  [Parameter(Mandatory=$true)][string]$ExtensionId,
  [ValidateSet("chrome","edge","firefox")][string[]]$Browser = @("chrome","edge","firefox")
)
$ErrorActionPreference = "Stop"
$root = Join-Path $env:ProgramFiles "DidbanSender"
$hostScript = Join-Path $root "native_host.py"
$config = Join-Path $root "browser-monitor.json"
if (-not (Test-Path $hostScript)) { throw "Copy native_host.py to $hostScript first." }
if (-not (Test-Path $config)) { throw "Create protected $config with HTTPS endpoint and per-device token first." }

$manifestDir = Join-Path $root "native-messaging"
New-Item -ItemType Directory -Force -Path $manifestDir | Out-Null
$python = (Get-Command py.exe -ErrorAction Stop).Source
$manifest = @{
  name = "com.didban.browser_monitor"
  description = "Didban browser upload metadata bridge"
  path = $python
  type = "stdio"
  allowed_origins = @("chrome-extension://$ExtensionId/")
  allowed_extensions = @("browser-monitor@didban.local")
  arguments = @("-3", $hostScript)
}
$manifestPath = Join-Path $manifestDir "com.didban.browser_monitor.json"
$manifest | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 $manifestPath

foreach ($name in $Browser) {
  $key = switch ($name) {
    "chrome" { "HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.didban.browser_monitor" }
    "edge" { "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.didban.browser_monitor" }
    "firefox" { "HKCU:\Software\Mozilla\NativeMessagingHosts\com.didban.browser_monitor" }
  }
  New-Item -Path $key -Force | Out-Null
  Set-ItemProperty -Path $key -Name "(default)" -Value $manifestPath
}
Write-Host "Didban Native Messaging host registered. Deploy the signed extension with ID $ExtensionId."
Write-Warning "Firefox uses browser-monitor@didban.local. Safari is not supported by this Windows installer."
