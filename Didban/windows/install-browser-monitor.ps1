param(
  [Parameter(Mandatory=$true)][string]$ChromiumExtensionId,
  [string]$FirefoxExtensionId = "browser-monitor@didban.local",
  [ValidateSet("chrome","edge","firefox")][string[]]$Browser = @("chrome","edge","firefox")
)
$ErrorActionPreference = "Stop"
$root = Join-Path $env:ProgramFiles "DidbanSender"
$hostScript = Join-Path $root "native_host.py"
$config = Join-Path $root "browser-monitor.json"
if (-not (Test-Path $hostScript)) { throw "Copy native_host.py to $hostScript first." }
if (-not (Test-Path $config)) { throw "Create protected $config with HTTPS endpoint and per-device token first." }

# Restrict the credential file to local administrators and SYSTEM.
& icacls.exe $config /inheritance:r /grant:r "*S-1-5-18:(R)" "*S-1-5-32-544:(R)" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not secure browser-monitor.json ACL." }

$manifestDir = Join-Path $root "native-messaging"
New-Item -ItemType Directory -Force -Path $manifestDir | Out-Null
$python = (Get-Command py.exe -ErrorAction Stop).Source

$chromiumManifestPath = Join-Path $manifestDir "com.didban.browser_monitor.chromium.json"
$chromiumManifest = @{
  name = "com.didban.browser_monitor"
  description = "Didban browser upload metadata bridge"
  path = $python
  type = "stdio"
  allowed_origins = @("chrome-extension://$ChromiumExtensionId/")
  arguments = @("-3", $hostScript)
}
$chromiumManifest | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 $chromiumManifestPath

$firefoxManifestPath = Join-Path $manifestDir "com.didban.browser_monitor.firefox.json"
$firefoxManifest = @{
  name = "com.didban.browser_monitor"
  description = "Didban browser upload metadata bridge"
  path = $python
  type = "stdio"
  allowed_extensions = @($FirefoxExtensionId)
  arguments = @("-3", $hostScript)
}
$firefoxManifest | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 $firefoxManifestPath

foreach ($name in $Browser) {
  $key = switch ($name) {
    "chrome" { "HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.didban.browser_monitor" }
    "edge" { "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.didban.browser_monitor" }
    "firefox" { "HKCU:\Software\Mozilla\NativeMessagingHosts\com.didban.browser_monitor" }
  }
  New-Item -Path $key -Force | Out-Null
  $manifest = if ($name -eq "firefox") { $firefoxManifestPath } else { $chromiumManifestPath }
  Set-ItemProperty -Path $key -Name "(default)" -Value $manifest
}
Write-Host "Didban Native Messaging host registered for: $($Browser -join ', ')."
Write-Warning "Safari needs a separate macOS Safari Web Extension package. It is not supported by this Windows installer."
