#Requires -Version 5.1
param([string]$Source = (Join-Path $PSScriptRoot 'Install-DidbanSender.ps1'))
$ErrorActionPreference = 'Stop'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Source,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors.Message -join '; ') }
foreach ($name in @('Save-DidbanFileBatch','Invoke-DidbanFileQueue')) {
    $def = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $def) { throw "Missing $name" }
    . ([scriptblock]::Create($def.Extent.Text))
}
function Assert-Equal($Actual,$Expected,[string]$Message) {
    if ($Actual -ne $Expected) { throw "$Message (got $Actual, expected $Expected)" }
}
function New-TestRecord([long]$Id,[bool]$Useful) {
    $r = [pscustomobject]@{ RecordId = $Id; Xml = $(if ($Useful) { "useful-$Id" } else { "noise-$Id" }); Disposed = $false }
    $r | Add-Member ScriptMethod ToXml { $this.Xml }
    $r | Add-Member ScriptMethod Dispose { $this.Disposed = $true }
    return $r
}
function Reset-Test([int]$Count,[int]$UsefulEvery,[int]$Cap = 24000) {
    $script:records = @(for ($i=1; $i -le $Count; $i++) {
        New-TestRecord -Id $i -Useful ($UsefulEvery -gt 0 -and $i % [Math]::Max(1,$UsefulEvery) -eq 0)
    })
    $script:streams = @{ SecurityFiles = @{ Cap = $Cap; Batch = 50 } }
    $script:state = @{ SecurityFiles = [long]0 }
    $script:saved = [long]0
    $script:saves = 0
    $script:sent = New-Object 'System.Collections.Generic.List[string]'
    $script:fail = $false
}
function Open-DidbanFileReader {
    $r = [pscustomobject]@{ Items = $script:records; Index = 0; Disposed = $false }
    $r | Add-Member ScriptMethod ReadEvent {
        if ($this.Index -ge $this.Items.Count) { return $null }
        $item = $this.Items[$this.Index]; $this.Index++; return $item
    }
    $r | Add-Member ScriptMethod Dispose { $this.Disposed = $true }
    $script:reader = $r
    return [pscustomobject]@{ Reader = $r; First = $r.ReadEvent() }
}
function Test-Noise([string]$Xml) { $Xml.StartsWith('noise-') }
function Send-Batch($Events) {
    if ($script:fail) { throw 'simulated network failure' }
    foreach ($event in $Events) { $script:sent.Add([string]$event) }
}
function Save-Cursor {
    $script:saved = [long]$script:state.SecurityFiles
    $script:saves++
}
Reset-Test 2400 100
$left = Invoke-DidbanFileQueue ([Diagnostics.Stopwatch]::StartNew())
Assert-Equal $left 0 'complete queue'
Assert-Equal $saved 2400 'cursor covers all processed records'
Assert-Equal $sent.Count 24 'all useful records sent'
Assert-Equal ($sent -join ',') ((100..2400 | Where-Object { $_ % 100 -eq 0 } | ForEach-Object { "useful-$_" }) -join ',') 'ordered events'
Assert-Equal $saves 3 'raw checkpoint count'
Assert-Equal $reader.Disposed $true 'reader disposed'
Assert-Equal @($records | Where-Object { -not $_.Disposed }).Count 0 'records disposed'

Reset-Test 110 1 60
$left = Invoke-DidbanFileQueue ([Diagnostics.Stopwatch]::StartNew())
Assert-Equal $left 50 'remaining estimate'
Assert-Equal $saved 60 'read-ahead must not advance cursor'
Assert-Equal $sent.Count 60 'only processed records sent'

Reset-Test 100 1
$fail = $true; $thrown = $false
try { $null = Invoke-DidbanFileQueue ([Diagnostics.Stopwatch]::StartNew()) }
catch { $thrown = $_.Exception.Message -like '*simulated network failure*' }
Assert-Equal $thrown $true 'network error propagates'
Assert-Equal $saved 0 'failed batch never advances saved cursor'
Assert-Equal $reader.Disposed $true 'reader disposed after error'

Reset-Test 5000 0
$left = Invoke-DidbanFileQueue ([Diagnostics.Stopwatch]::StartNew())
Assert-Equal $saved 5000 'noise-only records processed'
Assert-Equal $sent.Count 0 'no noise payloads'
Assert-Equal $saves 5 'noise checkpoint count'

Reset-Test 0 0
$left = Invoke-DidbanFileQueue ([Diagnostics.Stopwatch]::StartNew())
Assert-Equal $left 0 'empty queue'
Assert-Equal $saves 0 'empty queue must not write cursor'
Write-Host 'PASS: syntax, mock ordering, checkpoints, read-ahead, errors, empty queue.'
