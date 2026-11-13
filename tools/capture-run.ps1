<# Capture one controlled lab run. Sysmon stays installed in the Windows VM. #>
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z0-9-]+$')][string]$RunId,
    [Parameter(Mandatory = $true)][ValidateSet('benign', 'simulated_abuse')][string]$Label,
    [Parameter(Mandatory = $true)][string]$Description,
    [string]$OutputDirectory = "$env:USERPROFILE\Desktop"
)

$exportScript = Join-Path $PSScriptRoot 'export-sysmon.ps1'
if (-not (Test-Path -LiteralPath $exportScript)) { throw "Missing export-sysmon.ps1 beside this script" }
if (-not (Test-Path -LiteralPath $OutputDirectory)) { throw "Output directory does not exist: $OutputDirectory" }
$logPath = Join-Path $OutputDirectory "$RunId-sysmon.jsonl"
$metaPath = Join-Path $OutputDirectory "$RunId-run.json"
if ((Test-Path -LiteralPath $logPath) -or (Test-Path -LiteralPath $metaPath)) {
    throw "A file for $RunId already exists; use a new run ID"
}

$start = Get-Date
Write-Host "Run $RunId started at $start. Perform only: $Description"
Read-Host 'Press Enter when the actions are finished'
$end = Get-Date
& $exportScript -OutputPath $logPath -StartTime $start.AddSeconds(-2)
$metadata = [ordered]@{
    run_id = $RunId
    declared_label = $Label
    description = $Description
    start_local = $start.ToString('o')
    end_local = $end.ToString('o')
    telemetry_file = [System.IO.Path]::GetFileName($logPath)
    verification = 'pending_review'
}
$metadata | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $metaPath -Encoding UTF8
Write-Host "Created $logPath and $metaPath. Review the run before assigning success/complete in the journal."
