<#
Read-only export of Sysmon Event IDs 1, 3, 7, 11 and 22 to the detector's flat JSONL format.
Run inside a Windows VM with Sysmon installed. The output file must not exist.
#>
param(
    [Parameter(Mandatory = $true)]
    [string] $OutputPath,
    [datetime] $StartTime = (Get-Date).AddHours(-1)
)

$logName = 'Microsoft-Windows-Sysmon/Operational'
if (Test-Path -LiteralPath $OutputPath) {
    throw "Output already exists: $OutputPath"
}

$events = Get-WinEvent -FilterHashtable @{
    LogName = $logName
    Id = @(1, 3, 7, 11, 22)
    StartTime = $StartTime
} -ErrorAction Stop

$writer = [System.IO.StreamWriter]::new($OutputPath, $false, [System.Text.UTF8Encoding]::new($false))
try {
    foreach ($event in $events) {
        [xml] $xml = $event.ToXml()
        $record = [ordered]@{
            EventID = [int] $event.Id
            UtcTime = $xml.Event.System.TimeCreated.GetAttribute('SystemTime')
            Computer = [string] $xml.Event.System.Computer
        }
        foreach ($field in $xml.Event.EventData.Data) {
            $name = $field.GetAttribute('Name')
            if ($name) {
                $record[$name] = [string] $field.InnerText
            }
        }
        $writer.WriteLine(($record | ConvertTo-Json -Compress -Depth 4))
    }
}
finally {
    $writer.Dispose()
}

Write-Host "Exported $($events.Count) events to $OutputPath"

