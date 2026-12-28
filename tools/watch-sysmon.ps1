# Read normalized Sysmon telemetry locally. Python owns durable checkpoints.
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$channel = 'Microsoft-Windows-Sysmon/Operational'
$pathType = [System.Diagnostics.Eventing.Reader.PathType]::LogName
$filter = '*[System[(EventID=1 or EventID=3 or EventID=7 or EventID=11 or EventID=22)]]'
$query = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($channel, $pathType, $filter)
$bookmark = $null
$anchor = $null

function Get-Anchor($event) {
    return @{ id = $event.RecordId; time = $event.TimeCreated.ToUniversalTime().ToString('o') }
}

function Write-Batch($events) {
    $cursor = if ($bookmark) { $bookmark.BookmarkXml } else { $null }
    $json = @{ events = $events; bookmark = $cursor; anchor = $anchor } |
        ConvertTo-Json -Compress -Depth 8
    [Console]::WriteLine("SYSMON-BATCH $json")
    [Console]::Out.Flush()
}

if ($env:LOLBIN_SYSMON_CURSOR) {
    $resume = $env:LOLBIN_SYSMON_CURSOR | ConvertFrom-Json -DateKind String
    $bookmark = [System.Diagnostics.Eventing.Reader.EventBookmark]::new($resume.bookmark)
    $anchor = $resume.anchor
    $check = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new(
        $channel, $pathType, "*[System[EventRecordID=$($anchor.id)]]")
    $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($check)
    try {
        $saved = $reader.ReadEvent()
        if (!$saved) { throw 'Saved Sysmon bookmark is no longer available in the event log.' }
        try {
            if ((Get-Anchor $saved).time -ne $anchor.time) {
                throw 'Saved Sysmon bookmark belongs to a different log history.'
            }
        } finally { $saved.Dispose() }
    } finally { $reader.Dispose() }
} else {
    $latestQuery = [System.Diagnostics.Eventing.Reader.EventLogQuery]::new($channel, $pathType, $filter)
    $latestQuery.ReverseDirection = $true
    $reader = [System.Diagnostics.Eventing.Reader.EventLogReader]::new($latestQuery)
    try {
        $latest = $reader.ReadEvent()
        if ($latest) {
            try {
                $bookmark = $latest.Bookmark
                $anchor = Get-Anchor $latest
            } finally { $latest.Dispose() }
        }
    } finally { $reader.Dispose() }
}
Write-Batch @()

while ($true) {
    $reader = if ($bookmark) {
        [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query, $bookmark)
    } else {
        [System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
    }
    $events = [System.Collections.Generic.List[object]]::new()
    try {
        while ($events.Count -lt 256) {
            $event = $reader.ReadEvent()
            if (!$event) { break }
            try {
                [xml] $xml = $event.ToXml()
                $record = @{
                    EventID = [int] $event.Id
                    UtcTime = $xml.Event.System.TimeCreated.GetAttribute('SystemTime')
                    Computer = [string] $xml.Event.System.Computer
                }
                foreach ($data in $xml.Event.EventData.Data) {
                    $name = $data.GetAttribute('Name')
                    if ($name) { $record[$name] = [string] $data.InnerText }
                }
                $events.Add($record)
                $bookmark = $event.Bookmark
                $anchor = Get-Anchor $event
            } finally { $event.Dispose() }
        }
    } finally { $reader.Dispose() }
    if ($events.Count) { Write-Batch ($events.ToArray()) }
    if ($events.Count -lt 256) { Start-Sleep -Milliseconds 500 }
}
