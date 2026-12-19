#Requires -Version 5.1
<#
collect.ps1 - xuat Sysmon events ra JSON Lines tho cho benign-collector.

Cach dung (PowerShell, nen Run as Administrator de doc duoc log Sysmon):
  .\collect.ps1                          # lan dau: lay 3 ngay gan nhat, chi EID 1
  .\collect.ps1 -Days 3                  # lay 3 ngay gan nhat
  .\collect.ps1 -Days 3 -IncludeNetwork  # lay them EID 3 (network connections)
  .\collect.ps1 -Since "2026-12-09"      # tu mot thoi diem cu the

Ghi chu:
- Chay lai nhieu lan AN TOAN: event da ghi vao file ngay roi se bi bo qua
  (dedupe theo record_id); file chia theo ngay: raw-YYYY-MM-DD.jsonl.
- Ten may (ComputerName) KHONG BAO GIO duoc ghi ra output (privacy by design).
- Metadata may ghi o machine-meta.json (OS build, Sysmon version, config hash),
  khong co hostname/username.
#>
param(
    [int]$Days = 3,
    [datetime]$Since,
    [datetime]$Until,
    [string]$OutDir = (Join-Path $PSScriptRoot 'collected-raw'),
    [int[]]$EventIds = @(1),
    [switch]$IncludeNetwork
)

$ErrorActionPreference = 'Stop'

if ($IncludeNetwork) { $EventIds = @(($EventIds + 3) | Sort-Object -Unique) }

$LogName = 'Microsoft-Windows-Sysmon/Operational'

# 1) Sysmon phai ton tai
$sysmonSvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon64' OR Name='Sysmon'" | Select-Object -First 1
if (-not $sysmonSvc) {
    Write-Error 'Khong tim thay service Sysmon. Hay chay setup.ps1 truoc.'
    exit 1
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# 2) Xac dinh khoang thoi gian thu
$endUtc = [DateTime]::UtcNow
if ($PSBoundParameters.ContainsKey('Until')) { $endUtc = $Until.ToUniversalTime() }

$marker = Join-Path $OutDir 'last-collect-utc.txt'
$startUtc = $null
if ($PSBoundParameters.ContainsKey('Since')) {
    $startUtc = $Since.ToUniversalTime()
} elseif (Test-Path -LiteralPath $marker) {
    try { $startUtc = [DateTime]::Parse((Get-Content -LiteralPath $marker -Raw).Trim()).ToUniversalTime() } catch { $startUtc = $null }
}
if (-not $startUtc) {
    if ($Days -lt 1) { Write-Error '-Days phai >= 1 khi khong co -Since va file last-collect-utc.txt.'; exit 1 }
    $startUtc = $endUtc.AddDays(-1 * $Days)
}
if ($startUtc -ge $endUtc) {
    Write-Host 'Khong co gi de thu: moc bat dau >= moc ket thuc.'
    exit 0
}
$sinceText = $startUtc.ToString('u').Trim()
$untilText = $endUtc.ToString('u').Trim()
$idsText = ($EventIds -join ',')
Write-Host ("Thu Sysmon events (UTC): {0} -> {1} | EventIDs: {2}" -f $sinceText, $untilText, $idsText)

# 3) Doc log (metadata truoc de phan biet "log khong ton tai" vs "khong co event")
try { Get-WinEvent -ListLog $LogName -ErrorAction Stop | Out-Null }
catch {
    Write-Error "Khong doc duoc log '$LogName'. Chac chan Sysmon dang chay va PowerShell co quyen Admin/Event Log Readers."
    exit 1
}
$filter = @{
    LogName   = $LogName
    Id        = $EventIds
    StartTime = $startUtc.ToLocalTime()
    EndTime   = $endUtc.ToLocalTime()
}
$events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue | Sort-Object -Property RecordId)
Write-Host ("Tim thay {0} event trong khoang thoi gian." -f $events.Count)
if ($events.Count -eq 0 -and $sysmonSvc.State -eq 'Running') {
    Write-Host 'Neu ban chua mo PowerShell bang quyen Admin, hay mo lai roi chay lai collect.ps1.'
}

# 4) Gom event theo ngay UTC (KHONG ghi ComputerName)
$byDayOrder = New-Object 'System.Collections.Generic.List[string]'
$byDayLines = @{}
$byDayIds = @{}
foreach ($e in $events) {
    $xml = $null
    try { $xml = [xml]$e.ToXml() } catch { continue }
    $fields = [ordered]@{}
    if ($xml.Event.EventData -and $xml.Event.EventData.Data) {
        foreach ($d in @($xml.Event.EventData.Data)) {
            if ($null -ne $d.Name) { $fields[$d.Name] = [string]$d.'#text' }
        }
    }
    if ($fields.Contains('Computer')) { [void]$fields.Remove('Computer') }  # privacy: khong ghi ten may
    $day = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd')
    if (-not $byDayLines.ContainsKey($day)) {
        $byDayLines[$day] = New-Object 'System.Collections.Generic.List[string]'
        $byDayIds[$day] = New-Object 'System.Collections.Generic.List[uint64]'
        [void]$byDayOrder.Add($day)
    }
    $envelope = [ordered]@{
        record_id = [uint64]$e.RecordId
        event_id  = $e.Id
        fields    = $fields
    }
    $byDayLines[$day].Add(($envelope | ConvertTo-Json -Compress -Depth 4))
    $byDayIds[$day].Add([uint64]$e.RecordId)
}

# 5) Append an toan theo tung ngay (skip record_id da co)
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$totalNew = 0
$totalDup = 0
foreach ($day in ($byDayOrder | Sort-Object -Unique)) {
    $path = Join-Path $OutDir ("raw-{0}.jsonl" -f $day)
    $seen = New-Object 'System.Collections.Generic.HashSet[uint64]'
    if (Test-Path -LiteralPath $path) {
        $existing = [System.IO.File]::ReadAllText($path)
        if ($existing) {
            foreach ($m in [regex]::Matches($existing, '"record_id":(\d+)')) {
                [void]$seen.Add([uint64]$m.Groups[1].Value)
            }
        }
    }
    $lines = $byDayLines[$day]
    $ids = $byDayIds[$day]
    $newCount = 0
    $dupCount = 0
    $builder = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $rid = $ids[$i]
        if ($seen.Contains($rid)) { $dupCount++; continue }
        [void]$seen.Add($rid)
        [void]$builder.Append($lines[$i]).Append("`n")
        $newCount++
    }
    if ($newCount -gt 0) {
        [System.IO.File]::AppendAllText($path, $builder.ToString(), $Utf8NoBom)
    }
    Write-Host ("{0}: +{1} event moi, {2} trung (bo qua) -> {3}" -f $day, $newCount, $dupCount, $path)
    $totalNew += $newCount
    $totalDup += $dupCount
}

# 6) Metadata may (khong co hostname/username)
$osInfo = Get-CimInstance -ClassName Win32_OperatingSystem
$cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$build = $osInfo.Version
if ($cv -and $cv.CurrentBuildNumber) {
    $build = '{0}.{1}.{2}' -f $cv.CurrentVersion, $cv.CurrentBuildNumber, $cv.UBR
}
$sysmonExe = ($sysmonSvc.PathName -split ' -')[0].Trim('"')
$sysmonVer = 'unknown'
try { $sysmonVer = (Get-Item -LiteralPath $sysmonExe).VersionInfo.FileVersion } catch { }

$configHash = ''
$configSource = 'unknown'
$setupInfoPath = Join-Path $OutDir 'setup-info.json'
if (Test-Path -LiteralPath $setupInfoPath) {
    $si = $null
    try { $si = Get-Content -LiteralPath $setupInfoPath -Raw | ConvertFrom-Json } catch { }
    if ($si -and $si.config_sha256) {
        $configHash = $si.config_sha256
        $configSource = 'config file (setup-info.json): ' + $si.config_path
    }
}
if (-not $configHash) {
    try {
        $dump = (& $sysmonExe -c 2>&1 | Out-String) -replace "`r`n", "`n"
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($dump)
        $configHash = ([System.BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLower()
        $configSource = 'embedded config dump (sysmon -c)'
    } catch {
        $configSource = 'unknown (sysmon -c that bai)'
    }
}

$metaPath = Join-Path $OutDir 'machine-meta.json'
$collectorId = [guid]::NewGuid().ToString()
if (Test-Path -LiteralPath $metaPath) {
    try {
        $old = Get-Content -LiteralPath $metaPath -Raw | ConvertFrom-Json
        if ($old.collector_id) { $collectorId = $old.collector_id }
    } catch { }
}
$meta = [ordered]@{
    collected_at_utc  = [DateTime]::UtcNow.ToString('o')
    window_utc        = [ordered]@{ since = $startUtc.ToString('o'); until = $endUtc.ToString('o') }
    os                = [ordered]@{ caption = $osInfo.Caption; build = $build; architecture = $osInfo.OSArchitecture }
    sysmon            = [ordered]@{ service = $sysmonSvc.Name; version = $sysmonVer; config_sha256 = $configHash; config_source = $configSource }
    event_ids         = $EventIds
    collector_id      = $collectorId
    collector_version = '1.0'
    privacy_note      = 'Khong co hostname, username hay computer name o bat ky dau trong file nay.'
}
$meta | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $metaPath -Encoding UTF8

# 7) Cap nhat moc thoi gian cho lan chay ke tiep
Set-Content -LiteralPath $marker -Value $endUtc.ToString('o') -Encoding ASCII

Write-Host ''
Write-Host ("Tong cong: +{0} event moi, {1} trung da bo qua." -f $totalNew, $totalDup)
Write-Host ("Ket qua nam trong: {0}" -f $OutDir)
Write-Host 'Buoc tiep: python anonymize.py --in .\collected-raw --out .\collected-anon --dry-run'
