#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
setup.ps1 - chuan bi Sysmon cho benign-collector.

- Neu may DA CO Sysmon: giu nguyen config hien co, chi verify service Running.
- Neu CHUA co: tai Sysmon tu Sysinternals va cai voi sysmon-config-minimal.xml
  (chi bat EID 1 - ProcessCreate; cac loai event khac khong duoc log).
- Khong tat/hay thay doi bat ky co che bao mat san co nao (Defender giu nguyen).
- Verify: tao 1 tien trinh vo hai (cmd /c exit) roi kiem tra co event EID 1 moi.

Chay trong PowerShell (Run as Administrator):
  .\setup.ps1
#>
param(
    [string]$OutDir = (Join-Path $PSScriptRoot 'collected-raw')
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$LogName = 'Microsoft-Windows-Sysmon/Operational'
$ConfigPath = Join-Path $PSScriptRoot 'sysmon-config-minimal.xml'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

Write-Host '=== Benign collector - setup ==='

# 1) Sysmon da co tren may chua?
$svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon64' OR Name='Sysmon'" | Select-Object -First 1
$installedBySetup = $false
if ($svc) {
    $exePath = ($svc.PathName -split ' -')[0].Trim('"')
    $ver = 'unknown'
    try { $ver = (Get-Item -LiteralPath $exePath).VersionInfo.FileVersion } catch { }
    Write-Host ("Sysmon da co tren may: service '{0}' (version {1})." -f $svc.Name, $ver)
    Write-Host '-> Giu nguyen config Sysmon hien co, KHONG thay doi gi.'
} else {
    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        Write-Error "Thieu file config: $ConfigPath"
        exit 1
    }
    Write-Host 'Sysmon chua duoc cai. Dang tai Sysmon tu Sysinternals...'
    $zipPath = Join-Path $env:TEMP 'sysmon-collector.zip'
    $zipDir = Join-Path $env:TEMP 'sysmon-collector'
    Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zipPath -UseBasicParsing
    if (Test-Path -LiteralPath $zipDir) { Remove-Item -LiteralPath $zipDir -Recurse -Force }
    Expand-Archive -Path $zipPath -DestinationPath $zipDir -Force
    $installer = Join-Path $zipDir 'Sysmon64.exe'
    if (-not (Test-Path -LiteralPath $installer)) {
        Write-Error 'Khong thay Sysmon64.exe trong ban tai ve.'
        exit 1
    }
    Write-Host 'Cai Sysmon voi config toi gian (chi ProcessCreate / EID 1)...'
    & $installer -accepteula -i $ConfigPath
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Cai Sysmon that bai (exit code $LASTEXITCODE)."
        exit 1
    }
    $installedBySetup = $true
    Start-Sleep -Seconds 2
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon64' OR Name='Sysmon'" | Select-Object -First 1
    Write-Host 'Sysmon da cai xong.'
}

# 2) Service phai dang Running
if (-not $svc) {
    Write-Error 'Khong tim thay service Sysmon sau khi cai.'
    exit 1
}
if ($svc.State -ne 'Running') {
    try { Start-Service -Name $svc.Name } catch {
        Write-Error ("Khong khoi dong duoc service Sysmon: {0}" -f $_.Exception.Message)
        exit 1
    }
    Start-Sleep -Seconds 2
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='Sysmon64' OR Name='Sysmon'" | Select-Object -First 1
}
if ($svc.State -ne 'Running') {
    Write-Error 'Service Sysmon khong o trang thai Running.'
    exit 1
}
Write-Host 'Service Sysmon dang chay (Running).'

# 3) Verify co event moi: tao tien trinh vo hai roi kiem tra EID 1 xuat hien
$checkFrom = (Get-Date).AddSeconds(-5)
Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\cmd.exe') -ArgumentList '/c', 'exit' -WindowStyle Hidden
Start-Sleep -Seconds 3
$newEvents = @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = 1; StartTime = $checkFrom } -ErrorAction SilentlyContinue)
if ($newEvents.Count -gt 0) {
    Write-Host ("OK: co {0} event EID 1 moi duoc ghi sau buoc verify." -f $newEvents.Count)
} else {
    Write-Warning 'Chua thay event EID 1 moi. Tien trinh thuong tao event lien tuc - neu canh bao nay lap lai, chay lai setup.ps1 hoac kiem tra "sysmon64.exe -c".'
}

# 4) Ghi setup-info.json (dung de dinh kem config hash vao metadata; KHONG gui file nay di)
$exePath = ($svc.PathName -split ' -')[0].Trim('"')
$ver = 'unknown'
try { $ver = (Get-Item -LiteralPath $exePath).VersionInfo.FileVersion } catch { }
$configHash = ''
if (Test-Path -LiteralPath $ConfigPath) {
    $configHash = (Get-FileHash -LiteralPath $ConfigPath -Algorithm SHA256).Hash.ToLower()
}
$info = [ordered]@{
    installed_at_utc   = [DateTime]::UtcNow.ToString('o')
    installed_by_setup = $installedBySetup
    service            = $svc.Name
    sysmon_version     = $ver
    config_path        = $ConfigPath
    config_sha256      = $configHash
    note               = 'File nay o lai tren may ban; KHONG gui di khi nop bai (co the chua ten may).'
}
$info | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutDir 'setup-info.json') -Encoding UTF8

Write-Host ''
Write-Host 'Setup hoan tat. Cac buoc tiep:'
Write-Host '  1. Dung may binh thuong 2-3 ngay.'
Write-Host '  2. .\collect.ps1 -Days 3'
Write-Host '  3. python anonymize.py --in .\collected-raw --out .\collected-anon --dry-run'
