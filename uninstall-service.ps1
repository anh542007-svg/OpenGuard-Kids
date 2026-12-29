# Authorized uninstall of the OGK Windows lab service, from an elevated PowerShell.
# Only touches the specifically named service and the OGK-Lab3 directories.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Set-Location $PSScriptRoot

$admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Hay mo PowerShell bang Run as administrator.'
}
$service = Get-CimInstance Win32_Service -Filter "Name='OGKLab3'" -ErrorAction Stop
if (-not $service) { throw 'Khong co Windows Service OGKLab3. Neu chi chay 3-agent.cmd, dung 10-dat-lai-agent.cmd -> 1.' }
$installed = Join-Path $env:ProgramFiles 'OGK-Lab3'
$data = Join-Path $env:ProgramData 'OGK-Lab3'
$expectedExe = Join-Path $installed 'OGKService.exe'
if ($service.PathName.Trim().Trim('"') -ine $expectedExe) {
    throw ("Duong dan Windows Service khong dung cua OGK-Lab3: " + $service.PathName)
}

$cliExe = $null
foreach ($candidate in @(
    (Join-Path $PSScriptRoot 'bin\OGKAgent.exe'),
    (Join-Path $PSScriptRoot 'dist\OGKService\OGKAgent.exe')
)) {
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        $cliExe = $candidate
        break
    }
}
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not $cliExe -and -not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw 'Thieu OGKAgent.exe hoac .venv\Scripts\python.exe de xac thuc go.'
}

Write-Host 'Chi go Service OGKLab3 va cac thu muc ProgramFiles/OGK-Lab3, ProgramData/OGK-Lab3.'
Write-Host 'Ban can nhap tai khoan/mat khau phu huynh de thu hoi thiet bi tren server truoc khi dung dich vu.'
if ((Read-Host 'Nhap GO OGK SERVICE de xac nhan') -cne 'GO OGK SERVICE') {
    Write-Host 'Da huy.'
    return
}

# Authorize and revoke on server BEFORE stopping OGKLab3 or changing DNS rules.
if ($cliExe) {
    & $cliExe uninstall --service --authorize-only --yes
} else {
    & $python -m agent.maintenance uninstall --service --authorize-only --yes
}
if ($LASTEXITCODE -ne 0) {
    throw 'Chua xac thuc duoc phu huynh hoac chua thu hoi duoc thiet bi. Dich vu OGKLab3 van dang hoat dong.'
}

if ($service.State -ne 'Stopped') {
    Write-Host 'Dang dung Windows Service OGKLab3...'
    Stop-Service -Name OGKLab3 -ErrorAction Stop
    (Get-Service -Name OGKLab3).WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [timespan]::FromSeconds(20))
}

$dnsActive = (Test-Path -LiteralPath 'HKLM:\SOFTWARE\OGKLabWebSession') -or
    (@(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'OGK-Web-Session-v1' }).Count -gt 0)
if ($dnsActive) {
    $webSession = Join-Path $PSScriptRoot 'lab\web-session.ps1'
    if (Test-Path -LiteralPath $webSession -PathType Leaf) {
        Write-Host 'Dang tu dong khoi phuc DNS...'
        & $webSession -Restore
    }
}

if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\OGKLabWebSession') {
    throw 'Phien loc DNS OGK van dang bat. Hay chay 14-khoi-phuc-dns.cmd (Run as administrator) truoc.'
}
if (@(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'OGK-Web-Session-v1' }).Count -gt 0) {
    throw 'Con quy tac NRPT OGK. Hay khoi phuc DNS truoc.'
}
if (Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses -contains '127.0.0.1' }) {
    throw 'Card mang van dung DNS 127.0.0.1. Hay khoi phuc DNS card mang thu cong truoc.'
}

if ($cliExe) {
    & $cliExe uninstall --service --finish-only
} else {
    & $python -m agent.maintenance uninstall --service --finish-only
}
if ($LASTEXITCODE -ne 0) { throw 'Chua xoa duoc du lieu cuc bo sau khi thu hoi.' }

Unregister-ScheduledTask -TaskName 'OGKLab3-Tray' -Confirm:$false -ErrorAction SilentlyContinue

& sc.exe delete OGKLab3
if ($LASTEXITCODE -ne 0) { throw 'Khong xoa duoc Windows Service. Can kiem tra Service Control Manager.' }
foreach ($dir in @($data,$installed)) {
    if (Test-Path -LiteralPath $dir) {
        $item = Get-Item -LiteralPath $dir -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw ("Khong xoa duong dan reparse point: " + $dir)
        }
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction Stop
    }
}
Write-Host 'DA GO OGKLab3 VA XOA DU LIEU CUC BO CUA DICH VU.' -ForegroundColor Green
Write-Host 'Neu service con hien trong Services, hay khoi dong lai Windows (SCM co the cho xoa).'
Write-Host 'Khong xoa .lab/server, khong xoa code, khong xoa sao luu ProgramFiles co ten -before-.'
