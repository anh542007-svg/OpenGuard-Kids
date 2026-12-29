# Upgrade the previously installed lab service, keeping its enrollment and cache in ProgramData.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

# Frozen Agent may live under dist; anchor local TLS enrollment to this script's project directory.
# Keep an explicitly configured server data directory and leave LAN profile selection to the Agent.
if ([string]::IsNullOrWhiteSpace($env:OGK_DATA)) {
    $env:OGK_DATA = Join-Path $PSScriptRoot '.lab'
}

$admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $admin.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Hay mo bang quyen Administrator (chuot phai -> Run as administrator).'
}

$dupFiles = @(Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File -Filter '* (*)*' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match ' \(\d+\)\.' } | Select-Object -First 3)
if ($dupFiles.Count -gt 0) {
    throw ('Phat hien tep bi copy trung lap ten trong thu muc OGK-MayTre (vi du: ' + $dupFiles[0].Name + '). Hay XOA thu muc OGK-MayTre cu va giai nen/copy lai ban sach.')
}

$installed = Join-Path $env:ProgramFiles 'OGK-Lab3'
$exe = Join-Path $installed 'OGKService.exe'
$source = if (Test-Path (Join-Path $PSScriptRoot 'bin\OGKService.exe')) {
    Join-Path $PSScriptRoot 'bin'
} elseif (Test-Path (Join-Path $PSScriptRoot 'dist\OGKService\OGKService.exe')) {
    Join-Path $PSScriptRoot 'dist\OGKService'
} else {
    throw 'Khong thay OGKService.exe trong bin\ hoac dist\OGKService\. Hay chay dong-goi-may-tre.cmd hoac build-service.cmd truoc.'
}

$service = Get-CimInstance Win32_Service -Filter "Name='OGKLab3'"
if ($null -eq $service -or $service.PathName.Trim('"') -ne $exe) {
    throw 'Expected an existing OGKLab3 installation in Program Files.'
}

$dnsActive = (Test-Path -LiteralPath 'HKLM:\SOFTWARE\OGKLabWebSession') -or
    (@(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'OGK-Web-Session-v1' }).Count -gt 0) -or
    (@(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses -contains '127.0.0.1' }).Count -gt 0)

if ($dnsActive) {
    $webSession = Join-Path $PSScriptRoot 'lab\web-session.ps1'
    if (Test-Path -LiteralPath $webSession -PathType Leaf) {
        Write-Output 'Dang khoi phuc DNS truoc khi cap nhat...'
        & $webSession -Restore
    }
}
if (Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.ServerAddresses -contains '127.0.0.1' }) {
    throw 'Restore the previous adapter DNS configuration first.'
}

if ($service.State -ne 'Stopped') {
    Write-Output 'Dang dung OGKLab3...'
    Stop-Service -Name OGKLab3 -ErrorAction Stop
    (Get-Service -Name OGKLab3).WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [timespan]::FromSeconds(20))
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
$stage = "$installed-new-$stamp"
$backup = "$installed-before-$stamp"
New-Item -ItemType Directory -Path $stage | Out-Null
icacls $stage /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not secure staging directory.' }
Copy-Item (Join-Path $source '*') -Destination $stage -Recurse -ErrorAction Stop
# Keep web-session launchers beside the installed Agent, including rollback.
New-Item -ItemType Directory -Path (Join-Path $stage 'lab') -Force | Out-Null
foreach ($relative in @('13-loc-web.cmd', '14-khoi-phuc-dns.cmd', 'lab\web-session.ps1')) {
    $webFile = Join-Path $PSScriptRoot $relative
    if (-not (Test-Path -LiteralPath $webFile -PathType Leaf)) { throw "Missing OGK web-session file: $relative" }
    Copy-Item -LiteralPath $webFile -Destination (Join-Path $stage $relative) -Force -ErrorAction Stop
}
icacls $stage /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not grant Users read-execute ACL.' }
$data = Join-Path $env:ProgramData 'OGK-Lab3'
if (-not (Test-Path -LiteralPath $data -PathType Container)) {
    New-Item -ItemType Directory -Path $data -ErrorAction Stop | Out-Null
}
icacls $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not secure ProgramData directory.' }
Move-Item -LiteralPath $installed -Destination $backup
try {
    Move-Item -LiteralPath $stage -Destination $installed
} catch {
    Move-Item -LiteralPath $backup -Destination $installed
    throw
}

$sourceCli = Join-Path $source 'OGKAgent.exe'
$installedTray = Join-Path $installed 'OGKAgent.exe'
$pythonExe = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$identityFile = Join-Path $data 'identity.bin'
if (-not (Test-Path -LiteralPath $identityFile -PathType Leaf)) {
    Write-Output 'Thiet bi chua ghep cap (hoac da xoa du lieu sau khi thu hoi). Tien hanh ghep cap lai cho dich vu OGKLab3...'
    foreach ($stale in @('wipe.bin', 'wipe.tmp', 'new.bin', 'tray.token', 'cache.db', 'cache.db-wal', 'cache.db-shm', 'cache.db-journal')) {
        $p = Join-Path $data $stale
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
    }
    if (Test-Path -LiteralPath $sourceCli -PathType Leaf) {
        & $sourceCli setup-service
    } elseif (Test-Path -LiteralPath $installedTray -PathType Leaf) {
        & $installedTray setup-service
    } elseif (Test-Path -LiteralPath $pythonExe -PathType Leaf) {
        & $pythonExe -m agent.lab3 setup-service
    } else {
        throw 'Khong thay OGKAgent.exe hoac .venv de ghep cap lai thiet bi.'
    }
    if ($LASTEXITCODE -ne 0) { throw 'Ghep cap lai thiet bi that bai.' }
}

icacls $data /grant '*S-1-5-32-545:(X)' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Users directory traversal ACL failed.' }
if (Test-Path -LiteralPath "$data\tray.token") {
    icacls "$data\tray.token" /grant '*S-1-5-32-545:R' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Users tray.token ACL failed.' }
}
if (Test-Path -LiteralPath "$data\tls.pem") {
    icacls "$data\tls.pem" /grant '*S-1-5-32-545:R' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Users tls.pem ACL failed.' }
}
if (Test-Path -LiteralPath $installedTray -PathType Leaf) {
    $escExe = [System.Security.SecurityElement]::Escape($installedTray)
    $escDir = [System.Security.SecurityElement]::Escape($installed)
    $taskXml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
    <SessionStateChangeTrigger><Enabled>true</Enabled><StateChange>ConsoleConnect</StateChange></SessionStateChangeTrigger>
    <SessionStateChangeTrigger><Enabled>true</Enabled><StateChange>RemoteConnect</StateChange></SessionStateChangeTrigger>
    <SessionStateChangeTrigger><Enabled>true</Enabled><StateChange>SessionUnlock</StateChange></SessionStateChangeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Users"><GroupId>S-1-5-32-545</GroupId><RunLevel>LeastPrivilege</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Users">
    <Exec><Command>$escExe</Command><Arguments>tray</Arguments><WorkingDirectory>$escDir</WorkingDirectory></Exec>
  </Actions>
</Task>
"@
    Register-ScheduledTask -TaskName 'OGKLab3-Tray' -Xml $taskXml -Force | Out-Null
}

Set-Service -Name OGKLab3 -StartupType Automatic
Start-Service -Name OGKLab3
Write-Output "Updated. Previous executable directory: $backup"
Write-Output 'Da cap nhat va bat lai OGKLab3 (da cap nhat khay da phien OGKLab3-Tray). Hay mo lai 2-MO-KHAY-OGK.cmd trong vong 60 giay.'
