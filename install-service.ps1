# Run from an elevated PowerShell on a Windows lab machine.
param([string]$TrayAccount = '')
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

if (-not [string]::IsNullOrWhiteSpace($TrayAccount)) {
    $account = [System.Security.Principal.NTAccount]::new($TrayAccount.Trim())
    $sid = $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
} else {
    $sid = $null
}

$source = if (Test-Path (Join-Path $PSScriptRoot 'bin\OGKService.exe')) {
    Join-Path $PSScriptRoot 'bin'
} elseif (Test-Path (Join-Path $PSScriptRoot 'dist\OGKService\OGKService.exe')) {
    Join-Path $PSScriptRoot 'dist\OGKService'
} else {
    throw 'Khong thay OGKService.exe trong bin\ hoac dist\OGKService\. Hay chay dong-goi-may-tre.cmd hoac build-service.cmd truoc.'
}

$cliExe = Join-Path $source 'OGKAgent.exe'
$pythonExe = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $cliExe -PathType Leaf) -and -not (Test-Path -LiteralPath $pythonExe -PathType Leaf)) {
    throw 'Khong thay OGKAgent.exe hoac .venv\Scripts\python.exe de ghep thiet bi.'
}

$dest = Join-Path $env:ProgramFiles 'OGK-Lab3'
$data = Join-Path $env:ProgramData 'OGK-Lab3'
if ((Test-Path $dest) -or (Test-Path $data)) {
    throw 'Thu muc OGK-Lab3 da ton tai. Neu da cai roi, dung update-service.ps1 (hoac go ban cu truoc).'
}

function Protect-Directory($path) {
    New-Item -ItemType Directory -Path $path -ErrorAction Stop | Out-Null
    icacls $path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'ACL setup failed' }
}

$createdDest = $false
$createdData = $false
try {
    Protect-Directory $dest
    $createdDest = $true
    Protect-Directory $data
    $createdData = $true

    Copy-Item (Join-Path $source '*') $dest -Recurse -ErrorAction Stop
    # Keep web-session launchers beside the installed Agent, including rollback.
    New-Item -ItemType Directory -Path (Join-Path $dest 'lab') -Force | Out-Null
    foreach ($relative in @('13-loc-web.cmd', '14-khoi-phuc-dns.cmd', 'lab\web-session.ps1')) {
        $webFile = Join-Path $PSScriptRoot $relative
        if (-not (Test-Path -LiteralPath $webFile -PathType Leaf)) { throw "Missing OGK web-session file: $relative" }
        Copy-Item -LiteralPath $webFile -Destination (Join-Path $dest $relative) -Force -ErrorAction Stop
    }
    icacls $dest /grant '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Users execute ACL failed' }

    if (Test-Path -LiteralPath $cliExe -PathType Leaf) {
        & $cliExe setup-service
    } else {
        & $pythonExe -m agent.lab3 setup-service
    }
    if ($LASTEXITCODE -ne 0) { throw 'Enrollment failed' }

    icacls $data /grant '*S-1-5-32-545:(X)' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Directory traversal ACL failed' }
    icacls "$data\tray.token" /grant '*S-1-5-32-545:R' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Tray ACL failed' }
    icacls "$data\tls.pem" /grant '*S-1-5-32-545:R' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Public certificate ACL failed' }
    if ($sid) {
        icacls $data /grant "*${sid}:(X)" | Out-Null
        icacls "$data\tray.token" /grant "*${sid}:R" | Out-Null
        icacls "$data\tls.pem" /grant "*${sid}:R" | Out-Null
    }

    $exe = Join-Path $dest 'OGKService.exe'
    New-Service -Name OGKLab3 -DisplayName 'OGK - Dong hanh cung em' -BinaryPathName ('"' + $exe + '"') -StartupType Automatic | Out-Null
    sc.exe failure OGKLab3 reset= 86400 actions= restart/5000 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'SCM recovery configuration failed' }

    $installedTray = Join-Path $dest 'OGKAgent.exe'
    if (Test-Path -LiteralPath $installedTray -PathType Leaf) {
        $escExe = [System.Security.SecurityElement]::Escape($installedTray)
        $escDir = [System.Security.SecurityElement]::Escape($dest)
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
} catch {
    Unregister-ScheduledTask -TaskName 'OGKLab3-Tray' -Confirm:$false -ErrorAction SilentlyContinue
    if ($createdDest -and (Test-Path -LiteralPath $dest)) { Remove-Item -LiteralPath $dest -Recurse -Force -ErrorAction SilentlyContinue }
    if ($createdData -and (Test-Path -LiteralPath $data)) { Remove-Item -LiteralPath $data -Recurse -Force -ErrorAction SilentlyContinue }
    throw
}

Start-Service -Name OGKLab3
Write-Output 'Da cai xong va bat OGKLab3 (da dang ky khay da phien OGKLab3-Tray). Mo 2-MO-KHAY-OGK.cmd trong vong 60 giay.'
