# Local reset is always performed in the ORIGINAL interactive Windows account.
# Elevation is used only for restoring OGK-owned machine-wide DNS settings.
param([ValidateSet('Demo','Service')][string]$Mode='Demo')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$projectRoot = Split-Path -Parent $PSScriptRoot
$restoreScript = Join-Path $PSScriptRoot 'web-session.ps1'
$tag = 'OGK-Web-Session-v1'

function Is-Administrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Run-AdminScript([string]$scriptPath,[string]$arguments) {
    if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
        throw "Khong tim thay script: $scriptPath"
    }
    if (Is-Administrator) {
        if ($arguments -eq '-Restore') {
            & $scriptPath -Restore
        } else {
            throw 'Tham so quan tri khong duoc ho tro.'
        }
        if (-not $?) { throw "Script quyen admin that bai: $scriptPath" }
        return
    }
    Write-Host 'Windows se hoi quyen quan tri UAC de hoan tat thao tac...' -ForegroundColor Yellow
    $argsText = '-NoProfile -ExecutionPolicy Bypass -File "' + $scriptPath + '" ' + $arguments
    $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $argsText -Verb RunAs -Wait -PassThru -ErrorAction Stop
    if ($proc.ExitCode -ne 0) { throw 'Khong the thuc hien thao tac quan tri. Chua xoa du lieu Agent.' }
}

function Restore-OgkDnsIfNeeded {
    $state = Test-Path -LiteralPath 'HKLM:\SOFTWARE\OGKLabWebSession'
    $rules = @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { $_.Comment -eq $tag })
    if ($state -or $rules.Count -gt 0) {
        Write-Host 'Dang khoi phuc cac quy tac DNS/Chrome/Edge do OGK tao...' -ForegroundColor Cyan
        Run-AdminScript $restoreScript '-Restore'
        $remaining = @(Get-DnsClientNrptRule -ErrorAction Stop | Where-Object { $_.Comment -eq $tag })
        if ((Test-Path -LiteralPath 'HKLM:\SOFTWARE\OGKLabWebSession') -or $remaining.Count -gt 0) {
            throw 'OGK van con quy tac DNS. Dung xoa Agent khi DNS chua duoc khoi phuc.'
        }
    } else {
        Write-Host 'Khong co phien DNS OGK dang cho khoi phuc.'
    }
}

function Get-DemoProcesses {
    # Match the exact OGK entry-point, not arbitrary python or browser processes.
    return @(Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" |
        Where-Object { $_.CommandLine -and $_.CommandLine -match '(?i)(?:^|\s)-m\s+agent\.lab3\s+(?:demo|core|tray)(?:\s|$)' })
}

function Remove-SafeOgkFolder([string]$folder,[string]$expectedParent,[string]$name) {
    $parentFull = [IO.Path]::GetFullPath($expectedParent).TrimEnd('\')
    $folderFull = [IO.Path]::GetFullPath($folder).TrimEnd('\')
    if ([string]::IsNullOrWhiteSpace($parentFull) -or
        -not $folderFull.StartsWith($parentFull + '\',[StringComparison]::OrdinalIgnoreCase) -or
        (Split-Path -Parent $folderFull) -ine $parentFull -or
        (Split-Path -Leaf $folderFull) -ine $name) {
        throw "Duong dan khong hop le, tu choi xoa: $folder"
    }
    if (-not (Test-Path -LiteralPath $folderFull)) { return $false }
    $item = Get-Item -LiteralPath $folderFull -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Khong tu dong xoa lien ket/reparse point: $folderFull"
    }
    if (-not $item.PSIsContainer) { throw "Khong phai thu muc OGK: $folderFull" }
    Remove-Item -LiteralPath $folderFull -Recurse -Force -ErrorAction Stop
    if (Test-Path -LiteralPath $folderFull) { throw "Khong xoa duoc $folderFull" }
    return $true
}

function Reset-Demo {
    $localApp = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
    if ([string]::IsNullOrWhiteSpace($localApp) -or -not (Test-Path -LiteralPath $localApp -PathType Container)) {
        throw 'Khong tim thay LOCALAPPDATA cua tai khoan Windows hien tai.'
    }
    $folder = Join-Path $localApp 'OGK-Step3'
    Write-Host "Du lieu DEMO se xoa: $folder" -ForegroundColor Yellow
    Write-Host 'Khong xoa server, tai khoan phu huynh, bao cao va ma nguon.'
    Write-Host 'Ban ghi thiet bi cu tren dashboard khong tu mat; phu huynh can ngat ghep thiet bi cu.'
    $confirmation = Read-Host 'Nhap XOA AGENT de xac nhan'
    if ($confirmation -cne 'XOA AGENT') { Write-Host 'Da huy. Khong xoa du lieu.'; return }

    $service = Get-Service -Name OGKLab3 -ErrorAction SilentlyContinue
    if ($service -and $service.Status -ne 'Stopped') {
        throw 'Windows Service OGKLab3 dang chay. Hay go dich vu bang lua chon 2 truoc, khong xoa du lieu nham.'
    }
    Restore-OgkDnsIfNeeded
    $processes = @(Get-DemoProcesses)
    foreach ($p in $processes) {
        Write-Host ("Dung tien trinh OGK demo PID {0}: {1}" -f $p.ProcessId,$p.CommandLine)
        Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop
    }
    if ($processes.Count -gt 0) { Start-Sleep -Milliseconds 1000 }
    if (@(Get-DemoProcesses).Count -gt 0) {
        throw 'Agent demo van dang chay. Dong cac cua so Agent va thu lai.'
    }

    $deleted = Remove-SafeOgkFolder $folder $localApp 'OGK-Step3'
    if ($deleted) { Write-Host 'DA XOA HOAN TOAN du lieu Agent demo cu.' -ForegroundColor Green }
    else { Write-Host 'Khong co du lieu Agent demo cu de xoa.' -ForegroundColor Green }

    # Legacy versions of 10-dat-lai-agent.cmd kept timestamped copies here.
    $oldBackups = @(Get-ChildItem -LiteralPath $localApp -Directory -Filter 'OGK-Step3-luu-*' -ErrorAction Stop |
        Where-Object { $_.Name -match '^OGK-Step3-luu-[0-9]{8}-[0-9]{6}-[0-9]{6}$' })
    if ($oldBackups.Count -gt 0) {
        Write-Host "Tim thay $($oldBackups.Count) thu muc sao luu OGK cu:" -ForegroundColor Yellow
        $oldBackups | ForEach-Object { Write-Host ('  ' + $_.FullName) }
        $removeBackup = Read-Host 'Nhap XOA SAO LUU neu muon xoa ca cac ban sao cu (Enter de giu)'
        if ($removeBackup -ceq 'XOA SAO LUU') {
            foreach ($item in $oldBackups) {
                $null = Remove-SafeOgkFolder $item.FullName $localApp $item.Name
            }
            Write-Host 'Da xoa nhung ban sao luu OGK cu da chon.' -ForegroundColor Green
        }
    }
    Write-Host 'Hoan tat. Mo 3-agent.cmd de ghep ma 8 ky tu moi.' -ForegroundColor Green
}

try {
    if ($Mode -eq 'Demo') { Reset-Demo }
    else {
        Write-Host 'Che do dich vu: se khoi phuc DNS, dung OGKLab3, thu hoi token bang tai khoan phu huynh va go file cai dat.'
        Write-Host 'Can server dang chay va mat khau phu huynh; khong xoa server.'
        $confirmation = Read-Host 'Nhap GO DICH VU de xac nhan'
        if ($confirmation -cne 'GO DICH VU') { Write-Host 'Da huy.'; exit 0 }
        Restore-OgkDnsIfNeeded
        # Close only the OGK service-tray UI, so it releases service token files.
        $serviceTrays = @(Get-DemoProcesses | Where-Object { $_.CommandLine -match '(?i)(?:^|\s)-m\s+agent\.lab3\s+tray(?:\s|$)' })
        foreach ($p in $serviceTrays) {
            Write-Host ("Dang dong OGK service tray PID {0}" -f $p.ProcessId)
            Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop
        }
        if ($serviceTrays.Count -gt 0) { Start-Sleep -Milliseconds 800 }
        $uninstaller = Join-Path $projectRoot 'uninstall-service.ps1'
        if (Is-Administrator) {
            & $uninstaller
            if (-not $?) { throw 'Go dich vu that bai.' }
        } else {
            Write-Host 'Dang mo PowerShell quan tri de go Windows Service...' -ForegroundColor Yellow
            $cmdArgs = '-NoProfile -ExecutionPolicy Bypass -NoExit -File "' + $uninstaller + '"'
            # -NoExit leaves the authenticated result/error visible for inspection.
            Write-Host 'Hay xem ket qua trong cua so quan tri, sau do dong cua so do de quay lai.'
            $null = Start-Process 'powershell.exe' -ArgumentList $cmdArgs -Verb RunAs -Wait -PassThru
            if ((Test-Path -LiteralPath (Join-Path $env:ProgramData 'OGK-Lab3')) -or
                (Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'OGK-Lab3'))) {
                throw 'Du lieu service van con. Kiem tra loi trong cua so quan tri va thu lai.'
            }
        }
    }
} catch {
    Write-Host ('LOI: ' + $_.Exception.Message) -ForegroundColor Red
    exit 1
}
