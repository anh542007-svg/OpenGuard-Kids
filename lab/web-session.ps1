#Requires -RunAsAdministrator
param([switch]$Restore, [int]$WatchOwner, [string]$SessionId)
$ErrorActionPreference = 'Stop'
$tag = 'OGK-Web-Session-v1'
# Only an administrator can write HKLM. Record ownership before each change.
$state = 'HKLM:\SOFTWARE\OGKLabWebSession'
$products = @('Google\Chrome','Microsoft\Edge')
$nonLoopback = @('0.0.0.0-126.255.255.255','128.0.0.0-255.255.255.255','::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
$publicDnsBypass = @(
    '8.8.8.8','8.8.4.4','1.1.1.1','1.0.0.1','9.9.9.9','149.112.112.112',
    '208.67.222.222','208.67.220.220','94.140.14.14','94.140.15.15',
    '2001:4860:4860::8888','2001:4860:4860::8844','2606:4700:4700::1111','2606:4700:4700::1001'
)
function Restore-Session {
    foreach ($rule in @(Get-DnsClientNrptRule | Where-Object Comment -eq $tag)) {
        Remove-DnsClientNrptRule -Name $rule.Name -Force
    }
    Get-NetFirewallRule -Group $tag -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $state) {
        $markers = Get-Item -LiteralPath $state
        foreach ($product in $products) {
            $key = "HKLM:\SOFTWARE\Policies\$product"
            foreach ($name in @('DnsOverHttpsMode','BuiltInDnsClientEnabled')) {
                $marker = ($product.Replace('\','-') + '-' + $name)
                if ($markers.GetValue($marker, $null) -eq 1 -and (Test-Path -LiteralPath $key)) {
                    $value = (Get-Item -LiteralPath $key).GetValue($name, $null)
                    $expected = if ($name -eq 'DnsOverHttpsMode') { 'off' } else { '0' }
                    if ($null -ne $value -and [string]$value -eq $expected) {
                        Remove-ItemProperty -Path $key -Name $name
                    }
                }
            }
        }
        Remove-Item $state
    }
    Clear-DnsClientCache
}
function Enable-DnsFirewall([object]$agentInfo) {
    $fwSvc = Get-Service -Name mpssvc -ErrorAction SilentlyContinue
    if (-not $fwSvc -or $fwSvc.Status -ne 'Running') {
        Write-Warning 'Windows Firewall (mpssvc) chua chay; chi ap dung NRPT va chinh sach trinh duyet.'
        return $false
    }
    # Always block outbound DNS-over-TLS (TCP 853) so apps cannot bypass local DNS over DoT.
    New-NetFirewallRule -DisplayName 'OGK Block DoT 853' -Group $tag -Direction Outbound -Action Block -Protocol TCP -RemotePort 853 -RemoteAddress $nonLoopback -Profile Any -ErrorAction Stop | Out-Null
    $coreSession = -1
    if ($agentInfo.core_pid) {
        $coreProc = Get-Process -Id ([int]$agentInfo.core_pid) -ErrorAction SilentlyContinue
        if ($coreProc) { $coreSession = [int]$coreProc.SessionId }
    }
    # In Windows Service mode (Session 0 / LocalSystem), block direct UDP/TCP 53 for Interactive Users (S-1-5-4)
    # without blocking OGKService.exe running in Session 0.
    if ($coreSession -eq 0) {
        try {
            New-NetFirewallRule -DisplayName 'OGK Block Direct DNS UDP 53' -Group $tag -Direction Outbound -Action Block -Protocol UDP -RemotePort 53 -RemoteAddress $nonLoopback -LocalUser 'O:LSD:(A;;CC;;;IU)' -Profile Any -ErrorAction Stop | Out-Null
            New-NetFirewallRule -DisplayName 'OGK Block Direct DNS TCP 53' -Group $tag -Direction Outbound -Action Block -Protocol TCP -RemotePort 53 -RemoteAddress $nonLoopback -LocalUser 'O:LSD:(A;;CC;;;IU)' -Profile Any -ErrorAction Stop | Out-Null
            return $true
        } catch {
            Get-NetFirewallRule -Group $tag -ErrorAction SilentlyContinue | Where-Object DisplayName -like 'OGK Block Direct DNS*' | Remove-NetFirewallRule -ErrorAction SilentlyContinue
        }
    }
    # Fallback (Demo mode or restricted Firewall profile): block common public bypass DNS IPs except active upstream.
    $upstreamIp = ([string]$agentInfo.upstream).Split('%')[0]
    $targets = @($publicDnsBypass | Where-Object { $_ -ne $upstreamIp })
    if ($targets.Count -gt 0) {
        New-NetFirewallRule -DisplayName 'OGK Block Public DNS UDP 53' -Group $tag -Direction Outbound -Action Block -Protocol UDP -RemotePort 53 -RemoteAddress $targets -Profile Any -ErrorAction Stop | Out-Null
        New-NetFirewallRule -DisplayName 'OGK Block Public DNS TCP 53' -Group $tag -Direction Outbound -Action Block -Protocol TCP -RemotePort 53 -RemoteAddress $targets -Profile Any -ErrorAction Stop | Out-Null
    }
    return $true
}
function Get-AgentInfo {
    foreach ($path in @("$env:LOCALAPPDATA\OGK-Step3\tray.token","$env:PROGRAMDATA\OGK-Lab3\tray.token")) {
        if (Test-Path $path) {
            $headers = @{Authorization = 'Bearer ' + [IO.File]::ReadAllText($path).Trim()}
            try {
                return Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:18743/metrics' -Headers $headers -Body '{}' -ContentType 'application/json' -TimeoutSec 3
            } catch { continue }
        }
    }
    throw 'Khong lien lac duoc core. Mo server va khay OGK ban moi tren cung may va tai khoan.'
}
function Read-Canary {
    $answers = [System.Net.Dns]::GetHostAddresses('duong-dns.ogk.test.')
    if (@($answers | Where-Object IPAddressToString -eq '192.0.2.53').Count -eq 0) { throw 'Sai tuyen DNS Windows.' }
}
# Serialize rollback with a new activation, including after a console window closes.
$guard = [System.Threading.Mutex]::new($false, 'Global\OGKLabWebSessionLock')
function Enter-Guard {
    try { $null = $guard.WaitOne() } catch [System.Threading.AbandonedMutexException] { }
}
function Restore-OwnedSession([string]$id) {
    Enter-Guard
    try {
        if (!$id -or ((Test-Path -LiteralPath $state) -and (Get-Item -LiteralPath $state).GetValue('SessionId') -eq $id)) {
            Restore-Session
        }
    } finally { $guard.ReleaseMutex() }
}
if ($WatchOwner) {
    $Host.UI.RawUI.WindowTitle = 'OGK - Tu dong khoi phuc DNS'
    Write-Host 'OGK se khoi phuc DNS khi cua so loc dong.'
    $owner = Get-Process -Id $WatchOwner -ErrorAction SilentlyContinue
    if ($owner -and (Test-Path -LiteralPath $state) -and (Get-Item -LiteralPath $state).GetValue('SessionId') -eq $SessionId) {
        New-ItemProperty $state -Name 'WatchReady' -Value 1 -PropertyType DWord | Out-Null
        $owner.WaitForExit()
    }
    Restore-OwnedSession $SessionId
    return
}
if ($Restore) {
    Restore-OwnedSession
    Write-Host 'Da khoi phuc DNS, tuong lua va chinh sach trinh duyet cua phien OGK.'
    return
}
if ((Test-Path $state) -or @(Get-DnsClientNrptRule | Where-Object Comment -eq $tag).Count -or @(Get-NetFirewallRule -Group $tag -ErrorAction SilentlyContinue).Count) {
    throw 'Phien cu dang mo. Dung phim Q tai phien do. Neu da dong bat thuong, chay 14-khoi-phuc-dns.cmd.'
}
$info = Get-AgentInfo
if (!$info.system_dns_ready) { throw 'OGK chua nghe tren UDP/TCP 53. Kiem tra cong 53 va khoi dong lai agent ban moi.' }
if ($info.paused) { throw 'Hay bam Tiep tuc trong dashboard truoc khi do loc web.' }
if (@(Get-DnsClientNrptPolicy -Effective | Where-Object Namespace).Count -or @(Get-DnsClientNrptRule | Where-Object Namespace).Count) {
    throw 'May da co quy tac DNS rieng (VPN/to chuc). Dung may lab khong co quy tac xung dot.'
}
# Check loopback, active SafeSearch and upstream connectivity before changing the DNS route.
$direct = @(Resolve-DnsName 'duong-dns.ogk.test.' -Type A -Server 127.0.0.1 -DnsOnly)
if ($direct.IPAddress -notcontains '192.0.2.53') { throw 'DNS 53 chua duoc OGK phuc vu.' }
$google = @(Resolve-DnsName 'www.google.com.' -Type A -Server 127.0.0.1 -DnsOnly)
if ($google.IPAddress -notcontains '216.239.38.120') { throw 'Luat chua co hieu luc. Kiem tra khay va trang thai tam nghi/het han.' }
$school = @(Resolve-DnsName 'www.khanacademy.org.' -Type A -Server 127.0.0.1 -DnsOnly | Where-Object IPAddress)
if (!$school.Count) { throw 'DNS nguon khong tra dia chi cho mien giao duc. Chua doi DNS Windows.' }
$session = [guid]::NewGuid().ToString()
$fwActive = $false
Enter-Guard
try {
    New-Item $state -ErrorAction Stop | Out-Null
    New-ItemProperty $state -Name 'SessionId' -Value $session | Out-Null
    $argsForWatch = '-NoProfile -ExecutionPolicy Bypass -File "' + $PSCommandPath + '" -WatchOwner ' + $PID + ' -SessionId ' + $session
    $watch = Start-Process -FilePath "$PSHOME\powershell.exe" -ArgumentList $argsForWatch -WindowStyle Minimized -PassThru
    for ($i = 0; $i -lt 100; $i++) {
        if ((Get-Item -LiteralPath $state).GetValue('WatchReady') -eq 1) { break }
        if ($watch.HasExited) { throw 'Cua so khoi phuc DNS chua san sang.' }
        Start-Sleep -Milliseconds 100
    }
    if ((Get-Item -LiteralPath $state).GetValue('WatchReady') -ne 1) { throw 'Het thoi gian cho bo khoi phuc DNS.' }
    foreach ($product in $products) {
        $key = "HKLM:\SOFTWARE\Policies\$product"
        if (!(Test-Path $key)) { New-Item $key -Force | Out-Null }
        foreach ($name in @('DnsOverHttpsMode','BuiltInDnsClientEnabled')) {
            $value = if ($name -eq 'DnsOverHttpsMode') { 'off' } else { 0 }
            $type = if ($name -eq 'DnsOverHttpsMode') { 'String' } else { 'DWord' }
            $old = (Get-Item -LiteralPath $key).GetValue($name, $null)
            if ($null -ne $old) {
                if ([string]$old -ne [string]$value) { throw "Chinh sach $product / $name dang duoc quan ly voi gia tri khac." }
                continue
            }
            New-ItemProperty $state ($product.Replace('\','-') + '-' + $name) -Value 1 -PropertyType DWord | Out-Null
            New-ItemProperty $key $name -Value $value -PropertyType $type | Out-Null
        }
    }
    Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -Comment $tag
    $fwActive = Enable-DnsFirewall $info
 } catch {
    Restore-OwnedSession $session
    throw
} finally { $guard.ReleaseMutex() }
try {
    Clear-DnsClientCache
    $routed = $false
    for ($i = 0; $i -lt 8; $i++) {
        try { Read-Canary; $routed = $true; break } catch { Start-Sleep -Milliseconds 500; Clear-DnsClientCache }
    }
    if (!$routed) { throw 'Windows khong dung DNS OGK. Dang khoi phuc cau hinh.' }
    $schoolAfter = @(Resolve-DnsName 'www.khanacademy.org.' -Type A -Server 127.0.0.1 -DnsOnly -ErrorAction SilentlyContinue | Where-Object IPAddress)
    if (!$schoolAfter.Count) { throw 'Tuong lua DNS chan nham luong phan giai nguon. Dang khoi phuc cau hinh.' }
    if ($fwActive) {
        Write-Host 'DNS WINDOWS -> OGK OK (da bat tuong lua chan ro ri DNS 53/853). Thoat han va mo lai Edge hoac Chrome. Nhan Q de khoi phuc.'
    } else {
        Write-Host 'DNS WINDOWS -> OGK OK. Thoat han va mo lai Edge hoac Chrome. Nhan Q de khoi phuc.'
    }
    $last = ''
    $checkAt = [datetime]::UtcNow
    while ($true) {
        if ($watch.HasExited) { throw 'Bo khoi phuc da dong. Ket thuc phien loc.' }
        $info = Get-AgentInfo
        if (!$info.system_dns_ready) { throw 'DNS OGK da dung.' }
        $stamp = "$($info.version) / $($info.web_mode) / paused=$($info.paused)"
        if ([datetime]::UtcNow -ge $checkAt) {
            Read-Canary
            $checkAt = [datetime]::UtcNow.AddSeconds(15)
        }
        if ($last -ne $stamp) {
            Clear-DnsClientCache
            Write-Host "Chinh sach: $stamp"
            $last = $stamp
        }
        if ([Console]::KeyAvailable -and [Console]::ReadKey($true).Key -eq 'Q') { break }
        Start-Sleep -Seconds 1
    }
} catch {
    Write-Warning ('Phien loc web gap loi: ' + $_.Exception.Message)
    throw
} finally {
    Restore-OwnedSession $session
    Write-Host 'Da khoi phuc cau hinh mang.'
}