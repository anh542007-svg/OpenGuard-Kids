# Inventory of lab controls. Reads settings and emits JSON without network addresses or account names.
$ErrorActionPreference = 'Stop'
$online = @(Get-NetAdapter | Where-Object Status -eq 'Up')
$adapters = @(foreach ($interface in $online) {
    $v4 = @((Get-DnsClientServerAddress -InterfaceIndex $interface.ifIndex -AddressFamily IPv4).ServerAddresses)
    $v6 = @((Get-DnsClientServerAddress -InterfaceIndex $interface.ifIndex -AddressFamily IPv6).ServerAddresses)
    [pscustomobject]@{
        IPv4DnsCount = $v4.Count
        IPv4UsesOgk = $v4 -contains '127.0.0.1'
        IPv4HasAnotherResolver = @($v4 | Where-Object { $_ -and $_ -ne '127.0.0.1' }).Count -gt 0
        IPv6DnsCount = $v6.Count
    }
})
$browser = @{}
foreach ($product in @('Google\Chrome','Microsoft\Edge')) {
    $entries = @{}
    foreach ($hive in @('HKLM','HKCU')) {
        $path = "${hive}:\SOFTWARE\Policies\$product"
        $value = if (Test-Path -LiteralPath $path) {
            (Get-Item -LiteralPath $path).GetValue('DnsOverHttpsMode', $null)
        }
        $entries[$hive] = if ($value -in @('off','automatic','secure')) { $value } else { 'unset-or-unrecognized' }
    }
    $browser[$product] = $entries
}
$service = Get-Service -Name OGKLab3 -ErrorAction SilentlyContinue
[pscustomobject]@{
    adapters = $adapters
    managed_browser_policy = $browser
    windows_service = if ($null -eq $service) { 'not-installed' } else { [string]$service.Status }
} | ConvertTo-Json -Depth 5
