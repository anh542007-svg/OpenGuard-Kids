"""Select a reachable DNS server from Windows' connected interfaces."""
import ipaddress
import subprocess

from dnslib import DNSRecord, DNSError, QTYPE, RCODE

DISCOVER = """
$ErrorActionPreference = 'Stop'
$interfaces = Get-NetIPInterface | Where-Object ConnectionState -eq 'Connected' |
    Sort-Object InterfaceMetric, InterfaceIndex
foreach ($i in $interfaces) {
    foreach ($addr in (Get-DnsClientServerAddress -InterfaceIndex $i.InterfaceIndex -AddressFamily $i.AddressFamily).ServerAddresses) {
        if ($addr -like 'fe80:*' -and $addr -notlike '*%*') { "$addr%$($i.InterfaceIndex)" }
        else { $addr }
    }
}
"""


def select(saved=None):
    try:
        result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", DISCOVER],
                                capture_output=True, timeout=10, check=True)
        candidates = result.stdout.decode("ascii", errors="ignore").splitlines()
    except (OSError, subprocess.SubprocessError):
        candidates = []
    if saved:
        candidates.append(saved)
    for value in dict.fromkeys(line.strip() for line in candidates):
        try:
            address = ipaddress.ip_address(value)
            effective = getattr(address, "ipv4_mapped", None) or address
            if effective.is_loopback or effective.is_multicast or effective.is_unspecified:
                continue
            query = DNSRecord.question("www.khanacademy.org.")
            reply = DNSRecord.parse(query.send(value, 53, timeout=1.5, ipv6=address.version == 6))
            if (reply.header.qr and reply.header.id == query.header.id and reply.q == query.q
                    and reply.header.rcode == RCODE.NOERROR and any(rr.rtype == QTYPE.A for rr in reply.rr)):
                return value
        except (ValueError, OSError, DNSError):
            continue
    return None
