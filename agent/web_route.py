"""Read-only check: is the Windows resolver reaching OGK's local DNS service?

The synthetic .test answer is produced only by the OGK proxy. An open
127.0.0.1:53 port alone does NOT prove that Windows and browsers use it.
"""
import socket

CANARY = "duong-dns.ogk.test."
CANARY_IP = "192.0.2.53"


def windows_route_ok():
    """Resolve through the OS resolver, *not* a direct DNS request to 127.0.0.1.

    A failed lookup must never be interpreted as successful filtering. This
    check is advisory: a browser using its own DoH/VPN can still bypass it.
    """
    try:
        addresses = socket.getaddrinfo(CANARY, 0, family=socket.AF_INET,
                                       type=socket.SOCK_STREAM)
    except (OSError, ValueError):
        return False
    return any(entry[4][0] == CANARY_IP for entry in addresses)
