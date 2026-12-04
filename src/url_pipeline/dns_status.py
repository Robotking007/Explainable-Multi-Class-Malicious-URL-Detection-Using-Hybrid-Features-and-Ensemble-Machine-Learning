"""Check URL hostname resolution without opening the page."""

from ipaddress import ip_address

import dns.exception
import dns.resolver


def hostname_dns_status(hostname: str) -> str:
    try:
        ip_address(hostname)
    except ValueError:
        pass
    else:
        return "literal_ip"

    for record in ("A", "AAAA"):
        try:
            dns.resolver.resolve(hostname, record, search=False, lifetime=1.5)
        except dns.resolver.NXDOMAIN:
            return "nxdomain"
        except dns.resolver.NoAnswer:
            continue
        except (dns.exception.DNSException, UnicodeError):
            return "unavailable"
        else:
            return "resolved"
    return "no_address"
