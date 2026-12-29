"""Optional DNS resolution checks for generated variants.

Off by default and only ever run when the user passes --check-dns. A
variant that resolves is registered and answering DNS - worth a closer
look. A variant that does not resolve is NOT thereby available for
registration (it may be registered without DNS records, reserved, or
premium-priced); availability requires a registrar/WHOIS/RDAP lookup,
which this tool deliberately does not perform.

Checks are sequential and rate-limited with a configurable delay
between queries so a monitoring run does not hammer resolvers. The
resolver is injectable so tests run fully offline with a mock.
"""

import socket
import time


def resolve(hostname):
    """Return a sorted list of IP addresses for *hostname* ([] if none)."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except (socket.gaierror, UnicodeError):
        return []
    addresses = sorted({info[4][0] for info in infos})
    return addresses


def check_variants(result, resolver=None, delay=0.2, sleep=time.sleep):
    """Annotate a generate() result in place with DNS resolution data.

    Each variant entry gains "dns": {"resolves": bool, "addresses": [...]}
    and the result gains a "dns_check" summary. *resolver* defaults to
    the real DNS resolver; tests pass a mock. *delay* seconds are slept
    between queries (not before the first) as a rate limit.
    """
    if delay < 0:
        raise ValueError("dns delay must not be negative")
    if resolver is None:
        resolver = resolve
    checked = 0
    resolving = 0
    for entries in result["variants"].values():
        for entry in entries:
            if checked > 0 and delay > 0:
                sleep(delay)
            # Query the ASCII A-label form when one exists; resolvers
            # are not required to accept raw Unicode.
            hostname = entry.get("punycode", entry["variant"])
            addresses = resolver(hostname)
            entry["dns"] = {
                "resolves": bool(addresses),
                "addresses": list(addresses),
            }
            checked += 1
            if addresses:
                resolving += 1
    result["dns_check"] = {
        "checked": checked,
        "resolving": resolving,
        "delay_seconds": delay,
        "note": "no DNS record does not mean the name is available "
                "for registration",
    }
    return result
