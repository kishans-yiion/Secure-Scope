"""Target URL and scope validation."""

import urllib.parse
from typing import List, Tuple
from .dns_revalidation import resolve_and_validate_host


def validate_url_and_dns(url: str, allowed_hosts: List[str], allow_http: bool) -> Tuple[bool, str, List[str]]:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.username or parsed.password:
        return False, "Credentials embedded in URL are prohibited.", []
    allowed_schemes = ["https", "http"] if allow_http else ["https"]
    if parsed.scheme.lower() not in allowed_schemes:
        return False, f"Scheme '{parsed.scheme}' is not permitted.", []
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or host == "localhost":
        return False, "Empty or localhost hostname.", []

    host_ok = False
    for pat in allowed_hosts:
        p = pat.lower().strip()
        if p.startswith("*."):
            suffix = p[1:]
            if host.endswith(suffix) and len(host) > len(suffix):
                host_ok = True
                break
        elif host == p:
            host_ok = True
            break
    if not host_ok:
        return False, f"Host '{host}' is outside allowed scope.", []

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return resolve_and_validate_host(host, port)
