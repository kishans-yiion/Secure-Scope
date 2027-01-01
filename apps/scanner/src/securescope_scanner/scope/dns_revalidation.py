"""DNS revalidation before connecting to target hosts."""

import socket
from typing import List, Tuple
from .ip_validator import is_blocked_ip


def resolve_and_validate_host(host: str, port: int) -> Tuple[bool, str, List[str]]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return False, f"DNS resolution failed: {exc}", []

    resolved: List[str] = []
    for info in infos:
        addr = info[4][0]
        if is_blocked_ip(addr):
            return False, f"Resolved IP '{addr}' is in a blocked range.", []
        if addr not in resolved:
            resolved.append(addr)

    if not resolved:
        return False, "No resolved IP addresses.", []
    return True, "OK", resolved
