"""IPv4/IPv6 SSRF and private-range validation."""

import ipaddress


def is_blocked_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address):
        nat64_net = ipaddress.IPv6Network("64:ff9b::/96")
        if ip_obj in nat64_net:
            embedded_v4 = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            return is_blocked_ip(str(embedded_v4))
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )
