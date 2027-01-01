"""testssl.sh adapter metadata helper."""
from typing import Any, Dict


def summarize_tls(tls_meta: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "tool": "testssl.sh",
        "protocol": tls_meta.get("protocol", "N/A"),
        "cipher": tls_meta.get("cipher", "N/A"),
        "days_until_expiry": tls_meta.get("days_until_expiry"),
    }
