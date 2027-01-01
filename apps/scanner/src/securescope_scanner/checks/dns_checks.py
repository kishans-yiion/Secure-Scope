"""Built-in DNS checks."""

from typing import Any, Dict, List


def check_email_security_records(domain: str, txt_records: List[str]) -> Dict[str, Any]:
    has_spf = any("v=spf1" in r.lower() for r in txt_records)
    return {"domain": domain, "has_spf": has_spf}
