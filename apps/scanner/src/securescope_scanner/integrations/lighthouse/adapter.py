"""Google Lighthouse passive mixed-content rubric adapter."""
import re
from typing import List


def detect_mixed_content(html: str, scheme: str) -> List[str]:
    if scheme != "https" or not html:
        return []
    return re.findall(r'(?:src|href|action)=["\']http://[^"\']+["\']', html, re.IGNORECASE)[:10]
