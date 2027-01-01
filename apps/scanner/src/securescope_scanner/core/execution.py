"""Tool path resolution and inventory detection."""

import os
import shutil
import sys
from pathlib import Path
from typing import Dict, List, Optional

from .config import BIN_DIR, PLATFORM_BIN_DIR, SCANNER_VERSION, TOOLS_DIR

try:
    import dns.resolver  # noqa: F401
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False


def resolve_tool_path(name: str, extra_candidates: Optional[List[Path]] = None) -> Optional[str]:
    filename = f"{name}.exe" if os.name == "nt" and not name.endswith((".exe", ".bat", ".sh")) else name
    for base in (PLATFORM_BIN_DIR, BIN_DIR):
        cand_path = base / filename
        if cand_path.exists():
            return str(cand_path)
    found = shutil.which(name)
    if found:
        return found
    for cand in (extra_candidates or []):
        if cand.exists():
            return str(cand)
    return None


def detect_tool_inventory() -> List[Dict[str, str]]:
    nmap_path = resolve_tool_path("nmap", [Path(r"C:\Program Files (x86)\Nmap\nmap.exe"), Path(r"C:\Program Files\Nmap\nmap.exe")])
    wapiti_path = resolve_tool_path("wapiti", [Path(sys.executable).parent / "Scripts" / "wapiti.exe"])
    nuclei_path = resolve_tool_path("nuclei")
    dnsx_path = resolve_tool_path("dnsx")
    subfinder_path = resolve_tool_path("subfinder")
    amass_path = resolve_tool_path("amass")
    curl_path = resolve_tool_path("curl")
    zap_path = resolve_tool_path("zap.bat", [Path(r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat"), Path(r"C:\Program Files (x86)\ZAP\Zed Attack Proxy\zap.bat")])

    try:
        import httpx as _httpx_mod  # noqa: F401
        httpx_ok = True
    except ImportError:
        httpx_ok = False

    git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
    testssl_script = TOOLS_DIR / "testssl.sh" / "testssl.sh"
    testssl_ok = testssl_script.exists() and (git_bash.exists() or shutil.which("bash") is not None)

    ruby_path = resolve_tool_path("ruby", [Path(r"C:\Ruby33-x64\bin\ruby.exe"), Path(r"C:\Ruby34-x64\bin\ruby.exe")])
    whatweb_script = TOOLS_DIR / "WhatWeb" / "whatweb"
    whatweb_ok = whatweb_script.exists() and ruby_path is not None

    tools = [
        ("python-dns-http", "Python 3 Passive Engine", SCANNER_VERSION, True),
        ("dnspython", "dnspython DNS Resolver", "installed" if HAS_DNSPYTHON else "missing", HAS_DNSPYTHON),
        ("curl", "cURL", "system", curl_path is not None),
        ("nmap", "Nmap", "7.80+" if nmap_path else "missing", nmap_path is not None),
        ("wapiti", "Wapiti", "3.3.8" if wapiti_path else "missing", wapiti_path is not None),
        ("nuclei", "Nuclei", "latest" if nuclei_path else "missing", nuclei_path is not None),
        ("dnsx", "dnsx", "latest" if dnsx_path else "missing", dnsx_path is not None),
        ("subfinder", "Subfinder", "latest" if subfinder_path else "missing", subfinder_path is not None),
        ("amass", "OWASP Amass", "latest" if amass_path else "missing", amass_path is not None),
        ("testssl.sh", "testssl.sh", "git" if testssl_ok else "missing", testssl_ok),
        ("whatweb", "WhatWeb", "git" if whatweb_ok else "missing", whatweb_ok),
        ("httpx", "httpx HTTP Prober", "0.29+" if httpx_ok else "missing", httpx_ok),
        ("owasp-zap", "OWASP ZAP", "2.17+" if zap_path else "missing", zap_path is not None),
    ]
    return [
        {"id": t[0], "name": t[1], "version": t[2], "status": "available" if t[3] else "not_installed"}
        for t in tools
    ]
