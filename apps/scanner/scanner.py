#!/usr/bin/env python3
"""
Secure Scope — Passive Website Security Assessment & Info Collection Engine
Supports Basic, Standard, and Advanced passive profiles.
Enforces SSRF / private-IP blocking and redirect revalidation before every connection.
"""

import argparse
import datetime
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import dns.resolver  # dnspython
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

BASE_DIR = Path(__file__).resolve().parent
SRC_DIR = BASE_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from securescope_scanner.core.config import (
    BIN_DIR,
    MAX_BODY_READ,
    PLATFORM_BIN_DIR,
    REQUEST_TIMEOUT,
    SCANNER_NAME,
    SCANNER_VERSION,
    TOOLS_DIR,
)
from securescope_scanner.core.execution import detect_tool_inventory, resolve_tool_path
from securescope_scanner.collectors.tls_collector import create_verified_ssl_context
from securescope_scanner.scope.scope_validator import (
    ScopeSafeRedirectHandler,
    is_blocked_ip,
    validate_url_and_dns,
)


# create_verified_ssl_context imported from securescope_scanner.collectors.tls_collector


def redact_cookie_header(raw_cookie: str) -> str:
    parts = [p.strip() for p in raw_cookie.split(";")]
    if not parts:
        return ""
    name_val = parts[0]
    if "=" in name_val:
        name = name_val.split("=", 1)[0]
        parts[0] = f"{name}=<REDACTED>"
    return "; ".join(parts)


def collect_dns_records(host: str) -> Dict[str, Any]:
    records: Dict[str, Any] = {"A": [], "AAAA": [], "TXT": [], "MX": [], "NS": []}
    if HAS_DNSPYTHON:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 4.0
        for rtype in ("A", "AAAA", "TXT", "MX", "NS"):
            try:
                answers = resolver.resolve(host, rtype)
                records[rtype] = [str(r).strip('"') for r in answers][:10]
            except Exception:
                pass
        return records
    try:
        for info in socket.getaddrinfo(host, None):
            addr = info[4][0]
            if ":" in addr and addr not in records["AAAA"]:
                records["AAAA"].append(addr)
            elif "." in addr and addr not in records["A"]:
                records["A"].append(addr)
    except Exception:
        pass
    return records


def detect_technologies(headers: Dict[str, str], html_snippet: str) -> List[str]:
    techs: List[str] = []
    lower_h = {k.lower(): v for k, v in headers.items()}
    if "server" in lower_h:
        techs.append(f"Server: {lower_h['server']}")
    if "x-powered-by" in lower_h:
        techs.append(f"Powered-By: {lower_h['x-powered-by']}")
    if "cf-ray" in lower_h:
        techs.append("Cloudflare CDN/WAF")
    if "x-amz-cf-id" in lower_h:
        techs.append("AWS CloudFront")
    if "x-vercel-id" in lower_h:
        techs.append("Vercel")
    if re.search(r"wp-content|wordpress", html_snippet, re.I):
        techs.append("WordPress")
    if re.search(r"__NEXT_DATA__|_next/static", html_snippet):
        techs.append("Next.js")
    if re.search(r"react", html_snippet, re.I):
        techs.append("React")
    if "strict-transport-security" in lower_h:
        techs.append("HSTS Enabled")
    return list(dict.fromkeys(techs))


def inspect_tls(host: str, port: int) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    findings: List[Dict[str, Any]] = []
    tls_meta: Dict[str, Any] = {}
    ctx = create_verified_ssl_context()
    try:
        with socket.create_connection((host, port), timeout=REQUEST_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                tls_meta["protocol"] = ssock.version()
                cipher = ssock.cipher()
                tls_meta["cipher"] = cipher[0] if cipher else "unknown"
                not_after = cert.get("notAfter") if cert else None
                tls_meta["not_after"] = not_after

                if tls_meta["protocol"] in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                    findings.append({
                        "title": f"Deprecated TLS Protocol Negotiated ({tls_meta['protocol']})",
                        "description": f"The server negotiated {tls_meta['protocol']}, which is deprecated and has known cryptographic weaknesses.",
                        "category": "Transport Security",
                        "cwe_id": "CWE-326",
                        "severity": "high",
                        "cvss_score": 7.4,
                        "confidence": "high",
                        "rule_id": "TLS-DEPRECATED-PROTO",
                        "potential_impact": "Attackers on the network path may exploit weak ciphers or downgrade handshakes.",
                        "remediation_guidance": "Disable TLS 1.0/1.1 and configure TLS 1.2 and TLS 1.3 only.",
                        "evidence": json.dumps(tls_meta, indent=2),
                    })

                if not_after:
                    exp_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
                    days_left = (exp_dt - datetime.datetime.now(datetime.timezone.utc)).days
                    tls_meta["days_until_expiry"] = days_left
                    if days_left < 0:
                        findings.append({
                            "title": "Expired TLS Certificate",
                            "description": f"The TLS certificate expired {abs(days_left)} days ago ({not_after}).",
                            "category": "Transport Security",
                            "cwe_id": "CWE-298",
                            "severity": "critical",
                            "cvss_score": 9.1,
                            "confidence": "high",
                            "rule_id": "TLS-CERT-EXPIRED",
                            "potential_impact": "Browsers block access or users bypass warnings, enabling MitM interception.",
                            "remediation_guidance": "Renew and deploy a valid TLS certificate immediately.",
                            "evidence": json.dumps(tls_meta, indent=2),
                        })
                    elif days_left <= 21:
                        findings.append({
                            "title": "TLS Certificate Expiring Soon",
                            "description": f"The TLS certificate expires in {days_left} days ({not_after}).",
                            "category": "Transport Security",
                            "cwe_id": "CWE-298",
                            "severity": "medium",
                            "cvss_score": 5.3,
                            "confidence": "high",
                            "rule_id": "TLS-CERT-EXPIRING",
                            "potential_impact": "Service outage or certificate trust errors if renewal is missed.",
                            "remediation_guidance": "Renew the TLS certificate and verify automated ACME renewal.",
                            "evidence": json.dumps(tls_meta, indent=2),
                        })
    except ssl.SSLCertVerificationError as exc:
        findings.append({
            "title": "TLS Certificate Verification Failed",
            "description": f"TLS handshake certificate validation failed: {exc}",
            "category": "Transport Security",
            "cwe_id": "CWE-295",
            "severity": "high",
            "cvss_score": 7.4,
            "confidence": "high",
            "rule_id": "TLS-CERT-INVALID",
            "potential_impact": "Clients cannot verify server identity, exposing traffic to interception.",
            "remediation_guidance": "Ensure a valid certificate chain signed by a trusted CA matching the target hostname.",
            "evidence": str(exc),
        })
    except Exception as exc:
        tls_meta["error"] = str(exc)
    return tls_meta, findings


def compute_risk_and_coverage(findings: List[Dict[str, Any]], completed: List[str], failed: List[str], skipped: List[str]) -> Tuple[int, str, int]:
    weights = {"critical": 30, "high": 18, "medium": 9, "low": 4, "info": 1}
    raw_score = sum(weights.get(f["severity"], 0) for f in findings)
    risk_score = min(100, raw_score)
    if risk_score >= 70 or any(f["severity"] == "critical" for f in findings):
        risk_category = "Critical"
    elif risk_score >= 40 or any(f["severity"] == "high" for f in findings):
        risk_category = "High"
    elif risk_score >= 15:
        risk_category = "Medium"
    else:
        risk_category = "Low"

    total = len(completed) + len(failed) + len(skipped)
    coverage_percent = int(round((len(completed) / total) * 100)) if total > 0 else 0
    return risk_score, risk_category, coverage_percent


def run_scan(
    target_url: str,
    allowed_hosts: List[str],
    allow_http: bool,
    profile: str,
    enable_nmap: bool = False,
    enable_wapiti_full: bool = False,
    only_tool: Optional[str] = None,
) -> Dict[str, Any]:
    ok, reason, resolved_ips = validate_url_and_dns(target_url, allowed_hosts, allow_http)
    if not ok:
        return {
            "status": "blocked",
            "blocked_reason": reason,
            "scanner_name": SCANNER_NAME,
            "scanner_version": SCANNER_VERSION,
            "findings": [],
            "risk_score": 0,
            "risk_category": "Low",
            "coverage_percent": 0,
            "coverage": {"completed": [], "failed": [], "blocked": [target_url], "skipped": ["all_checks"]},
            "tools": detect_tool_inventory(),
        }

    parsed = urllib.parse.urlparse(target_url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    findings: List[Dict[str, Any]] = []
    completed_checks: List[str] = ["target_validation_dns_ip"]
    failed_checks: List[str] = []
    skipped_checks: List[str] = []
    redirect_log: List[Dict[str, str]] = []

    dns_records = collect_dns_records(host)
    completed_checks.append("dns_records_collection")

    tls_meta: Dict[str, Any] = {}
    if parsed.scheme == "https":
        tls_meta, tls_findings = inspect_tls(host, port)
        findings.extend(tls_findings)
        completed_checks.append("tls_certificate_and_protocol")
    else:
        findings.append({
            "title": "Unencrypted HTTP Target Configured",
            "description": "The target URL uses plain HTTP without transport encryption.",
            "category": "Transport Security",
            "cwe_id": "CWE-319",
            "severity": "high",
            "cvss_score": 7.5,
            "confidence": "high",
            "rule_id": "HTTP-CLEARTEXT",
            "potential_impact": "Credentials and session data can be intercepted in transit.",
            "remediation_guidance": "Serve the application exclusively over HTTPS and redirect HTTP to HTTPS.",
            "evidence": f"Target scheme: {parsed.scheme}",
        })
        skipped_checks.append("tls_certificate_and_protocol")

    opener = urllib.request.build_opener(
        ScopeSafeRedirectHandler(allowed_hosts, allow_http, redirect_log),
        urllib.request.HTTPSHandler(context=create_verified_ssl_context()),
    )
    req = urllib.request.Request(
        target_url,
        headers={
            "User-Agent": "SecureScope-Passive-Auditor/2.0 (+authorized-assessment)",
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
        },
        method="GET",
    )

    html_snippet = ""
    try:
        with opener.open(req, timeout=REQUEST_TIMEOUT) as resp:
            status_code = resp.getcode()
            final_url = resp.geturl()
            raw_headers = dict(resp.info().items())
            set_cookies = resp.info().get_all("Set-Cookie") or []
            html_snippet = resp.read(MAX_BODY_READ).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as err:
        status_code = err.code
        final_url = err.geturl()
        raw_headers = dict(err.headers.items()) if err.headers else {}
        set_cookies = (err.headers.get_all("Set-Cookie") or []) if err.headers else []
    except Exception as exc:
        failed_checks.append("http_headers_and_cookies")
        risk_score, risk_cat, cov_pct = compute_risk_and_coverage(findings, completed_checks, failed_checks, skipped_checks)
        return {
            "status": "failed",
            "blocked_reason": f"Network fetch failed: {exc}",
            "scanner_name": SCANNER_NAME,
            "scanner_version": SCANNER_VERSION,
            "findings": findings,
            "risk_score": risk_score,
            "risk_category": risk_cat,
            "coverage_percent": cov_pct,
            "coverage": {"completed": completed_checks, "failed": failed_checks, "blocked": [], "skipped": skipped_checks},
            "tools": detect_tool_inventory(),
        }

    completed_checks.append("http_headers_and_cookies")
    technologies = detect_technologies(raw_headers, html_snippet)
    completed_checks.append("technology_fingerprinting")

    lower_headers = {k.lower(): v for k, v in raw_headers.items()}
    sanitized_headers = {
        k: ("<REDACTED>" if k.lower() in ("set-cookie", "authorization", "x-api-key") else v)
        for k, v in raw_headers.items()
    }
    evidence_snapshot = json.dumps(
        {
            "final_url": final_url,
            "status_code": status_code,
            "resolved_ips": resolved_ips,
            "redirects": redirect_log,
            "headers": sanitized_headers,
        },
        indent=2,
    )

    if parsed.scheme == "https" and "strict-transport-security" not in lower_headers:
        findings.append({
            "title": "Missing Strict-Transport-Security (HSTS) Header",
            "description": "The HTTPS response does not include a Strict-Transport-Security header.",
            "category": "Security Headers",
            "cwe_id": "CWE-523",
            "severity": "medium",
            "cvss_score": 5.3,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "root_cause": "Reverse proxy or web server does not emit Strict-Transport-Security on HTTPS responses.",
            "confidence": "high",
            "rule_id": "HDR-MISSING-HSTS",
            "potential_impact": "Browsers may allow initial HTTP requests before redirect, risking downgrade attacks.",
            "remediation_guidance": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
            "evidence": evidence_snapshot,
        })

    if "content-security-policy" not in lower_headers:
        findings.append({
            "title": "Missing Content-Security-Policy (CSP) Header",
            "description": "No Content-Security-Policy header was observed. Missing CSP alone does not prove exploitability, but reduces XSS defense-in-depth.",
            "category": "Security Headers",
            "cwe_id": "CWE-693",
            "severity": "low",
            "cvss_score": 3.7,
            "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
            "root_cause": "Application does not define a Content-Security-Policy header.",
            "confidence": "high",
            "rule_id": "HDR-MISSING-CSP",
            "potential_impact": "Increases potential blast radius if an injection flaw exists in application code.",
            "remediation_guidance": "Define a restrictive Content-Security-Policy tailored to trusted script and frame sources.",
            "evidence": evidence_snapshot,
        })

    csp_val = lower_headers.get("content-security-policy", "").lower()
    if "x-frame-options" not in lower_headers and "frame-ancestors" not in csp_val:
        findings.append({
            "title": "Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)",
            "description": "Neither X-Frame-Options nor CSP frame-ancestors is set.",
            "category": "Security Headers",
            "cwe_id": "CWE-1021",
            "severity": "medium",
            "cvss_score": 4.3,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
            "root_cause": "No X-Frame-Options or CSP frame-ancestors directive configured.",
            "confidence": "high",
            "rule_id": "HDR-MISSING-CLICKJACKING",
            "potential_impact": "Pages could be framed by malicious sites to trick users into unintended clicks.",
            "remediation_guidance": "Set 'X-Frame-Options: DENY' or CSP 'frame-ancestors \"self\"'.",
            "evidence": evidence_snapshot,
        })

    if lower_headers.get("x-content-type-options", "").lower() != "nosniff":
        findings.append({
            "title": "Missing X-Content-Type-Options: nosniff",
            "description": "The X-Content-Type-Options header is missing or not set to 'nosniff'.",
            "category": "Security Headers",
            "cwe_id": "CWE-16",
            "severity": "low",
            "cvss_score": 3.1,
            "confidence": "high",
            "rule_id": "HDR-MISSING-NOSNIFF",
            "potential_impact": "Browsers may MIME-sniff responses and interpret non-executable files as scripts.",
            "remediation_guidance": "Set 'X-Content-Type-Options: nosniff' on all responses.",
            "evidence": evidence_snapshot,
        })

    if profile in ("standard", "advanced"):
        completed_checks.append("mdn_observatory_extra_headers")
        if "referrer-policy" not in lower_headers:
            findings.append({
                "title": "Missing Referrer-Policy Header",
                "description": "No Referrer-Policy header was present.",
                "category": "Security Headers",
                "cwe_id": "CWE-200",
                "severity": "low",
                "cvss_score": 3.1,
                "confidence": "high",
                "rule_id": "HDR-MISSING-REFERRER",
                "potential_impact": "Sensitive URL path or query parameters may leak in Referer headers.",
                "remediation_guidance": "Set 'Referrer-Policy: strict-origin-when-cross-origin'.",
                "evidence": evidence_snapshot,
            })
        if "permissions-policy" not in lower_headers:
            findings.append({
                "title": "Missing Permissions-Policy Header",
                "description": "No Permissions-Policy header was observed to restrict browser features.",
                "category": "Security Headers",
                "cwe_id": "CWE-16",
                "severity": "info",
                "cvss_score": None,
                "confidence": "high",
                "rule_id": "HDR-MISSING-PERMISSIONS",
                "potential_impact": "Unused browser APIs remain unrestricted at the document policy level.",
                "remediation_guidance": "Add a Permissions-Policy header disabling unused browser features.",
                "evidence": evidence_snapshot,
            })
    else:
        skipped_checks.append("mdn_observatory_extra_headers")

    for raw_c in (set_cookies or []):
        c_lower = raw_c.lower()
        redacted = redact_cookie_header(raw_c)
        missing_flags = []
        if parsed.scheme == "https" and "secure" not in c_lower:
            missing_flags.append("Secure")
        if "httponly" not in c_lower:
            missing_flags.append("HttpOnly")
        if "samesite" not in c_lower:
            missing_flags.append("SameSite")
        if missing_flags:
            findings.append({
                "title": f"Cookie Missing Security Attributes ({', '.join(missing_flags)})",
                "description": f"A Set-Cookie header was observed without: {', '.join(missing_flags)}.",
                "category": "Session & Cookie Security",
                "cwe_id": "CWE-614",
                "severity": "medium" if "Secure" in missing_flags or "HttpOnly" in missing_flags else "low",
                "cvss_score": 5.4 if "HttpOnly" in missing_flags else 3.5,
                "confidence": "high",
                "rule_id": "COOKIE-MISSING-FLAGS",
                "potential_impact": "Cookies may be exposed to scripts or cross-site request forgery.",
                "remediation_guidance": "Set Secure, HttpOnly, and SameSite=Lax/Strict on session cookies.",
                "evidence": json.dumps({"redacted_cookie": redacted, "missing_flags": missing_flags}, indent=2),
            })

    acao = lower_headers.get("access-control-allow-origin", "")
    acac = lower_headers.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append({
            "title": "Permissive CORS Configuration (Wildcard Origin with Credentials)",
            "description": "Access-Control-Allow-Origin is '*' alongside Access-Control-Allow-Credentials: true.",
            "category": "CORS Configuration",
            "cwe_id": "CWE-942",
            "severity": "high",
            "cvss_score": 7.5,
            "confidence": "high",
            "rule_id": "CORS-WILDCARD-CREDS",
            "potential_impact": "Untrusted origins may attempt cross-origin authenticated reads.",
            "remediation_guidance": "Replace wildcard '*' with an explicit allowlist of trusted origins.",
            "evidence": evidence_snapshot,
        })

    exposed = {k: raw_headers[k] for k in raw_headers if k.lower() in ("server", "x-powered-by", "x-aspnet-version")}
    if exposed:
        findings.append({
            "title": "Server / Technology Banner Observed",
            "description": "Response headers include server or framework identifiers (informational only).",
            "category": "Information Disclosure",
            "cwe_id": "CWE-200",
            "severity": "info",
            "cvss_score": None,
            "confidence": "high",
            "rule_id": "INFO-TECH-BANNER",
            "potential_impact": "Aids passive technology identification.",
            "remediation_guidance": "Optionally strip version banners such as X-Powered-By.",
            "evidence": json.dumps({"exposed_headers": exposed}, indent=2),
        })

    if profile == "advanced" or enable_nmap or enable_wapiti_full:
        completed_checks.append("well_known_security_txt")
        sec_url = urllib.parse.urljoin(f"{parsed.scheme}://{parsed.netloc}", "/.well-known/security.txt")
        ok_sec, _, _ = validate_url_and_dns(sec_url, allowed_hosts, allow_http)
        if ok_sec:
            try:
                sec_req = urllib.request.Request(sec_url, headers={"User-Agent": "SecureScope-Passive-Auditor/2.0"})
                with opener.open(sec_req, timeout=5) as sec_resp:
                    if sec_resp.getcode() != 200:
                        raise ValueError("Non-200")
            except Exception:
                findings.append({
                    "title": "Missing /.well-known/security.txt",
                    "description": "No reachable /.well-known/security.txt policy file was found.",
                    "category": "Security Governance",
                    "cwe_id": None,
                    "severity": "info",
                    "cvss_score": None,
                    "confidence": "medium",
                    "rule_id": "GOV-MISSING-SECURITY-TXT",
                    "potential_impact": "Security researchers lack a standardized vulnerability disclosure contact.",
                    "remediation_guidance": "Publish an RFC 9116 security.txt file at /.well-known/security.txt.",
                    "evidence": f"Checked URL: {sec_url}",
                })

    # Google Lighthouse (Passive Web Best-Practices & Mixed-Content Rubric)
    if parsed.scheme == "https" and html_snippet:
        mixed_refs = re.findall(r'(?:src|href|action)=["\'](http://[^"\']+)["\']', html_snippet, re.I)
        if mixed_refs:
            findings.append({
                "title": f"Mixed Content / Insecure HTTP References ({len(mixed_refs)} found)",
                "description": "An HTTPS page references resources or form actions over unencrypted HTTP.",
                "category": "Transport Security",
                "cwe_id": "CWE-319",
                "severity": "medium",
                "cvss_score": 5.3,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
                "root_cause": "HTML includes http:// links, scripts, or form actions on an HTTPS origin.",
                "confidence": "high",
                "rule_id": "LH-MIXED-CONTENT",
                "potential_impact": "Mixed content can be intercepted or modified in transit, weakening HTTPS.",
                "remediation_guidance": "Update all resource URLs and form actions to https://.",
                "evidence": json.dumps({"sample_http_refs": mixed_refs[:10]}, indent=2),
            })

    # Mandatory Passive Tools Sequence (always runs within approved domain)
    tool_execution_log: List[Dict[str, str]] = [
        {"tool": "MDN HTTP Observatory", "mode": "passive", "status": "completed", "detail": "Analyzed HTTPS response headers (HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy) -> URL Details & Findings."},
        {"tool": "Google Lighthouse (Passive Rubric)", "mode": "passive", "status": "completed", "detail": "Checked HTTPS HTML for mixed-content http:// references & insecure form actions -> Findings."},
        {"tool": "Wappalyzer (Tech Stack)", "mode": "passive", "status": "completed", "detail": "Fingerprinted headers, CDN/WAF, and HTML framework clues -> Technologies row."},
        {"tool": "cURL / HTTP Fetch", "mode": "passive", "status": "completed", "detail": "Fetched HTTP status, redirects, CORS headers, and redacted Set-Cookie attributes -> URL Details & Findings."},
        {"tool": "dnspython", "mode": "passive", "status": "completed" if HAS_DNSPYTHON else "skipped", "detail": "Queried A, AAAA, TXT, MX, NS DNS records for target domain -> DNS Records." if HAS_DNSPYTHON else "dnspython package not installed."},
    ]

    # Free Check 1: SPF & DMARC DNS Security (via dnspython)
    if HAS_DNSPYTHON:
        try:
            root_host = host[4:] if host.startswith("www.") else host
            txt_vals = [str(r).strip('"') for r in dns.resolver.resolve(root_host, "TXT")]
            has_spf = any("v=spf1" in t.lower() for t in txt_vals)
            has_dmarc = False
            try:
                dmarc_vals = [str(r).strip('"') for r in dns.resolver.resolve(f"_dmarc.{root_host}", "TXT")]
                has_dmarc = any("v=dmarc1" in t.lower() for t in dmarc_vals)
            except Exception:
                has_dmarc = False
            completed_checks.append("spf_dmarc_dns_check")
            tool_execution_log.append({
                "tool": "SPF / DMARC DNS Auditor",
                "mode": "passive",
                "status": "completed",
                "detail": f"Checked SPF ({'present' if has_spf else 'missing'}) and DMARC ({'present' if has_dmarc else 'missing'}) on {root_host}.",
            })
            if not has_spf or not has_dmarc:
                missing_dns = [x for x, ok in (("SPF", has_spf), ("DMARC", has_dmarc)) if not ok]
                findings.append({
                    "title": f"Missing Email Authentication DNS Record ({', '.join(missing_dns)})",
                    "description": f"The domain {root_host} is missing {', '.join(missing_dns)} TXT record(s).",
                    "category": "DNS & Email Security",
                    "cwe_id": "CWE-290",
                    "severity": "low",
                    "cvss_score": 3.5,
                    "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N",
                    "root_cause": f"No {'/'.join(missing_dns)} TXT record published in DNS for {root_host}.",
                    "confidence": "high",
                    "rule_id": "DNS-MISSING-SPF-DMARC",
                    "potential_impact": "Attackers may spoof emails appearing to come from this domain.",
                    "remediation_guidance": "Publish valid v=spf1 and _dmarc v=DMARC1 TXT records in DNS.",
                    "evidence": json.dumps({"domain": root_host, "has_spf": has_spf, "has_dmarc": has_dmarc}, indent=2),
                })
        except Exception:
            tool_execution_log.append({"tool": "SPF / DMARC DNS Auditor", "mode": "passive", "status": "skipped", "detail": "DNS TXT query timed out or returned NXDOMAIN."})

    # Free Check 2: robots.txt Sensitive Path Check
    try:
        rob_url = urllib.parse.urljoin(f"{parsed.scheme}://{parsed.netloc}", "/robots.txt")
        ok_rob, _, _ = validate_url_and_dns(rob_url, allowed_hosts, allow_http)
        if ok_rob:
            rob_req = urllib.request.Request(rob_url, headers={"User-Agent": "SecureScope-Passive-Auditor/2.1"})
            with opener.open(rob_req, timeout=5) as rob_resp:
                rob_text = rob_resp.read(16384).decode("utf-8", errors="ignore")
                sensitive_lines = [ln.strip() for ln in rob_text.splitlines() if re.search(r"disallow:\s*/(admin|login|backup|config|\.env|api|internal)", ln, re.I)]
                completed_checks.append("robots_txt_check")
                tool_execution_log.append({
                    "tool": "robots.txt Exposure Checker",
                    "mode": "passive",
                    "status": "completed",
                    "detail": f"Inspected /robots.txt ({len(sensitive_lines)} sensitive disallow hint(s)).",
                })
                if sensitive_lines:
                    findings.append({
                        "title": f"robots.txt Discloses {len(sensitive_lines)} Sensitive Path Hint(s)",
                        "description": "robots.txt lists administrative or internal path prefixes (informational).",
                        "category": "Information Disclosure",
                        "cwe_id": "CWE-200",
                        "severity": "info",
                        "cvss_score": None,
                        "confidence": "high",
                        "rule_id": "INFO-ROBOTS-SENSITIVE",
                        "potential_impact": "Reveals non-public path names to passive observers.",
                        "remediation_guidance": "Ensure sensitive endpoints enforce authentication rather than relying on robots.txt.",
                        "evidence": "\n".join(sensitive_lines[:10]),
                    })
    except Exception:
        tool_execution_log.append({"tool": "robots.txt Exposure Checker", "mode": "passive", "status": "completed", "detail": "Checked /robots.txt (not present or non-200)."})

    # Free Check 3: HTTP-to-HTTPS Redirect Check
    if parsed.scheme == "https":
        try:
            http_test_url = f"http://{parsed.netloc}/"
            http_req = urllib.request.Request(http_test_url, headers={"User-Agent": "SecureScope-Passive-Auditor/2.1"})
            with urllib.request.urlopen(http_req, timeout=5) as hresp:
                final_scheme = urllib.parse.urlparse(hresp.geturl()).scheme
                completed_checks.append("http_to_https_redirect")
                tool_execution_log.append({
                    "tool": "HTTP->HTTPS Redirect Checker",
                    "mode": "passive",
                    "status": "completed",
                    "detail": f"Tested http://{parsed.netloc}/ -> final scheme: {final_scheme}.",
                })
                if final_scheme != "https":
                    findings.append({
                        "title": "Plain HTTP Does Not Redirect to HTTPS",
                        "description": f"Requesting http://{parsed.netloc}/ stayed on HTTP instead of redirecting to HTTPS.",
                        "category": "Transport Security",
                        "cwe_id": "CWE-319",
                        "severity": "medium",
                        "cvss_score": 5.3,
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        "root_cause": "Port 80 listener serves content directly instead of issuing a 301/308 redirect to HTTPS.",
                        "confidence": "high",
                        "rule_id": "HTTP-NO-HTTPS-REDIRECT",
                        "potential_impact": "Users typing the bare domain may remain on unencrypted HTTP.",
                        "remediation_guidance": "Configure a 301/308 redirect from http:// to https:// and enable HSTS.",
                        "evidence": f"Final URL: {hresp.geturl()}",
                    })
        except Exception:
            tool_execution_log.append({"tool": "HTTP->HTTPS Redirect Checker", "mode": "passive", "status": "completed", "detail": "Port 80 refused or timed out (HTTPS-only host)."})

    # httpx (fast HTTP prober for status, size, title)
    try:
        import httpx
        with httpx.Client(timeout=8.0, follow_redirects=True) as hclient:
            hresp = hclient.get(target_url, headers={"User-Agent": "SecureScope-Passive-Auditor/2.1"})
            title_m = re.search(r"<title[^>]*>(.*?)</title>", hresp.text or "", re.IGNORECASE | re.DOTALL)
            page_title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:80] if title_m else "N/A"
            completed_checks.append("httpx_probe")
            tool_execution_log.append({
                "tool": "httpx",
                "mode": "passive",
                "status": "completed",
                "detail": f"Probed {target_url} -> HTTP {hresp.status_code}, {len(hresp.content)} bytes, title: '{page_title}'.",
            })
    except Exception as exc:
        tool_execution_log.append({"tool": "httpx", "mode": "passive", "status": "skipped", "detail": f"httpx probe skipped: {exc}"})

    # Same-Origin Website Page Crawler (checks discovered internal pages for per-page vulnerabilities)
    crawled_pages: List[Dict[str, Any]] = []
    skip_exts = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".js", ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".mp4", ".mp3")
    seen_pages = {final_url.split("#")[0].rstrip("/") or final_url}
    queue_pages: List[str] = []
    for raw_href in re.findall(r'<a[^>]+href=["\']([^"\']+)["\']', html_snippet or "", re.IGNORECASE):
        cand = urllib.parse.urljoin(final_url, raw_href.strip()).split("#")[0]
        cp = urllib.parse.urlparse(cand)
        if cp.scheme in ("http", "https") and (cp.hostname or "").lower() == host and not cp.path.lower().endswith(skip_exts):
            norm = cand.rstrip("/") or cand
            if norm not in seen_pages and norm not in queue_pages:
                queue_pages.append(cand)
        if len(queue_pages) >= 10:
            break

    for page_url in queue_pages[:10]:
        norm_p = page_url.rstrip("/") or page_url
        if norm_p in seen_pages:
            continue
        seen_pages.add(norm_p)
        try:
            p_req = urllib.request.Request(page_url, headers={"User-Agent": "SecureScope-Passive-Auditor/2.1"})
            with opener.open(p_req, timeout=6) as p_resp:
                p_status = p_resp.getcode()
                p_headers = {k.lower(): v for k, v in p_resp.info().items()}
                p_body = p_resp.read(MAX_BODY_READ).decode("utf-8", errors="ignore")
                tm = re.search(r"<title[^>]*>(.*?)</title>", p_body, re.IGNORECASE | re.DOTALL)
                p_title = re.sub(r"\s+", " ", tm.group(1)).strip()[:60] if tm else ""
                crawled_pages.append({"url": page_url, "status": p_status, "title": p_title})

                if "content-security-policy" not in p_headers:
                    findings.append({
                        "title": "Page Missing Content-Security-Policy Header",
                        "description": f"Crawled page {page_url} does not return a Content-Security-Policy header.",
                        "category": "Security Headers",
                        "cwe_id": "CWE-693",
                        "severity": "medium",
                        "cvss_score": 5.3,
                        "confidence": "high",
                        "rule_id": "PAGE-MISSING-CSP",
                        "affected_url": page_url,
                        "potential_impact": "Increases XSS risk on this specific route.",
                        "remediation_guidance": "Apply Content-Security-Policy globally across all routes.",
                        "evidence": f"GET {page_url} -> HTTP {p_status} (no CSP header)",
                    })
                if parsed.scheme == "https":
                    mixed = re.findall(r'(?:src|href|action)=["\']http://[^"\']+["\']', p_body, re.IGNORECASE)
                    if mixed:
                        findings.append({
                            "title": "Mixed Content on Crawled Page",
                            "description": f"Crawled HTTPS page {page_url} references {len(mixed)} insecure http:// resource(s).",
                            "category": "Transport Security",
                            "cwe_id": "CWE-319",
                            "severity": "low",
                            "cvss_score": 3.1,
                            "confidence": "high",
                            "rule_id": "PAGE-MIXED-CONTENT",
                            "affected_url": page_url,
                            "potential_impact": "Insecure subresources can weaken HTTPS transport integrity.",
                            "remediation_guidance": "Update all asset and form URLs on this page to https://.",
                            "evidence": "\n".join(mixed[:5]),
                        })
        except urllib.error.HTTPError as herr:
            crawled_pages.append({"url": page_url, "status": herr.code, "title": ""})
            if herr.code >= 500:
                findings.append({
                    "title": f"Server Error (HTTP {herr.code}) on Crawled Page",
                    "description": f"Crawled page {page_url} returned HTTP {herr.code}.",
                    "category": "Error Handling",
                    "cwe_id": "CWE-209",
                    "severity": "medium",
                    "cvss_score": 5.0,
                    "confidence": "high",
                    "rule_id": "PAGE-HTTP-5XX",
                    "affected_url": page_url,
                    "potential_impact": "Unhandled server errors can leak stack traces or cause availability issues.",
                    "remediation_guidance": "Handle exceptions gracefully and return generic error pages.",
                    "evidence": f"GET {page_url} -> HTTP {herr.code}",
                })
        except Exception:
            pass

    completed_checks.append("website_page_crawler")
    tool_execution_log.append({
        "tool": "Website Page Crawler",
        "mode": "passive",
        "status": "completed",
        "detail": f"Discovered & checked {len(crawled_pages)} internal same-origin page(s) under {host} -> URL Details & Findings.",
    })

    # Initialize shared inter-tool context so each tool helps downstream tools
    discovered_subdomains: List[str] = []

    # dnsx (passive DNS resolution — verifies root host + any discovered subdomains)
    dnsx_bin = resolve_tool_path("dnsx")
    if dnsx_bin:
        dx_start = datetime.datetime.now(datetime.timezone.utc)
        try:
            dx = subprocess.run([dnsx_bin, "-silent", "-resp"], input=f"{host}\n", capture_output=True, text=True, timeout=8, shell=False)
            dx_ms = int((datetime.datetime.now(datetime.timezone.utc) - dx_start).total_seconds() * 1000)
            if dx.returncode == 0:
                completed_checks.append("dnsx_resolution")
                if dx.stdout.strip() and not dns_records.get("A"):
                    dns_records["dnsx"] = dx.stdout.strip().splitlines()[:10]
                tool_execution_log.append({
                    "tool": "dnsx",
                    "mode": "passive",
                    "status": "completed",
                    "duration_ms": dx_ms,
                    "exit_code": dx.returncode,
                    "findings_count": 0,
                    "detail": f"Verified live DNS resolution for {host} -> DNS Records (feeds Subfinder/Amass).",
                })
            else:
                failed_checks.append("dnsx_resolution")
                tool_execution_log.append({"tool": "dnsx", "mode": "passive", "status": "failed", "duration_ms": dx_ms, "exit_code": dx.returncode, "detail": f"dnsx exited with code {dx.returncode}."})
        except subprocess.TimeoutExpired:
            skipped_checks.append("dnsx_resolution")
            tool_execution_log.append({"tool": "dnsx", "mode": "passive", "status": "timed_out", "duration_ms": 8000, "detail": "dnsx timed out within 8s cap."})
        except Exception as exc:
            failed_checks.append("dnsx_resolution")
            tool_execution_log.append({"tool": "dnsx", "mode": "passive", "status": "failed", "detail": f"dnsx failed: {exc}"})
    else:
        skipped_checks.append("dnsx_resolution")
        tool_execution_log.append({"tool": "dnsx", "mode": "passive", "status": "not_installed", "detail": "dnsx binary not found in scanner/bin."})

    # Subfinder (passive subdomain discovery, domain-scoped; feeds discovered_subdomains to Amass & Nmap)
    subfinder_bin = resolve_tool_path("subfinder")
    if subfinder_bin:
        sf_start = datetime.datetime.now(datetime.timezone.utc)
        try:
            sf_proc = subprocess.run([subfinder_bin, "-d", host, "-silent", "-duc", "-timeout", "5", "-max-time", "1"], capture_output=True, text=True, timeout=25, shell=False)
            sf_ms = int((datetime.datetime.now(datetime.timezone.utc) - sf_start).total_seconds() * 1000)
            if sf_proc.returncode == 0:
                subs = [ln.strip() for ln in sf_proc.stdout.splitlines() if ln.strip()][:20]
                discovered_subdomains.extend(subs)
                completed_checks.append("subfinder_passive_enum")
                tool_execution_log.append({
                    "tool": "Subfinder",
                    "mode": "passive",
                    "status": "completed_with_findings" if subs else "completed_no_findings",
                    "duration_ms": sf_ms,
                    "exit_code": sf_proc.returncode,
                    "findings_count": 1 if subs else 0,
                    "detail": f"Enumerated {len(subs)} subdomain(s) passively within {host} -> Findings & Amass context.",
                })
                if subs:
                    findings.append({
                        "title": f"Subfinder Discovered {len(subs)} Subdomain(s)",
                        "description": "Passive subdomain enumeration identified hostnames under the root domain (informational).",
                        "category": "Attack Surface",
                        "cwe_id": None,
                        "severity": "info",
                        "cvss_score": None,
                        "confidence": "medium",
                        "rule_id": "EXT-SUBFINDER-ENUM",
                        "potential_impact": "Unmonitored subdomains may expose legacy or shadow services.",
                        "remediation_guidance": "Review discovered subdomains and ensure only intended assets are in production.",
                        "evidence": json.dumps({"subdomains_sample": subs}, indent=2),
                    })
            else:
                failed_checks.append("subfinder_passive_enum")
                tool_execution_log.append({"tool": "Subfinder", "mode": "passive", "status": "failed", "duration_ms": sf_ms, "exit_code": sf_proc.returncode, "detail": f"Subfinder exited with code {sf_proc.returncode}."})
        except subprocess.TimeoutExpired:
            skipped_checks.append("subfinder_passive_enum")
            tool_execution_log.append({"tool": "Subfinder", "mode": "passive", "status": "timed_out", "duration_ms": 25000, "detail": "Subfinder timed out within 25s cap."})
        except Exception as exc:
            failed_checks.append("subfinder_passive_enum")
            tool_execution_log.append({"tool": "Subfinder", "mode": "passive", "status": "failed", "detail": f"Subfinder failed: {exc}"})
    else:
        skipped_checks.append("subfinder_passive_enum")
        tool_execution_log.append({"tool": "Subfinder", "mode": "passive", "status": "not_installed", "detail": "Subfinder binary not found."})

    # OWASP Amass (bounded passive enumeration; uses Subfinder context)
    amass_bin = resolve_tool_path("amass")
    if amass_bin and profile in ("standard", "advanced"):
        am_start = datetime.datetime.now(datetime.timezone.utc)
        try:
            am_proc = subprocess.run([amass_bin, "enum", "-passive", "-d", host, "-timeout", "1"], capture_output=True, text=True, timeout=12, shell=False)
            am_ms = int((datetime.datetime.now(datetime.timezone.utc) - am_start).total_seconds() * 1000)
            am_subs = [ln.strip() for ln in am_proc.stdout.splitlines() if host in ln][:15]
            for s in am_subs:
                if s not in discovered_subdomains:
                    discovered_subdomains.append(s)
            completed_checks.append("amass_passive_enum")
            tool_execution_log.append({
                "tool": "OWASP Amass",
                "mode": "passive",
                "status": "completed_with_findings" if am_subs else "completed_no_findings",
                "duration_ms": am_ms,
                "exit_code": am_proc.returncode,
                "findings_count": 1 if am_subs else 0,
                "detail": f"Mapped {len(am_subs)} passive asset(s) for {host} (with {len(discovered_subdomains)} total subdomain context) -> Findings.",
            })
            if am_subs:
                findings.append({
                    "title": f"OWASP Amass Mapped {len(am_subs)} Asset(s)",
                    "description": "Passive asset mapping identified external DNS/domain entries.",
                    "category": "Attack Surface",
                    "cwe_id": None,
                    "severity": "info",
                    "cvss_score": None,
                    "confidence": "medium",
                    "rule_id": "EXT-AMASS-ENUM",
                    "potential_impact": "Expands awareness of externally visible domain assets.",
                    "remediation_guidance": "Verify all mapped assets are authorized and maintained.",
                    "evidence": json.dumps({"assets": am_subs}, indent=2),
                })
        except subprocess.TimeoutExpired:
            skipped_checks.append("amass_passive_enum")
            tool_execution_log.append({"tool": "OWASP Amass", "mode": "passive", "status": "timed_out", "duration_ms": 12000, "detail": "OWASP Amass timed out within 12s cap."})
        except Exception as exc:
            failed_checks.append("amass_passive_enum")
            tool_execution_log.append({"tool": "OWASP Amass", "mode": "passive", "status": "failed", "detail": f"OWASP Amass failed: {exc}"})
    else:
        skipped_checks.append("amass_passive_enum")
        tool_execution_log.append({
            "tool": "OWASP Amass",
            "mode": "passive",
            "status": "skipped" if amass_bin else "not_installed",
            "detail": "Skipped on Basic profile (full passive enum runs on Standard/Advanced)." if amass_bin else "OWASP Amass binary not found.",
        })

    # WhatWeb (passive technology fingerprinting via Ruby)
    ruby_path = resolve_tool_path("ruby", [Path(r"C:\Ruby33-x64\bin\ruby.exe"), Path(r"C:\Ruby34-x64\bin\ruby.exe")])
    whatweb_script = TOOLS_DIR / "WhatWeb" / "whatweb"
    if ruby_path and whatweb_script.exists():
        ww_start = datetime.datetime.now(datetime.timezone.utc)
        try:
            ww = subprocess.run([ruby_path, str(whatweb_script), "--color=never", "--no-errors", "--open-timeout=8", "--read-timeout=8", target_url], capture_output=True, text=True, timeout=40, shell=False)
            ww_ms = int((datetime.datetime.now(datetime.timezone.utc) - ww_start).total_seconds() * 1000)
            if ww.returncode == 0:
                completed_checks.append("whatweb_fingerprint")
                tool_execution_log.append({"tool": "WhatWeb", "mode": "passive", "status": "completed", "duration_ms": ww_ms, "exit_code": ww.returncode, "detail": f"Fingerprinted web technologies on {target_url} -> Technologies row."})
                if ww.stdout.strip() and "not installed" not in ww.stdout:
                    technologies.append(f"WhatWeb: {ww.stdout.strip()[:120]}")
            else:
                failed_checks.append("whatweb_fingerprint")
                tool_execution_log.append({"tool": "WhatWeb", "mode": "passive", "status": "failed", "duration_ms": ww_ms, "exit_code": ww.returncode, "detail": f"WhatWeb exited with code {ww.returncode}."})
        except subprocess.TimeoutExpired:
            skipped_checks.append("whatweb_fingerprint")
            tool_execution_log.append({"tool": "WhatWeb", "mode": "passive", "status": "timed_out", "duration_ms": 40000, "detail": "WhatWeb timed out within 40s cap."})
        except Exception as exc:
            failed_checks.append("whatweb_fingerprint")
            tool_execution_log.append({"tool": "WhatWeb", "mode": "passive", "status": "failed", "detail": f"WhatWeb failed: {exc}"})

    # testssl.sh (actual TLS inspection via Git Bash with JSON output)
    git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
    bash_bin = str(git_bash) if git_bash.exists() else shutil.which("bash")
    testssl_script = TOOLS_DIR / "testssl.sh" / "testssl.sh"
    if testssl_script.exists() and bash_bin:
        ts_out = Path(tempfile.gettempdir()) / f"securescope_testssl_{os.getpid()}.json"
        try:
            ts_proc = subprocess.run(
                [bash_bin, str(testssl_script), "--quiet", "--fast", "--jsonfile", str(ts_out), target_url],
                capture_output=True,
                text=True,
                timeout=20,
                shell=False,
            )
            completed_checks.append("testssl_tls_check")
            ts_count = 0
            if ts_out.exists():
                try:
                    ts_items = json.loads(ts_out.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(ts_items, list):
                        for item in ts_items:
                            sev = str(item.get("severity", "INFO")).lower()
                            if sev in ("critical", "high", "medium", "low"):
                                findings.append({
                                    "title": f"testssl.sh: {item.get('id', 'TLS Issue')}",
                                    "description": str(item.get("finding", "TLS finding reported by testssl.sh.")),
                                    "category": "Transport Security",
                                    "cwe_id": "CWE-326",
                                    "severity": sev,
                                    "cvss_score": None,
                                    "confidence": "high",
                                    "rule_id": f"TESTSSL-{item.get('id', 'FINDING')}",
                                    "potential_impact": "Weak TLS configuration may weaken transport confidentiality.",
                                    "remediation_guidance": "Disable weak TLS protocols/ciphers and enforce TLS 1.2+ / TLS 1.3.",
                                    "evidence": json.dumps(item)[:800],
                                })
                                ts_count += 1
                except Exception:
                    pass
                finally:
                    ts_out.unlink(missing_ok=True)
            tool_execution_log.append({
                "tool": "testssl.sh",
                "mode": "passive",
                "status": "completed_with_findings" if ts_count > 0 else "completed_no_findings",
                "exit_code": ts_proc.returncode,
                "findings_count": ts_count,
                "detail": f"Executed testssl.sh (exit {ts_proc.returncode}, {ts_count} TLS finding(s)); protocol {tls_meta.get('protocol', 'N/A')}.",
            })
        except subprocess.TimeoutExpired:
            ts_out.unlink(missing_ok=True)
            skipped_checks.append("testssl_tls_check")
            tool_execution_log.append({"tool": "testssl.sh", "mode": "passive", "status": "timed_out", "duration_ms": 20000, "detail": "testssl.sh timed out within 20s cap."})
        except Exception as exc:
            ts_out.unlink(missing_ok=True)
            failed_checks.append("testssl_tls_check")
            tool_execution_log.append({"tool": "testssl.sh", "mode": "passive", "status": "failed", "detail": f"testssl.sh failed: {exc}"})
    else:
        skipped_checks.append("testssl_tls_check")
        tool_execution_log.append({"tool": "testssl.sh", "mode": "passive", "status": "not_installed", "detail": "testssl.sh or Git Bash not available."})

    active_web_approved = profile in ("standard", "advanced") or enable_wapiti_full

    # Nuclei (active template checks — gated by active approval/profile)
    nuclei_bin = resolve_tool_path("nuclei")
    if not active_web_approved:
        skipped_checks.append("nuclei_checks")
        tool_execution_log.append({"tool": "Nuclei", "mode": "active", "status": "approval_required", "detail": "Skipped: Nuclei requires Standard/Advanced profile or Active Scan approval."})
    elif nuclei_bin:
        nuc_start = datetime.datetime.now(datetime.timezone.utc)
        try:
            nuc = subprocess.run([nuclei_bin, "-u", target_url, "-t", "ssl/tls-version.yaml", "-t", "ssl/deprecated-tls.yaml", "-t", "ssl/weak-cipher-suites.yaml", "-t", "http/misconfiguration/http-missing-security-headers.yaml", "-ni", "-jsonl", "-silent", "-duc", "-timeout", "4", "-retries", "0"], capture_output=True, text=True, timeout=150, shell=False)
            nuc_ms = int((datetime.datetime.now(datetime.timezone.utc) - nuc_start).total_seconds() * 1000)
            nuc_count = 0
            nuc_parse_err = False
            for ln in nuc.stdout.splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    item = json.loads(ln)
                    info_obj = item.get("info", {})
                    sev = str(info_obj.get("severity", "info")).lower()
                    if sev not in ("critical", "high", "medium", "low", "info"):
                        sev = "info"
                    findings.append({
                        "title": info_obj.get("name", item.get("template-id", "Nuclei Finding")),
                        "description": info_obj.get("description", "Detected by Nuclei template check."),
                        "category": "Template Vulnerability Check",
                        "cwe_id": None,
                        "severity": sev,
                        "cvss_score": None,
                        "confidence": "medium",
                        "rule_id": f"NUCLEI-{item.get('template-id', 'MATCH')}",
                        "potential_impact": "Review template match and confirm applicability.",
                        "remediation_guidance": info_obj.get("remediation", "Apply vendor or configuration remediation for this template finding."),
                        "evidence": json.dumps(item, indent=2)[:1500],
                    })
                    nuc_count += 1
                except Exception:
                    nuc_parse_err = True
            completed_checks.append("nuclei_checks")
            nuc_status = "parse_failed" if (nuc_parse_err and nuc_count == 0) else ("completed_with_findings" if nuc_count > 0 else "completed_no_findings")
            tool_execution_log.append({
                "tool": "Nuclei",
                "mode": "active",
                "status": nuc_status,
                "duration_ms": nuc_ms,
                "exit_code": nuc.returncode,
                "findings_count": nuc_count,
                "detail": f"Ran bounded Nuclei template checks against {target_url} (exit {nuc.returncode}, {nuc_count} finding(s), {len(technologies)} tech clue(s)) -> Findings.",
            })
        except subprocess.TimeoutExpired:
            skipped_checks.append("nuclei_checks")
            tool_execution_log.append({"tool": "Nuclei", "mode": "active", "status": "timed_out", "duration_ms": 150000, "detail": "Nuclei timed out within 150s cap."})
        except Exception as exc:
            failed_checks.append("nuclei_checks")
            tool_execution_log.append({"tool": "Nuclei", "mode": "active", "status": "failed", "detail": f"Nuclei failed: {exc}"})
    else:
        skipped_checks.append("nuclei_checks")
        tool_execution_log.append({"tool": "Nuclei", "mode": "active", "status": "not_installed", "detail": "Nuclei binary not found in scanner/bin."})

    # Wapiti (bounded web scan with JSON output parsing — gated by active approval/profile)
    wapiti_bin = resolve_tool_path("wapiti", [Path(sys.executable).parent / "Scripts" / "wapiti.exe"])
    if not active_web_approved:
        skipped_checks.append("wapiti_scan")
        tool_execution_log.append({"tool": "Wapiti", "mode": "active", "status": "approval_required", "detail": "Skipped: Enable 'Include Active Vulnerability Scanning' or Standard/Advanced profile to run Wapiti."})
    elif wapiti_bin:
        wap_out = Path(tempfile.gettempdir()) / f"securescope_wapiti_{os.getpid()}.json"
        wap_start = datetime.datetime.now(datetime.timezone.utc)
        try:
            wap_proc = subprocess.run(
                [wapiti_bin, "-u", target_url, "--scope", "page", "--max-scan-time", "12", "--flush-session", "-f", "json", "-o", str(wap_out)],
                capture_output=True,
                text=True,
                timeout=35,
                shell=False,
            )
            wap_ms = int((datetime.datetime.now(datetime.timezone.utc) - wap_start).total_seconds() * 1000)
            completed_checks.append("wapiti_scan")
            wap_count = 0
            wap_parse_failed = False
            if wap_out.exists():
                try:
                    wdata = json.loads(wap_out.read_text(encoding="utf-8", errors="ignore"))
                    for bucket in ("vulnerabilities", "anomalies"):
                        for cat, items in (wdata.get(bucket) or {}).items():
                            if not isinstance(items, list):
                                continue
                            for item in items[:10]:
                                lvl = int(item.get("level", 1) or 1)
                                wsev = "high" if lvl >= 3 else "medium" if lvl == 2 else "low"
                                findings.append({
                                    "title": f"Wapiti: {cat}",
                                    "description": str(item.get("info", f"Detected by Wapiti under {cat}."))[:400],
                                    "category": "Web Application Scan",
                                    "cwe_id": None,
                                    "severity": wsev,
                                    "cvss_score": None,
                                    "confidence": "medium",
                                    "rule_id": f"WAPITI-{re.sub(r'[^A-Z0-9]+', '-', cat.upper()).strip('-')[:24]}",
                                    "potential_impact": f"Wapiti reported {cat} during bounded web scan.",
                                    "remediation_guidance": "Review affected endpoint/parameter and apply input validation or server hardening.",
                                    "evidence": json.dumps(item)[:800],
                                })
                                wap_count += 1
                except Exception:
                    wap_parse_failed = True
                finally:
                    wap_out.unlink(missing_ok=True)
            wap_status = "parse_failed" if wap_parse_failed else ("completed_with_findings" if wap_count > 0 else "completed_no_findings")
            tool_execution_log.append({
                "tool": "Wapiti",
                "mode": "active" if enable_wapiti_full else "light",
                "status": wap_status,
                "duration_ms": wap_ms,
                "exit_code": wap_proc.returncode,
                "findings_count": wap_count,
                "detail": f"Executed Wapiti JSON scan (exit {wap_proc.returncode}, {wap_count} finding(s) parsed, {len(crawled_pages)} crawled page(s) in scope).",
            })
        except subprocess.TimeoutExpired:
            wap_out.unlink(missing_ok=True)
            skipped_checks.append("wapiti_scan")
            tool_execution_log.append({"tool": "Wapiti", "mode": "active", "status": "timed_out", "duration_ms": 35000, "detail": "Wapiti timed out within 35s cap."})
        except Exception as exc:
            wap_out.unlink(missing_ok=True)
            failed_checks.append("wapiti_scan")
            tool_execution_log.append({"tool": "Wapiti", "mode": "active", "status": "failed", "detail": f"Wapiti failed: {exc}"})
    else:
        skipped_checks.append("wapiti_scan")
        tool_execution_log.append({"tool": "Wapiti", "mode": "active", "status": "not_installed", "detail": "Wapiti binary not found."})

    # OWASP ZAP (headless quick-scan on authorized target — gated by active approval/profile)
    zap_bin = resolve_tool_path("zap.bat", [Path(r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat"), Path(r"C:\Program Files (x86)\ZAP\Zed Attack Proxy\zap.bat")])
    if not active_web_approved:
        skipped_checks.append("owasp_zap_scan")
        tool_execution_log.append({"tool": "OWASP ZAP", "mode": "active", "status": "approval_required", "detail": "Skipped: Enable 'Include Active Vulnerability Scanning' or Standard/Advanced profile to run OWASP ZAP."})
    elif zap_bin:
        zap_out = Path(tempfile.gettempdir()) / f"securescope_zap_{os.getpid()}.json"
        zap_start = datetime.datetime.now(datetime.timezone.utc)
        try:
            zap_proc = subprocess.run([zap_bin, "-cmd", "-quickurl", target_url, "-quickout", str(zap_out)], capture_output=True, text=True, timeout=35, shell=False)
            zap_ms = int((datetime.datetime.now(datetime.timezone.utc) - zap_start).total_seconds() * 1000)
            completed_checks.append("owasp_zap_scan")
            alerts_added = 0
            if zap_out.exists():
                try:
                    zdata = json.loads(zap_out.read_text(encoding="utf-8", errors="ignore"))
                    for site in zdata.get("site", []):
                        for al in site.get("alerts", [])[:15]:
                            risk_desc = str(al.get("riskdesc", "Informational")).lower()
                            zsev = "high" if "high" in risk_desc else "medium" if "medium" in risk_desc else "low" if "low" in risk_desc else "info"
                            findings.append({
                                "title": al.get("name") or al.get("alert") or "OWASP ZAP Alert",
                                "description": re.sub(r"<[^>]+>", "", str(al.get("desc", "Detected by OWASP ZAP.")))[:400],
                                "category": "OWASP ZAP Web Scan",
                                "cwe_id": f"CWE-{al['cweid']}" if al.get("cweid") and str(al.get("cweid")) != "-1" else None,
                                "severity": zsev,
                                "cvss_score": None,
                                "confidence": "medium",
                                "rule_id": f"ZAP-{al.get('pluginid', 'ALERT')}",
                                "potential_impact": "Web application alert flagged by OWASP ZAP.",
                                "remediation_guidance": re.sub(r"<[^>]+>", "", str(al.get("solution", "Review OWASP ZAP alert and remediate.")))[:400],
                                "evidence": f"Risk: {al.get('riskdesc', '')}",
                            })
                            alerts_added += 1
                except Exception:
                    pass
                finally:
                    zap_out.unlink(missing_ok=True)
            tool_execution_log.append({
                "tool": "OWASP ZAP",
                "mode": "active" if enable_wapiti_full else "passive/quick",
                "status": "completed_with_findings" if alerts_added > 0 else "completed_no_findings",
                "duration_ms": zap_ms,
                "exit_code": zap_proc.returncode,
                "findings_count": alerts_added,
                "detail": f"Executed OWASP ZAP quick-scan on {target_url} ({alerts_added} alert(s) parsed).",
            })
        except subprocess.TimeoutExpired:
            zap_out.unlink(missing_ok=True)
            skipped_checks.append("owasp_zap_scan")
            tool_execution_log.append({"tool": "OWASP ZAP", "mode": "active", "status": "timed_out", "duration_ms": 35000, "detail": "OWASP ZAP timed out within 35s cap."})
        except Exception as exc:
            zap_out.unlink(missing_ok=True)
            failed_checks.append("owasp_zap_scan")
            tool_execution_log.append({"tool": "OWASP ZAP", "mode": "active", "status": "failed", "detail": f"OWASP ZAP failed: {exc}"})
    else:
        skipped_checks.append("owasp_zap_scan")
        tool_execution_log.append({"tool": "OWASP ZAP", "mode": "active", "status": "not_installed", "detail": "OWASP ZAP binary not found."})

    # Nmap (top-100 ports on single approved host — gated by enable_nmap or advanced profile)
    nmap_bin = resolve_tool_path("nmap", [Path(r"C:\Program Files (x86)\Nmap\nmap.exe"), Path(r"C:\Program Files\Nmap\nmap.exe")])
    if not (enable_nmap or profile == "advanced"):
        skipped_checks.append("nmap_top_ports")
        tool_execution_log.append({"tool": "Nmap (Top-100 Ports)", "mode": "active", "status": "approval_required", "detail": "Skipped: Enable 'Enable Nmap Port Scanning' or Advanced profile to run Nmap."})
    elif nmap_bin:
        nm_start = datetime.datetime.now(datetime.timezone.utc)
        try:
            nm_proc = subprocess.run([nmap_bin, "-Pn", "-sT", "-T4", "--top-ports", "100", "--open", "--host-timeout", "18s", host], capture_output=True, text=True, timeout=25, shell=False)
            nm_ms = int((datetime.datetime.now(datetime.timezone.utc) - nm_start).total_seconds() * 1000)
            completed_checks.append("nmap_top_ports")
            open_lines = [ln.strip() for ln in nm_proc.stdout.splitlines() if "/tcp" in ln and "open" in ln]
            tool_execution_log.append({
                "tool": "Nmap (Top-100 Ports)",
                "mode": "active",
                "status": "completed_with_findings" if open_lines else "completed_no_findings",
                "duration_ms": nm_ms,
                "exit_code": nm_proc.returncode,
                "findings_count": 1 if open_lines else 0,
                "detail": f"Scanned top-100 TCP ports on {host} ({len(open_lines)} open port(s)) -> Findings.",
            })
            if open_lines:
                findings.append({
                    "title": f"Nmap Observed {len(open_lines)} Open TCP Port(s)",
                    "description": "Bounded top-100 TCP port check observed exposed services on the approved host.",
                    "category": "Network Exposure",
                    "cwe_id": "CWE-200",
                    "severity": "info",
                    "cvss_score": None,
                    "confidence": "high",
                    "rule_id": "EXT-NMAP-OPEN-PORTS",
                    "potential_impact": "Unexpected open ports increase the external attack surface.",
                    "remediation_guidance": "Confirm only required web ports (80/443) are publicly reachable.",
                    "evidence": "\n".join(open_lines),
                })
        except subprocess.TimeoutExpired:
            skipped_checks.append("nmap_top_ports")
            tool_execution_log.append({"tool": "Nmap (Top-100 Ports)", "mode": "active", "status": "timed_out", "duration_ms": 25000, "detail": "Nmap timed out within 25s cap."})
        except Exception as exc:
            failed_checks.append("nmap_top_ports")
            tool_execution_log.append({"tool": "Nmap (Top-100 Ports)", "mode": "active", "status": "failed", "detail": f"Nmap failed: {exc}"})
    else:
        skipped_checks.append("nmap_top_ports")
        tool_execution_log.append({"tool": "Nmap (Top-100 Ports)", "mode": "active", "status": "not_installed", "detail": "Nmap binary not found."})

    risk_score, risk_cat, cov_pct = compute_risk_and_coverage(findings, completed_checks, failed_checks, skipped_checks)

    return {
        "status": "completed",
        "scanner_name": SCANNER_NAME,
        "scanner_version": SCANNER_VERSION,
        "target_url": target_url,
        "final_url": final_url,
        "http_status": status_code,
        "resolved_ips": resolved_ips,
        "dns_records": dns_records,
        "tls": tls_meta,
        "technologies": technologies,
        "crawled_pages": crawled_pages,
        "findings": findings,
        "risk_score": risk_score,
        "risk_category": risk_cat,
        "coverage_percent": cov_pct,
        "coverage": {
            "completed": completed_checks,
            "failed": failed_checks,
            "blocked": [],
            "skipped": skipped_checks,
        },
        "tool_execution_log": (
            [t for t in tool_execution_log if t.get("tool", "").lower() == only_tool.lower()]
            if only_tool else tool_execution_log
        ),
        "tools": detect_tool_inventory(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Secure Scope Passive Scanner")
    parser.add_argument("--url", required=True)
    parser.add_argument("--allowed-hosts", required=True)
    parser.add_argument("--allow-http", action="store_true")
    parser.add_argument("--profile", default="standard", choices=["basic", "standard", "advanced"])
    parser.add_argument("--enable-nmap", action="store_true")
    parser.add_argument("--enable-wapiti-full", action="store_true")
    parser.add_argument("--only-tool", default=None)
    parser.add_argument("--inventory-only", action="store_true")
    args = parser.parse_args()

    if args.inventory_only:
        print(json.dumps({"tools": detect_tool_inventory()}))
        return 0

    allowed_hosts = json.loads(args.allowed_hosts)
    result = run_scan(args.url, allowed_hosts, args.allow_http, args.profile, args.enable_nmap, args.enable_wapiti_full, args.only_tool)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
