"""Scope-safe HTTP redirect handler."""

import urllib.error
import urllib.request
from typing import Dict, List
from .target_validator import validate_url_and_dns


class ScopeSafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allowed_hosts: List[str], allow_http: bool, redirect_log: List[Dict[str, str]]):
        super().__init__()
        self.allowed_hosts = allowed_hosts
        self.allow_http = allow_http
        self.redirect_log = redirect_log

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        ok, reason, _ = validate_url_and_dns(newurl, self.allowed_hosts, self.allow_http)
        self.redirect_log.append({"to": newurl, "allowed": str(ok), "reason": reason})
        if not ok:
            raise urllib.error.URLError(f"Blocked redirect to out-of-scope or unsafe target: {reason}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)
