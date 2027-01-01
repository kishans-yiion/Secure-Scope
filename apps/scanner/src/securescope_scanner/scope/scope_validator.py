"""Scope policy validator facade."""

from .ip_validator import is_blocked_ip
from .target_validator import validate_url_and_dns
from .redirect_validator import ScopeSafeRedirectHandler

__all__ = ["is_blocked_ip", "validate_url_and_dns", "ScopeSafeRedirectHandler"]
