"""Timeout helpers for bounded tool execution."""

DEFAULT_PASSIVE_TIMEOUT = 15
DEFAULT_ACTIVE_TIMEOUT = 120


def clamp_timeout(seconds: int, max_seconds: int = 300) -> int:
    return max(1, min(int(seconds), max_seconds))
