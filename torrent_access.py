"""Common parts of Xray access.log patterns for detection and TCP ownership."""

# Keep spaces verbatim for route lookup. A second arrow makes attribution ambiguous.
TAG = r"[^\s\[\]]+(?: +(?!-> |>> )[^\s\[\]]+)*"
ROUTE_START = rf"\[({TAG}) (?:->|>>) "


def log_user(email):
    """Only log panel IDs, never a username or a cascade credential."""
    prefix, dot, _ = (email or "").partition(".")
    return prefix if dot and prefix.isdecimal() else "unknown"
