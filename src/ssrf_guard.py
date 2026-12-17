import ipaddress
import socket
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"http", "https"}


def validate_target_url(raw_url: str) -> dict:
    """
    Validates a user-supplied target URL to prevent SSRF attacks.
    Blocks non-HTTP(S) schemes and any host resolving to private,
    loopback, or link-local IP ranges.
    """
    cleaned_url = raw_url.strip()
    parsed = urlparse(cleaned_url)
    scheme = parsed.scheme.lower()

    if scheme not in ALLOWED_SCHEMES or not parsed.hostname:
        return {"url": raw_url, "allowed": False, "reason": "Invalid URL or disallowed scheme"}

    try:
        resolved_ip = socket.gethostbyname(parsed.hostname)
        ip_obj = ipaddress.ip_address(resolved_ip)
    except (socket.gaierror, ValueError) as exc:
        return {"url": raw_url, "allowed": False, "reason": f"DNS resolution failed: {exc}"}

    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
        return {
            "url": raw_url,
            "allowed": False,
            "resolved_ip": resolved_ip,
            "reason": "Blocked: resolves to private/internal network range",
        }

    return {
        "url": cleaned_url,
        "allowed": True,
        "resolved_ip": resolved_ip,
        "reason": "Authorized public target",
    }


if __name__ == "__main__":
    test_targets = [
        "https://example.com",
        "  HTTP://example.com/login  ",
        "http://192.168.1.10/admin",
        "http://127.0.0.1:8080/internal",
        "file:///etc/passwd",
    ]
    for target in test_targets:
        print(validate_target_url(target))
