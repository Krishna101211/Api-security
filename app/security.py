"""URL validation and short-code generation.

Our short links redirect people to whatever URL we stored. If we stored
anything, attackers could hide a dangerous address behind our link.
So every URL must pass validate_url() before it is saved.
"""

import ipaddress
import secrets
import string
from urllib.parse import urlsplit

MAX_URL_LENGTH = 2048
CODE_LENGTH = 7
CODE_CHARACTERS = string.ascii_letters + string.digits  # a-z, A-Z, 0-9


def validate_url(url: str) -> str:
    """Return the URL if it is safe, otherwise raise ValueError."""
    url = url.strip()

    if len(url) > MAX_URL_LENGTH:
        raise ValueError(f"URL must be at most {MAX_URL_LENGTH} characters")

    # No spaces, tabs, line breaks or other invisible control characters.
    # Browsers silently drop some of them, so the address a person reads
    # and the address the browser opens could differ.
    if "\\" in url or any(ch.isspace() or not ch.isprintable() for ch in url):
        raise ValueError("URL contains invalid characters")

    try:
        parts = urlsplit(url)
        hostname = parts.hostname
    except ValueError:
        raise ValueError("URL is not valid")

    # 1. Only web links. Blocks javascript:, data:, file:, ftp: ...
    if parts.scheme not in ("http", "https"):
        raise ValueError("URL must start with http:// or https://")

    if not hostname:
        raise ValueError("URL must contain a domain name")

    # 2. No "user@" part. https://google.com@evil.com really opens evil.com.
    if "@" in parts.netloc:
        raise ValueError("URL must not contain a username or password")

    # 3. No private or internal addresses.
    if is_ip_address(hostname):
        # is_global is False for 127.0.0.1, 10.x.x.x, 192.168.x.x, 169.254.x.x ...
        if not ipaddress.ip_address(hostname).is_global:
            raise ValueError("URL must not point to a private or internal address")
    else:
        if hostname == "localhost" or hostname.endswith(".localhost"):
            raise ValueError("URL must not point to a private or internal address")
        # 4. A real domain has a dot and ends with letters: example.com
        if "." not in hostname or not hostname.split(".")[-1].isalpha():
            raise ValueError("URL must contain a valid domain name")

    return url


def is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def generate_short_code() -> str:
    """Create a random code such as 'aZ3kP9x'.

    `secrets` is used instead of `random` because its output cannot be
    predicted, so nobody can guess other people's links.
    """
    return "".join(secrets.choice(CODE_CHARACTERS) for _ in range(CODE_LENGTH))
