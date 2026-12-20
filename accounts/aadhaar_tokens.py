"""Helpers for browser-encrypted Aadhaar tokens.

Aadhaar numbers are encrypted by JavaScript in the browser (see
``static/js/aadhaar_crypto.js``). The server only validates the encrypted
token and derives a deterministic SHA-256 lookup digest from it. No
encryption key is stored in the environment or used on the server.
"""
import base64
import hashlib
import re

TOKEN_PREFIX = "ja1:"
TOKEN_PATTERN = re.compile(r"^ja1:(\d{4}):([A-Za-z0-9_-]+)$")
TOKEN_BYTES = 12 + 12 + 16  # 12-byte IV + 12-byte plaintext + 16-byte GCM tag


def normalize_token(value):
    """Validate a browser-encrypted Aadhaar token and return it stripped."""
    token = (value or "").strip()
    match = TOKEN_PATTERN.match(token)
    if not match:
        raise ValueError("Invalid encrypted Aadhaar token.")
    payload = match.group(2)
    try:
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
    except Exception as exc:
        raise ValueError("Invalid encrypted Aadhaar token.") from exc
    if len(raw) != TOKEN_BYTES:
        raise ValueError("Invalid encrypted Aadhaar token.")
    return token


def token_last4(token):
    """Return the last four Aadhaar digits embedded in a valid token."""
    token = normalize_token(token)
    return token.split(":", 2)[1]


def lookup_digest(token):
    """Return the deterministic database lookup digest for a token."""
    token = normalize_token(token)
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
