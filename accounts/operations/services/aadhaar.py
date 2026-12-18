"""Privacy-preserving Aadhaar lookup helpers for operational views."""
import hashlib
import hmac
from django.conf import settings


def normalize_aadhaar(value):
    value = (value or '').strip().replace(' ', '').replace('-', '')
    if not value.isascii() or not value.isdigit() or len(value) != 12:
        raise ValueError('Enter a valid 12-digit Aadhaar number.')
    return value


def lookup_digest(value):
    normalized = normalize_aadhaar(value)
    key = getattr(settings, 'AADHAAR_LOOKUP_KEY', None)
    if not key:
        raise RuntimeError('Aadhaar lookup is not configured.')
    return hmac.new(key.encode(), normalized.encode(), hashlib.sha256).hexdigest()
