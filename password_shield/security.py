"""Security helpers for Password Shield."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import string
import struct
import time
from collections.abc import Callable
from urllib.error import URLError
from urllib.request import Request, urlopen

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PBKDF2_ITERATIONS = 390_000
DEFAULT_PASSWORD_LENGTH = 20
DEFAULT_TOTP_DIGITS = 6
DEFAULT_TOTP_PERIOD = 30
SYMBOLS = "!@#$%^&*()-_=+[]{}:,.?"
HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/"


def generate_salt(length: int = 16) -> bytes:
    return secrets.token_bytes(length)


def derive_fernet_key(master_password: str, salt: bytes) -> bytes:
    password_bytes = master_password.encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password_bytes))


def build_cipher(master_password: str, salt: bytes) -> Fernet:
    return Fernet(derive_fernet_key(master_password, salt))


def generate_password(length: int = DEFAULT_PASSWORD_LENGTH, use_symbols: bool = True) -> str:
    if length < 12:
        raise ValueError("Password length must be at least 12 characters.")

    alphabet_groups = [
        string.ascii_lowercase,
        string.ascii_uppercase,
        string.digits,
    ]
    if use_symbols:
        alphabet_groups.append(SYMBOLS)

    password_chars = [secrets.choice(group) for group in alphabet_groups]
    all_chars = "".join(alphabet_groups)

    while len(password_chars) < length:
        password_chars.append(secrets.choice(all_chars))

    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars)


def evaluate_password_strength(password: str) -> dict[str, int | str]:
    length = len(password)
    score = 0

    if length >= 12:
        score += 1
    if length >= 16:
        score += 1
    if any(char.islower() for char in password) and any(char.isupper() for char in password):
        score += 1
    if any(char.isdigit() for char in password):
        score += 1
    if any(char in SYMBOLS for char in password):
        score += 1

    score = max(0, min(score, 4))
    if length < 10 or score <= 1:
        label = "Weak"
    elif score == 2:
        label = "Fair"
    elif score == 3:
        label = "Strong"
    else:
        label = "Very strong"

    return {
        "score": score,
        "label": label,
        "length": length,
    }


def check_password_breach(
    password: str,
    fetcher: Callable[[str, int], str] | None = None,
    timeout: int = 5,
) -> dict[str, int | bool | str]:
    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]

    range_fetcher = fetcher or _fetch_hibp_range
    try:
        response_text = range_fetcher(prefix, timeout)
    except (OSError, TimeoutError, URLError):
        return {
            "breached": False,
            "breach_count": 0,
            "error": "Breach check unavailable",
        }

    for line in response_text.splitlines():
        if ":" not in line:
            continue
        returned_suffix, count_text = line.split(":", 1)
        if returned_suffix.strip().upper() != suffix:
            continue
        try:
            count = int(count_text.strip())
        except ValueError:
            count = 0
        return {
            "breached": count > 0,
            "breach_count": count,
            "error": "",
        }

    return {
        "breached": False,
        "breach_count": 0,
        "error": "",
    }


def build_password_health_report(
    password: str,
    fetcher: Callable[[str, int], str] | None = None,
    checked_at: str = "",
) -> dict[str, int | bool | str]:
    strength = evaluate_password_strength(password)
    breach = check_password_breach(password, fetcher=fetcher)
    return {
        "score": strength["score"],
        "label": strength["label"],
        "length": strength["length"],
        "breached": breach["breached"],
        "breach_count": breach["breach_count"],
        "checked_at": checked_at,
        "error": breach["error"],
    }


def generate_totp_secret(length: int = 32) -> str:
    return base64.b32encode(secrets.token_bytes(length)).decode("ascii").rstrip("=")


def normalize_totp_secret(secret: str) -> str:
    cleaned = re.sub(r"[^A-Z2-7]", "", secret.upper())
    if not cleaned:
        return ""
    padding = "=" * ((8 - len(cleaned) % 8) % 8)
    try:
        base64.b32decode(cleaned + padding, casefold=True)
    except (ValueError, base64.binascii.Error):
        raise ValueError("TOTP secret must be valid Base32 text.")
    return cleaned


def generate_totp_code(
    secret: str,
    for_time: int | None = None,
    digits: int = DEFAULT_TOTP_DIGITS,
    period: int = DEFAULT_TOTP_PERIOD,
) -> tuple[str, int]:
    normalized_secret = normalize_totp_secret(secret)
    timestamp = int(for_time if for_time is not None else time.time())
    counter = timestamp // period
    remaining = period - (timestamp % period)
    padding = "=" * ((8 - len(normalized_secret) % 8) % 8)
    key = base64.b32decode(normalized_secret + padding, casefold=True)
    message = struct.pack(">Q", counter)
    digest = hmac.new(key, message, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    code = str(binary % (10**digits)).zfill(digits)
    return code, remaining


def _fetch_hibp_range(prefix: str, timeout: int) -> str:
    request = Request(
        f"{HIBP_RANGE_URL}{prefix}",
        headers={"User-Agent": "PasswordShield/1.0"},
    )
    with urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8")
