"""Core logic for the local encrypted Password Manager."""
from __future__ import annotations

import base64
import csv
import json
import math
import os
import secrets
import string
from pathlib import Path
from typing import Any, Iterable

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

VAULT_VERSION = 1
DEFAULT_ITERATIONS = 600_000
SALT_BYTES = 16
MIN_MASTER_LENGTH = 8
MAX_PASSWORD_LENGTH = 128
MAX_FIELD_LENGTH = 200
SYMBOLS = "!@#$%^&*()-_=+[]{}:,.?/"


class VaultError(Exception):
    """Base error for vault operations."""


class InvalidMasterPassword(VaultError):
    """Raised when decryption fails due to a wrong master password or damaged file."""


class VaultFormatError(VaultError):
    """Raised when the vault file does not match the expected format."""


def derive_key(master_password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    if not isinstance(master_password, str) or not master_password:
        raise VaultError("Master password cannot be empty.")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 8:
        raise VaultError("Salt must be at least 8 bytes.")
    if not isinstance(iterations, int) or iterations < 1000:
        raise VaultError("Iteration count must be at least 1,000.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes(salt),
        iterations=iterations,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))


def encrypt_vault(
    entries: Iterable[dict[str, str]],
    master_password: str,
    iterations: int = DEFAULT_ITERATIONS,
    salt: bytes | None = None,
) -> dict[str, Any]:
    items = list(entries)
    if not all(isinstance(item, dict) for item in items):
        raise VaultError("Vault entries must be dictionaries.")
    salt_bytes = salt if salt is not None else secrets.token_bytes(SALT_BYTES)
    key = derive_key(master_password, salt_bytes, iterations)
    plaintext = json.dumps(items, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    token = Fernet(key).encrypt(plaintext).decode("ascii")
    return {
        "version": VAULT_VERSION,
        "kdf": "pbkdf2-hmac-sha256",
        "iterations": int(iterations),
        "salt": base64.b64encode(salt_bytes).decode("ascii"),
        "token": token,
    }


def decrypt_vault(payload: Any, master_password: str) -> list[dict[str, str]]:
    if not isinstance(payload, dict):
        raise VaultFormatError("Vault payload is not an object.")
    if payload.get("version") != VAULT_VERSION:
        raise VaultFormatError("Unsupported vault version.")
    if payload.get("kdf") != "pbkdf2-hmac-sha256":
        raise VaultFormatError("Unsupported key derivation method.")
    try:
        salt = base64.b64decode(payload["salt"], validate=True)
        iterations = int(payload["iterations"])
        token = str(payload["token"]).encode("ascii")
    except Exception as exc:
        raise VaultFormatError("Vault payload is missing required fields.") from exc
    key = derive_key(master_password, salt, iterations)
    try:
        plaintext = Fernet(key).decrypt(token)
    except InvalidToken as exc:
        raise InvalidMasterPassword("Incorrect master password or damaged vault.") from exc
    try:
        entries = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise VaultFormatError("Decrypted vault data is not valid JSON.") from exc
    if not isinstance(entries, list) or not all(isinstance(item, dict) for item in entries):
        raise VaultFormatError("Decrypted vault data has an unexpected shape.")
    return entries


def generate_password(
    length: int = 16,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
) -> str:
    if not isinstance(length, int) or isinstance(length, bool):
        raise ValueError("Password length must be a whole number.")
    if not 4 <= length <= MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password length must be between 4 and {MAX_PASSWORD_LENGTH}.")
    pools: list[str] = []
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append(SYMBOLS)
    if not pools:
        raise ValueError("Select at least one character type.")
    if length < len(pools):
        raise ValueError(f"Length must be at least {len(pools)} to include every selected character type.")
    all_chars = "".join(pools)
    chars = [secrets.choice(pool) for pool in pools]
    chars.extend(secrets.choice(all_chars) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def estimate_entropy_bits(password: str) -> float:
    if not password:
        return 0.0
    pool_size = 0
    if any(ch in string.ascii_lowercase for ch in password):
        pool_size += 26
    if any(ch in string.ascii_uppercase for ch in password):
        pool_size += 26
    if any(ch in string.digits for ch in password):
        pool_size += 10
    if any(ch in SYMBOLS or (not ch.isalnum() and not ch.isspace()) for ch in password):
        pool_size += len(SYMBOLS)
    if any(ch.isspace() for ch in password):
        pool_size += 1
    if pool_size == 0:
        return 0.0
    return round(len(password) * math.log2(pool_size), 1)


def strength_label(bits: float) -> str:
    if bits < 40:
        return "Weak"
    if bits < 60:
        return "Fair"
    if bits < 80:
        return "Good"
    return "Strong"


def clean_entry(platform: str, user_id: str, password: str) -> dict[str, str]:
    platform_clean = str(platform or "").strip()
    user_clean = str(user_id or "").strip()
    password_value = str(password or "")
    if not platform_clean or not user_clean or not password_value:
        raise ValueError("Platform, user ID and password are required.")
    if len(platform_clean) > MAX_FIELD_LENGTH or len(user_clean) > MAX_FIELD_LENGTH:
        raise ValueError(f"Platform and user ID must be {MAX_FIELD_LENGTH} characters or fewer.")
    if len(password_value) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"Password must be {MAX_PASSWORD_LENGTH} characters or fewer.")
    return {"platform": platform_clean, "user_id": user_clean, "password": password_value}


def entry_key(entry: dict[str, str]) -> tuple[str, str]:
    return (str(entry.get("platform", "")).strip().lower(), str(entry.get("user_id", "")).strip().lower())


def upsert_entry(
    entries: Iterable[dict[str, str]], platform: str, user_id: str, password: str
) -> tuple[list[dict[str, str]], str]:
    new_entry = clean_entry(platform, user_id, password)
    key = entry_key(new_entry)
    result: list[dict[str, str]] = []
    updated = False
    for entry in entries:
        if entry_key(entry) == key:
            result.append(new_entry)
            updated = True
        else:
            result.append(entry)
    if not updated:
        result.append(new_entry)
    return result, "updated" if updated else "added"


def search_entries(entries: Iterable[dict[str, str]], query: str = "") -> list[dict[str, str]]:
    term = str(query or "").strip().lower()
    if not term:
        return list(entries)
    return [
        entry
        for entry in entries
        if term in str(entry.get("platform", "")).lower()
        or term in str(entry.get("user_id", "")).lower()
    ]


def delete_entry(
    entries: Iterable[dict[str, str]], platform: str, user_id: str
) -> tuple[list[dict[str, str]], bool]:
    key = (str(platform or "").strip().lower(), str(user_id or "").strip().lower())
    result: list[dict[str, str]] = []
    removed = False
    for entry in entries:
        if entry_key(entry) == key and not removed:
            removed = True
            continue
        result.append(entry)
    return result, removed


def read_legacy_csv(csv_path: str | os.PathLike[str]) -> list[dict[str, str]]:
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"Legacy CSV not found: {path}")
    entries: list[dict[str, str]] = []
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            return entries
        header_map = {name.strip().lower(): name for name in reader.fieldnames}
        platform_col = header_map.get("platform")
        password_col = header_map.get("password")
        user_col = header_map.get("userid") or header_map.get("user_id") or header_map.get("email") or header_map.get("username")
        if not platform_col or not password_col or not user_col:
            raise ValueError("Legacy CSV needs Platform, UserId/Email and Password columns.")
        for row in reader:
            platform = str(row.get(platform_col) or "").strip()
            user_id = str(row.get(user_col) or "").strip()
            password = str(row.get(password_col) or "")
            if not platform and not user_id and not password:
                continue
            try:
                entries.append(clean_entry(platform, user_id, password))
            except ValueError:
                continue
    return entries


class Vault:
    """Encrypted JSON vault with PBKDF2-derived Fernet key and atomic writes."""

    def __init__(self, path: str | os.PathLike[str], iterations: int = DEFAULT_ITERATIONS):
        self.path = Path(path)
        self.iterations = int(iterations)
        self._salt: bytes | None = None
        self._iterations: int | None = None

    def exists(self) -> bool:
        return self.path.exists()

    def create(self, master_password: str) -> list[dict[str, str]]:
        if self.exists():
            raise VaultError("A vault already exists at this location.")
        if not isinstance(master_password, str) or len(master_password) < MIN_MASTER_LENGTH:
            raise VaultError(f"Master password must be at least {MIN_MASTER_LENGTH} characters.")
        salt = secrets.token_bytes(SALT_BYTES)
        payload = encrypt_vault([], master_password, self.iterations, salt=salt)
        self._write_payload(payload)
        self._salt = salt
        self._iterations = self.iterations
        return []

    def load(self, master_password: str) -> list[dict[str, str]]:
        if not self.exists():
            raise FileNotFoundError("Vault file does not exist yet.")
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            entries = decrypt_vault(payload, master_password)
            salt = base64.b64decode(payload["salt"], validate=True)
            iterations = int(payload["iterations"])
        except InvalidMasterPassword:
            raise
        except VaultError:
            raise
        except Exception as exc:
            raise VaultFormatError("Vault file is unreadable or damaged.") from exc
        self._salt = salt
        self._iterations = iterations
        return entries

    def save(self, master_password: str, entries: Iterable[dict[str, str]]) -> None:
        if self._salt is None or self._iterations is None:
            raise VaultError("Unlock or create the vault before saving.")
        payload = encrypt_vault(entries, master_password, self._iterations, salt=self._salt)
        self._write_payload(payload)

    def _write_payload(self, payload: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        temp_path = self.path.with_name(self.path.name + ".tmp")
        file_descriptor = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(file_descriptor, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_path, self.path)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        finally:
            if temp_path.exists():
                try:
                    temp_path.unlink()
                except OSError:
                    pass
