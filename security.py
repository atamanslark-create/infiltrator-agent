import base64
import hashlib
import hmac
import json
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def pin_hash(pin: str) -> str:
    if not pin.isascii() or not pin.isdigit() or not 6 <= len(pin) <= 12:
        raise ValueError("PIN должен содержать от 6 до 12 цифр")
    salt = os.urandom(16)
    result = hashlib.scrypt(pin.encode(), salt=salt, n=16384, r=8, p=1)
    return base64.b64encode(salt + result).decode()


def pin_matches(pin: str, encoded: str) -> bool:
    try:
        raw = base64.b64decode(encoded, validate=True)
        if len(raw) != 80:
            return False
        result = hashlib.scrypt(pin.encode(), salt=raw[:16], n=16384, r=8, p=1)
        return hmac.compare_digest(result, raw[16:])
    except (ValueError, TypeError):
        return False


def canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign(payload: dict, key: Ed25519PrivateKey) -> dict:
    return {"payload": payload, "signature": base64.b64encode(key.sign(canonical(payload))).decode()}


def verify(envelope: dict, public_key: str) -> dict:
    Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key, validate=True)).verify(
        base64.b64decode(envelope["signature"], validate=True), canonical(envelope["payload"])
    )
    return envelope["payload"]
