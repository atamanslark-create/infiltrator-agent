import hashlib
import json
import re


def validate_spec(spec):
    if not re.fullmatch(r"[a-f0-9]{16}", spec["id"]) or not re.fullmatch(
        r"[A-Za-z0-9_+-][A-Za-z0-9_.+-]{0,99}\.(bat|exe|ps1|zip)", spec["filename"], re.I
    ):
        raise ValueError("Некорректное имя файла")
    if not re.fullmatch(r"[a-f0-9]{64}", spec["sha256"]) or not 0 < spec["size"] <= 20 * 1024 * 1024:
        raise ValueError("Некорректный размер или хеш")
    if spec["filename"].split(".")[0].upper() in {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(10)),
        *(f"LPT{i}" for i in range(10)),
    }:
        raise ValueError("Зарезервированное имя Windows")


def revision(files):
    normalized = sorted(files, key=lambda item: item["id"])
    if len({item["id"] for item in normalized}) != len(normalized):
        raise ValueError("Повторяющийся идентификатор")
    for spec in normalized:
        validate_spec(spec)
    return hashlib.sha256(json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
