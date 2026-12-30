"""
Authoritative server-side password analysis, entropy, crack-time,
and masking engine mirroring the client-side CipherGuard suite.
"""

from __future__ import annotations

import math
import re
from typing import Any

COMMON_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789", "12345",
    "1234", "111111", "1234567", "dragon", "123123", "baseball", "abc123",
    "football", "monkey", "letmein", "shadow", "master", "666666", "qwertyuiop",
    "123321", "mustang", "1234567890", "michael", "654321", "superman",
    "1qaz2wsx", "7777777", "121212", "000000", "qazwsx", "123qwe", "killer",
    "trustno1", "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter", "buster",
    "soccer", "harley", "batman", "andrew", "tigger", "sunshine", "iloveyou",
    "2000", "charlie", "robert", "thomas", "hockey", "ranger", "daniel",
    "starwars", "klaster", "112233", "george", "computer", "michelle", "jessica",
    "pepper", "1111", "zxcvbn", "555555", "11111111", "131313", "freedom",
    "777777", "pass", "maggie", "159753", "aaaaaa", "ginger", "princess",
    "joshua", "cheese", "amanda", "summer", "love", "ashley", "nicole",
    "chelsea", "biteme", "matthew", "access", "yankees", "987654321", "dallas",
    "austin", "thunder", "taylor", "matrix", "admin", "welcome", "pakistan",
    "islamabad",
}

KEYBOARD_SEQUENCES = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "0987654321",
    "abcdefghijklmnopqrstuvwxyz",
)

LEET_MAP = {
    "@": "a", "4": "a", "8": "b", "(": "c", "3": "e", "6": "g",
    "#": "h", "1": "i", "!": "i", "|": "l", "0": "o", "5": "s",
    "$": "s", "7": "t", "+": "t", "2": "z",
}


def normalize_leet(value: str) -> str:
    return "".join(LEET_MAP.get(ch, ch) for ch in value.lower())


def has_sequential_pattern(pw: str) -> bool:
    lower = pw.lower()
    if len(lower) < 3:
        return False
    for i in range(len(lower) - 2):
        chunk = lower[i : i + 3]
        for seq in KEYBOARD_SEQUENCES:
            if chunk in seq or chunk in seq[::-1]:
                return True
    return False


def mask_password(pw: str) -> str:
    """Return a non-reversible preview (e.g. 'Tr••••••3') safe for logs/history."""
    if not pw:
        return ""
    length = len(pw)
    if length <= 2:
        return "•" * length
    if length <= 4:
        return pw[0] + "•" * (length - 1)
    hidden = min(length - 3, 12)
    return f"{pw[:2]}{'•' * hidden}{pw[-1]}"


def calculate_entropy_metrics(pw: str) -> dict[str, Any]:
    if not pw:
        return {
            "length": 0,
            "pool_size": 0,
            "pool_labels": [],
            "raw_entropy": 0.0,
            "effective_entropy": 0.0,
            "range_label": "No input",
        }

    pool_size = 0
    pool_labels: list[str] = []
    if re.search(r"[a-z]", pw):
        pool_size += 26
        pool_labels.append("Lowercase (26)")
    if re.search(r"[A-Z]", pw):
        pool_size += 26
        pool_labels.append("Uppercase (26)")
    if re.search(r"[0-9]", pw):
        pool_size += 10
        pool_labels.append("Digits (10)")
    if re.search(r"[^a-zA-Z0-9]", pw):
        pool_size += 33
        pool_labels.append("Symbols (33)")

    length = len(pw)
    raw_entropy = length * math.log2(pool_size) if pool_size > 0 else 0.0

    penalty = 1.0
    normalized = re.sub(r"[^a-z]", "", normalize_leet(pw))
    if pw.lower() in COMMON_PASSWORDS or normalized in COMMON_PASSWORDS:
        penalty *= 0.25
    if re.search(r"(.)\1{2,}", pw):
        penalty *= 0.75
    if has_sequential_pattern(pw):
        penalty *= 0.70
    if re.search(r"(19|20)\d{2}", pw):
        penalty *= 0.85

    effective_entropy = raw_entropy * penalty

    if effective_entropy >= 80:
        range_label = "Very Strong (80+ bits)"
    elif effective_entropy >= 60:
        range_label = "Strong (60-79 bits)"
    elif effective_entropy >= 36:
        range_label = "Moderate (36-59 bits)"
    else:
        range_label = "Very Weak (< 36 bits)"

    return {
        "length": length,
        "pool_size": pool_size,
        "pool_labels": pool_labels,
        "raw_entropy": round(raw_entropy, 2),
        "effective_entropy": round(effective_entropy, 2),
        "range_label": range_label,
    }


def analyze_password(pw: str, guesses_per_second: float = 1e9) -> dict[str, Any]:
    entropy = calculate_entropy_metrics(pw)
    checks = {
        "len": len(pw) >= 12,
        "upper": bool(re.search(r"[A-Z]", pw)),
        "lower": bool(re.search(r"[a-z]", pw)),
        "num": bool(re.search(r"[0-9]", pw)),
        "sym": bool(re.search(r"[^a-zA-Z0-9]", pw)),
        "pattern": True,
    }

    weaknesses: list[str] = []
    suggestions: list[str] = []

    score = min(40, len(pw) * 3)
    variety = 0

    if checks["upper"]:
        score += 12
        variety += 1
    else:
        suggestions.append("Add uppercase letters (A-Z) to expand the character search space.")

    if checks["lower"]:
        score += 12
        variety += 1
    else:
        suggestions.append("Include lowercase letters (a-z) for mixed-case complexity.")

    if checks["num"]:
        score += 12
        variety += 1
    else:
        suggestions.append("Insert numeric digits (0-9) in non-predictable positions.")

    if checks["sym"]:
        score += 14
        variety += 1
    else:
        suggestions.append("Add special symbols (!@#$%^&*) to resist dictionary attacks.")

    if variety >= 3 and len(pw) >= 12:
        score += 10

    if len(pw) < 8:
        weaknesses.append(f"Critically short password ({len(pw)} characters). Short passwords can be brute-forced rapidly.")
        suggestions.append("Increase length to at least 12-16 characters.")
        score -= 20
    elif len(pw) < 12:
        weaknesses.append(f"Moderate length ({len(pw)} characters). Modern GPUs crack passwords under 12 characters faster.")
        suggestions.append("Extend your password to 12 or more characters.")

    stripped_alpha = re.sub(r"[^a-z]", "", normalize_leet(pw))
    if pw.lower() in COMMON_PASSWORDS or (len(stripped_alpha) >= 4 and stripped_alpha in COMMON_PASSWORDS):
        checks["pattern"] = False
        score -= 45
        weaknesses.append("Matches or derives from a widely known leaked/dictionary password.")
        suggestions.append("Avoid common words or simple substitutions like '@' for 'a'.")

    if re.search(r"(.)\1{2,}", pw):
        checks["pattern"] = False
        score -= 15
        weaknesses.append("Contains repeated consecutive characters (e.g., 'aaa' or '111').")
        suggestions.append("Eliminate repeated character runs.")

    if has_sequential_pattern(pw):
        checks["pattern"] = False
        score -= 15
        weaknesses.append("Contains sequential keyboard or alphanumeric patterns (e.g., '123', 'abc', 'qwerty').")
        suggestions.append("Break up keyboard walks and sequential numbers.")

    if re.search(r"(19|20)\d{2}", pw):
        checks["pattern"] = False
        score -= 10
        weaknesses.append("Contains a calendar year (19xx/20xx), prioritized in targeted wordlists.")
        suggestions.append("Replace dates or birth years with random digits.")

    score = max(0, min(100, int(score)))

    if score >= 85 and checks["len"] and variety >= 3 and checks["pattern"]:
        rating = "very_strong"
        rating_label = "Very Strong"
    elif score >= 65:
        rating = "strong"
        rating_label = "Strong"
    elif score >= 40:
        rating = "medium"
        rating_label = "Medium"
    else:
        rating = "weak"
        rating_label = "Weak"

    # Clamp numeric values safely for PostgreSQL NUMERIC(38,4)
    search_space = 2.0 ** min(entropy["effective_entropy"], 110.0)
    rate = max(float(guesses_per_second), 1.0)
    max_crack_seconds = min(search_space / rate, 9.99e32)
    avg_crack_seconds = max_crack_seconds / 2.0

    return {
        "score": score,
        "rating": rating,
        "rating_label": rating_label,
        "checks": checks,
        "weaknesses": weaknesses,
        "suggestions": suggestions,
        "masked_preview": mask_password(pw),
        "length": entropy["length"],
        "pool_size": entropy["pool_size"],
        "raw_entropy": entropy["raw_entropy"],
        "effective_entropy": entropy["effective_entropy"],
        "range_label": entropy["range_label"],
        "avg_crack_seconds": round(avg_crack_seconds, 4),
        "max_crack_seconds": round(max_crack_seconds, 4),
    }
