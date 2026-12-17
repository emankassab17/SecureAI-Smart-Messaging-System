"""Regex based detection of sensitive information."""
import re

PATTERNS = [
    # (type, compiled regex, group index holding the value)
    ("Password", re.compile(
        r"(?i)\b(?:password|passwd|pwd|pass)\b\s*(?:is\s*)?[:=]\s*(\S+)"
        r"|\b(?:password|passwd|pwd)\s+is\s+(\S+)"
        r"|(?:كلمة\s*(?:السر|المرور)|الباسورد|باسورد)\s*(?:هي|هو|:|=)?\s*(\S+)"), None),
    ("Credit Card", re.compile(r"\b(?:\d[ -]?){13,19}\b"), 0),
    ("National ID", re.compile(r"\b[23]\d{13}\b"), 0),
    ("Email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), 0),
    ("Phone Number", re.compile(r"(?<!\d)(?:\+?20|0)?1[0125]\d{8}(?!\d)|\+\d{1,3}[\s-]?\d{6,12}(?!\d)"), 0),
]


def _luhn_ok(number):
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def find_sensitive(text):
    findings, taken = [], []

    def overlaps(span):
        return any(span[0] < e and s < span[1] for s, e in taken)

    for kind, regex, group in PATTERNS:
        for m in regex.finditer(text):
            if group is None:  # password: first non-empty capture group
                value = next((g for g in m.groups() if g), None)
                if value is None:
                    continue
                idx = m.group(0).find(value)
                span = (m.start() + idx, m.start() + idx + len(value))
            else:
                value, span = m.group(group), m.span(group)
            if kind == "Credit Card" and not _luhn_ok(value):
                continue
            if overlaps(span):
                continue
            taken.append(span)
            findings.append({"type": kind, "value": value.strip(".,;- ")})

    findings.sort(key=lambda f: text.find(f["value"]))
    return {"is_sensitive": bool(findings), "count": len(findings), "findings": findings}
