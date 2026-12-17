"""Risk analysis: turns scanner output into a 0-100 score, a level and explanations."""
import re

from ai.security_scanner import scan_security
from ai.spam_model import KEYWORDS, URL_RE

LOW, MEDIUM, HIGH = "Low", "Medium", "High"

SENSITIVE_WEIGHTS = {
    "Credit Card": 50,
    "Password": 40,
    "National ID": 40,
    "Phone Number": 10,
    "Email": 8,
}

PLANS = {
    LOW: {"scheme": "AES-256-GCM", "needs": "a password"},
    MEDIUM: {"scheme": "RSA-2048 + AES-256-GCM (hybrid)", "needs": "the recipient's RSA key"},
    HIGH: {
        "scheme": "Layered: AES-256-GCM (password) + hybrid RSA-2048",
        "needs": "a password and the recipient's RSA key",
    },
}


def level_for(score):
    if score < 20:
        return LOW
    if score < 55:
        return MEDIUM
    return HIGH


def _highlights(text, findings, spam):
    spans = []

    def free(s, e):
        return not any(s < b and a < e for a, b, _ in spans)

    for f in findings:
        for m in re.finditer(re.escape(f["value"]), text):
            if free(m.start(), m.end()):
                spans.append((m.start(), m.end(), "sensitive"))

    if spam >= 40:  # only explain wording when the model is suspicious
        for kw in KEYWORDS:
            for m in re.finditer(re.escape(kw), text, re.I):
                if free(m.start(), m.end()):
                    spans.append((m.start(), m.end(), "suspicious"))
        for m in URL_RE.finditer(text):
            if free(m.start(), m.end()):
                spans.append((m.start(), m.end(), "suspicious"))

    return sorted(spans)


def analyze(text):
    if not text.strip():
        return {"score": 0, "level": LOW, "reasons": [], "scan": None, "highlights": []}

    scan = scan_security(text)
    spam = float(scan["phishing"]["confidence"])
    findings = scan["sensitive_info"]["findings"]

    sensitive_points = min(70, sum(SENSITIVE_WEIGHTS.get(f["type"], 10) for f in findings))
    score = round(min(100, 0.6 * spam + sensitive_points))

    reasons = []
    if spam >= 50:
        reasons.append(f"Looks like spam/phishing ({spam:g}% probability)")
    counts = {}
    for f in findings:
        counts[f["type"]] = counts.get(f["type"], 0) + 1
    for kind, n in counts.items():
        reasons.append(f"{n} × {kind} detected")
    if not reasons:
        reasons.append("No risky signals found")

    return {
        "score": score,
        "level": level_for(score),
        "reasons": reasons,
        "scan": scan,
        "highlights": _highlights(text, findings, spam),
    }
