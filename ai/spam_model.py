"""Spam / phishing classifier.

Uses a trained scikit-learn model if ai/models/spam_model.joblib exists
(see ai/train_model.py). Otherwise falls back to a rule-based score so the
app works out of the box.
"""
import math
import re
from pathlib import Path

MODEL_PATH = Path(__file__).parent / "models" / "spam_model.joblib"

SPAM_LABEL = "Spam / Phishing"
SAFE_LABEL = "Legitimate"

_model = None
_model_loaded = False


def _load_model():
    global _model, _model_loaded
    if _model_loaded:
        return _model
    _model_loaded = True
    if MODEL_PATH.exists():
        try:
            import joblib
            _model = joblib.load(MODEL_PATH)
        except Exception:
            _model = None
    return _model


# ------------------------------------------------------------ rule based
KEYWORDS = {
    "verify your account": 2.0, "confirm your": 1.2, "suspended": 1.8, "urgent": 1.2,
    "click here": 1.8, "click the link": 1.5, "login": 0.8, "log in": 0.8,
    "password": 1.0, "bank": 0.8, "security alert": 2.0, "unusual activity": 2.0,
    "you have won": 2.5, "winner": 1.5, "prize": 1.5, "free": 0.8, "gift card": 2.0,
    "limited time": 1.2, "act now": 1.5, "immediately": 1.0, "expire": 1.0,
    "paypal": 1.0, "credit card": 1.2, "ssn": 1.5, "wire transfer": 1.8,
    "claim your": 1.5, "congratulations": 1.0,
    "حسابك": 1.0, "اضغط هنا": 1.8, "تم إيقاف": 1.8, "ربحت": 2.0, "جائزة": 1.5, "عاجل": 1.0,
}
URL_RE = re.compile(r"https?://\S+|www\.\S+", re.I)
BAD_TLD_RE = re.compile(r"\.(?:xyz|top|tk|ml|ga|cf|gq|click|work|zip)\b", re.I)


def _rule_based_probability(text):
    low = text.lower()
    score = -2.0
    for word, weight in KEYWORDS.items():
        if word in low:
            score += weight
    urls = URL_RE.findall(text)
    score += 0.8 * min(len(urls), 3)
    if BAD_TLD_RE.search(text):
        score += 1.5
    if re.search(r"https?://\d{1,3}(?:\.\d{1,3}){3}", text):
        score += 2.0
    letters = [c for c in text if c.isalpha()]
    if len(letters) > 20 and sum(c.isupper() for c in letters) / len(letters) > 0.5:
        score += 1.0
    if text.count("!") >= 3:
        score += 0.7
    return 1 / (1 + math.exp(-score))


def predict_spam(text):
    """Returns {'prediction': str, 'confidence': float (spam probability, %)}."""
    model = _load_model()
    if model is not None:
        prob = float(model.predict_proba([text])[0][1])
    else:
        prob = _rule_based_probability(text)
    return {
        "prediction": SPAM_LABEL if prob >= 0.5 else SAFE_LABEL,
        "confidence": round(prob * 100, 1),
    }
