from ai.sensitive_detector import find_sensitive
from ai.spam_model import predict_spam


def scan_security(message):
    return {
        "phishing": predict_spam(message),
        "sensitive_info": find_sensitive(message),
    }
