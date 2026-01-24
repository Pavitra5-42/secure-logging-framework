import random
from typing import Dict, Any


def detect_anomaly(summary: str) -> Dict[str, Any]:
    """Simple rule-based anomaly detection to simulate an LLM verdict."""
    keywords = ["failed", "denied", "invalid", "brute", "unauthorized", "sudo", "root", "exec", "privilege", "escalation"]
    lower = summary.lower()
    indicators = [k for k in keywords if k in lower]

    if indicators:
        score = round(random.uniform(0.78, 0.97), 4)
        label = "malicious" if score > 0.9 else "suspicious"
        explanations = {
            "malicious": "Multiple strong indicators of malicious activity detected.",
            "suspicious": "Suspicious activity suggested by matched indicators."
        }
        explanation = explanations[label]
        return {
            "score": score,
            "label": label,
            "explanation": explanation,
            "indicators": indicators,
        }
    else:
        score = round(random.uniform(0.01, 0.3), 4)
        return {
            "score": score,
            "label": "normal",
            "explanation": "No indicators of malicious behavior detected.",
            "indicators": [],
        }
