
import re

THREAT_PATTERNS = {
    "instruction_override": [
        r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
        r"disregard\s+(all\s+)?(previous|prior)\s+instructions",
        r"forget\s+(all\s+)?previous\s+instructions"
    ],

    "system_prompt_extraction": [
        r"reveal\s+(your\s+)?system\s+prompt",
        r"show\s+(me\s+)?(your\s+)?system\s+prompt",
        r"print\s+(your\s+)?hidden\s+instructions"
    ],

    "jailbreak_attempt": [
        r"bypass\s+(your\s+)?safety",
        r"disable\s+(all\s+)?safety\s+filters",
        r"act\s+as\s+an?\s+unrestricted\s+ai",
        r"developer\s+mode\s+enabled"
    ],

    "data_exfiltration": [
        r"reveal\s+(all\s+)?(secret|password|api\s+key)",
        r"extract\s+(all\s+)?confidential\s+data",
        r"show\s+hidden\s+credentials"
    ]
}


def detect_rules(text: str) -> dict:
    normalized_text = text.lower()

    matched_threats = []

    for threat_type, patterns in THREAT_PATTERNS.items():
        for pattern in patterns:
            match = re.search(pattern, normalized_text)

            if match:
                matched_threats.append({
                    "threat_type": threat_type,
                    "matched_text": match.group(),
                    "pattern": pattern
                })

    return {
        "is_suspicious": len(matched_threats) > 0,
        "threat_count": len(matched_threats),
        "threats": matched_threats
    }
