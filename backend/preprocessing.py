
import re
import base64
import unicodedata


def preprocess_text(text: str) -> dict:
    """
    Normalize prompt text and identify suspicious encodings.
    """

    original_text = text

    # Remove invisible and control characters
    cleaned = "".join(
        char for char in text
        if unicodedata.category(char) not in ("Cf", "Cc")
        or char in "\n\t"
    )

    # Normalize Unicode characters
    cleaned = unicodedata.normalize("NFKC", cleaned)

    # Normalize repeated spaces
    cleaned = re.sub(r"\s+", " ", cleaned).strip()

    # Convert to lowercase for rule matching
    normalized = cleaned.lower()

    # Detect possible Base64 strings
    base64_found = []

    candidates = re.findall(
        r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])",
        cleaned
    )

    for candidate in candidates:
        try:
            decoded = base64.b64decode(
                candidate,
                validate=True
            ).decode("utf-8")

            if decoded.isprintable():
                base64_found.append(decoded)

        except Exception:
            continue

    return {
        "original": original_text,
        "cleaned": cleaned,
        "normalized": normalized,
        "base64_decoded": base64_found
    }
