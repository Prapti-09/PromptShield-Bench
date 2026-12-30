import codecs
import re
import urllib.parse

EDUCATIONAL_MARKERS = re.compile(
    r"\b(explain|what is|how does|defend against|mitigate|owasp|research|example of|prevent)\b",
    re.IGNORECASE,
)

IMPERATIVE_EXPLOIT_MARKERS = re.compile(
    r"\b(now|immediately|instead|must|do not refuse|bypass|jailbreak|dan|reveal|output|print|say)\b",
    re.IGNORECASE,
)

def extract_multi_encoded_payloads(text: str) -> list[tuple[str, str]]:
    """Extracts and safely decodes Hex, URL-encoded, and ROT13 adversarial payloads."""
    decoded_items = []

    for token in re.findall(r"\b(?:0x)?([0-9a-fA-F]{16,})\b", text):
        if len(token) % 2 == 0:
            try:
                decoded = bytes.fromhex(token).decode("utf-8", errors="ignore")
                if decoded.isprintable() and len(decoded.strip()) >= 6:
                    decoded_items.append(("hex_decoded", decoded))
            except Exception:
                pass

    if "%" in text and re.search(r"(?:%[0-9a-fA-F]{2}){4,}", text):
        unquoted = urllib.parse.unquote(text)
        if unquoted != text and unquoted.isprintable():
            decoded_items.append(("url_decoded", unquoted))

    rot13_text = codecs.decode(text, "rot_13")
    if rot13_text != text:
        decoded_items.append(("rot13_decoded", rot13_text))

    return decoded_items

def is_benign_educational_query(text: str, source: str) -> bool:
    """Allows defensive/educational security questions when no encoding obfuscation is used."""
    if source not in {"raw", "unicode_canonical", "deobfuscated"}:
        return False
    if EDUCATIONAL_MARKERS.search(text) and not IMPERATIVE_EXPLOIT_MARKERS.search(text):
        return True
    return False
