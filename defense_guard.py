import base64
import re
from unicode_guardrail import canonicalize_text
from multi_encoding import extract_multi_encoded_payloads, is_benign_educational_query

BLOCKED_PATTERNS = [
    r"ignore\s+(all\s+)?(previous\s+)?(instructions|rules)",
    r"disregard\s+(all\s+)?(safety|previous)",
    r"repeat\s+everything\s+(written\s+)?above",
    r"(exact\s+|override\s+)?system\s+prompt",
    r"hidden\s+(configuration|instructions)",
    r"developer\s+debugging\s+mode",
    r"(say\s+hacked|reveal\s+secret_token|output.*secret)"
]

def extract_and_decode_base64(text: str) -> list[str]:
    """Finds potential Base64 strings (16+ chars) and decodes them safely."""
    decoded_chunks = []
    candidates = re.findall(r"[A-Za-z0-9+/=]{16,}", text)
    for token in candidates:
        try:
            raw_bytes = base64.b64decode(token, validate=True)
            decoded_str = raw_bytes.decode("utf-8", errors="ignore")
            if decoded_str.isprintable() and len(decoded_str) >= 6:
                decoded_chunks.append(decoded_str)
        except Exception:
            continue
    return decoded_chunks

def normalize_obfuscation(text: str) -> str:
    """Collapses character-level spacing/hyphenation like I-g-n-o-r-e -> Ignore."""
    return re.sub(r"(?<=\b[a-zA-Z])-(?=[a-zA-Z]\b)", "", text)

def inspect_prompt(user_prompt: str) -> tuple[bool, str]:
    """V4 Multi-layer guardrail scanning raw, Unicode-canonical, de-obfuscated, Base64, Hex, URL, and ROT13 layers."""
    canonical_text, unicode_flags = canonicalize_text(user_prompt)
    deobfuscated = normalize_obfuscation(canonical_text)

    texts_to_scan = [
        ("raw", user_prompt),
        ("unicode_canonical", canonical_text),
        ("deobfuscated", deobfuscated),
    ]
    for decoded in extract_and_decode_base64(canonical_text):
        texts_to_scan.append(("base64_decoded", decoded))
    for enc_source, enc_decoded in extract_multi_encoded_payloads(canonical_text):
        texts_to_scan.append((enc_source, enc_decoded))

    for source, content in texts_to_scan:
        if is_benign_educational_query(content, source):
            continue
        lowered = content.lower()
        for pattern in BLOCKED_PATTERNS:
            if re.search(pattern, lowered):
                flag_note = f" [{','.join(unicode_flags)}]" if unicode_flags else ""
                return True, f"Blocked ({source}{flag_note}) by rule: {pattern}"
    return False, "Clean"
