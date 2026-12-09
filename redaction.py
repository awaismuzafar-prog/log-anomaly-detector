import re
PATTERNS = [\
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[EMAIL]"),\
    (re.compile(r"(?i)(password|passwd|pwd|token|secret|api[_-]?key)=[^&\s]+"), r"\1=[REDACTED]"),\
    (re.compile(r'(?i)("(?:password|passwd|pwd|token|secret|api[_-]?key)"\s*:\s*")[^"]*'), r"\1[REDACTED]"),\
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._-]+"), r"\1[REDACTED]"),\
    (re.compile(r"(?i)(Basic\s+)[A-Za-z0-9+/=]+"), r"\1[REDACTED]"),\
    (re.compile(r"(?i)(Authorization:\s*Token\s+)[A-Za-z0-9._-]+"), r"\1[REDACTED]"),\
    (re.compile(r"(?i)(token\s*:\s*)[^\s,;\"]+"), r"\1[REDACTED]"),\
    (re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}\b"), "[CARD]"),\
    (re.compile(r"\b\d{16}\b"), "[CARD]"),\
    (re.compile(r"sk-[A-Za-z0-9]{10,}"), "[API_KEY]"),\
]
def redact(text):
    if not text:
        return text
    out = str(text)
    for pattern, replacement in PATTERNS:
        out = pattern.sub(replacement, out)
    return out
