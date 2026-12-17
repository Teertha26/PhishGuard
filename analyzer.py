"""URL heuristics for PhishGuard.

Only the text of an address is inspected. No network requests are made.
"""

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH = 2048
SUSPICIOUS_WORDS = {
    "login", "verify", "verification", "account", "secure", "update",
    "password", "wallet", "banking", "signin", "confirm", "gift", "free",
    "bonus", "urgent", "limited", "support",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly",
}


def normalize_url(raw):
    """Validate user input and return (url, parts, ascii_host)."""
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("Enter a website address first.")
    if len(raw) > MAX_URL_LENGTH:
        raise ValueError("The address is too long.")
    if any(ch.isspace() or ord(ch) < 32 or ch == "\\" for ch in raw):
        raise ValueError("The address cannot contain spaces, backslashes or control characters.")

    candidate = raw if "://" in raw else "https://" + raw
    try:
        parts = urlsplit(candidate)
        parts.port  # raises ValueError if the port is invalid
        host = (parts.hostname or "").rstrip(".")
        host = host if ":" in host else host.encode("idna").decode("ascii")
    except ValueError:
        raise ValueError("That does not look like a valid website address.") from None

    if parts.scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS website addresses can be checked.")
    if "." not in host and ":" not in host and host != "localhost":
        raise ValueError("Enter a full website address, such as example.com.")
    return candidate, parts, host.lower()


def redact(parts):
    """Hide credentials, query values and fragments before display or storage."""
    netloc = parts.netloc.rsplit("@", 1)[-1]
    if "@" in parts.netloc:
        netloc = "[hidden]@" + netloc
    query = "[hidden]" if parts.query else ""
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def analyze_url(raw):
    """Score an address from 0 to 100 and explain every warning sign."""
    url, parts, host = normalize_url(raw)
    findings = []
    score = 0

    def add(points, title, detail):
        nonlocal score
        score += points
        findings.append({"title": title, "detail": detail, "severity": "warning"})

    if parts.scheme != "https":
        add(20, "Connection is not HTTPS",
            "The address uses HTTP. Data sent to the site may not be encrypted in transit.")
    else:
        findings.append({
            "title": "HTTPS is present",
            "detail": "The address uses HTTPS, but this alone does not prove that the website is trustworthy.",
            "severity": "good",
        })

    if is_ip(host):
        add(20, "IP address used as the host",
            "A raw IP address is not automatically malicious, but it is less typical for a public sign-in website.")
    elif len(host.split(".")) >= 5:
        add(10, "Many subdomains",
            "A long chain of subdomains can make the actual registered domain harder to notice.")

    if "@" in parts.netloc:
        add(30, "User information or @ sign in the address",
            "Text before an @ symbol can be mistaken for the real website name.")
    if any(label.startswith("xn--") for label in host.split(".")):
        add(20, "Internationalized domain encoding",
            "The domain uses non-English characters (punycode). Check carefully for look-alikes.")
    if any(host == s or host.endswith("." + s) for s in SHORTENERS):
        add(15, "URL shortener detected",
            "The final destination is hidden behind a shortened address.")
    if host.count("-") >= 2 and "xn--" not in host:
        add(10, "Several hyphens in the domain",
            "Multiple hyphens can be used in deceptive look-alike domain names.")

    # Match whole words only, so "free" does not match "freedom".
    text = f"{host} {parts.path} {parts.query}".lower()
    matches = sorted(SUSPICIOUS_WORDS & set(re.split(r"[^a-z0-9]+", text)))
    if matches:
        add(min(20, 5 + len(matches) * 3), "Sensitive or urgent wording",
            f"Words found: {', '.join(matches)}. Legitimate sites use these too, so treat this as a clue, not proof.")

    if len(url) > 100:
        add(5, "Unusually long address", "Long addresses can hide the important part of a link.")

    score = min(score, 100)
    if score >= 50:
        level = "High"
        summary = "Several warning signs were found. Avoid entering personal information until you verify the destination independently."
    elif score >= 25:
        level = "Medium"
        summary = "Some warning signs were found. Check the domain carefully and reach the organisation through its official website."
    else:
        level = "Low"
        summary = "Few common warning signs were detected. This is not a guarantee that the website is safe."

    return {
        "submitted": redact(parts), "host": host, "scheme": parts.scheme,
        "score": score, "level": level, "summary": summary, "findings": findings,
    }
