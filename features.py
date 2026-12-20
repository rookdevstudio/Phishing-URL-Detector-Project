"""URL feature extraction + human-readable red flags for the phishing detector.

Every feature is computed from the URL string alone (lexical / structural
features). No page is ever opened, so it is safe and fast to run.
"""
import ipaddress
import math
import re
import unicodedata
from collections import Counter
from urllib.parse import urlsplit

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "secure", "account", "update", "bank",
    "confirm", "password", "paypal", "wallet", "billing", "support", "free",
    "bonus", "webscr", "ebayisapi", "suspend", "unlock", "invoice",
]
SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at",
}
SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link", "work",
    "zip", "country", "loan", "men", "rest", "icu", "cyou",
}
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
MAX_LENGTH = 4096
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _entropy(text: str) -> float:
    """Shannon entropy: random-looking strings score higher."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def parse_url(url):
    """Restrict input to unambiguous web addresses. Never resolve a host."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Enter a website address.")
    raw = url.strip()
    if len(raw) > MAX_LENGTH:
        raise ValueError(f"URL exceeds {MAX_LENGTH} characters.")
    if "\\" in raw or any(c.isspace() or unicodedata.category(c)[0] == "C" for c in raw):
        raise ValueError("Remove spaces, backslashes or hidden characters.")
    has_scheme = bool(SCHEME_RE.match(raw))
    if has_scheme and not raw.lower().startswith(("http://", "https://")):
        raise ValueError("Only HTTP and HTTPS addresses are supported.")
    if not has_scheme and "@" in re.split(r"[/#?]", raw, 1)[0]:
        raise ValueError("Include http:// or https:// for a URL with user information.")
    candidate = raw if has_scheme else "http://" + raw
    try:
        parsed = urlsplit(candidate)
        host = (parsed.hostname or "").encode("idna").decode("ascii").lower().removesuffix(".")
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid domain, IP address or port.") from exc
    authority = parsed.netloc.rsplit("@", 1)[-1]
    if parsed.netloc.count("@") > 1 or authority.endswith(":") or port == 0:
        raise ValueError("Invalid host or port.")
    if "[" in authority and not re.fullmatch(r"\[[0-9a-fA-F:.]+\](?::[0-9]+)?", authority):
        raise ValueError("Invalid IPv6 address.")
    try:
        host = str(ipaddress.ip_address(host))
        is_ip = True
    except ValueError:
        parts = host.split(".")
        if (len(parts) < 2 or len(host) > 253 or
                re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]+)", parts[-1]) or
                not all(LABEL.fullmatch(p) for p in parts)):
            raise ValueError("Enter a complete domain or a valid IP address.")
        is_ip = False
    return raw, SCHEME_RE.sub("", raw), parsed, host, port, is_ip


def extract_features(url) -> dict:
    raw, core, parsed, host, port, is_ip = parse_url(url)
    path, query = parsed.path or "", parsed.query or ""

    parts = [p for p in host.split(".") if p]
    tld = parts[-1] if len(parts) > 1 and not is_ip else ""
    num_subdomains = 0 if is_ip else max(len(parts) - 2, 0)
    lower = core.lower()
    digits = sum(ch.isdigit() for ch in core)

    return {
        "url_length": len(core),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots": core.count("."),
        "num_hyphens_host": host.count("-"),
        "num_hyphens_url": core.count("-"),
        "num_underscores": core.count("_"),
        "num_digits": digits,
        "digit_ratio": digits / len(core) if core else 0.0,
        "num_special_chars": sum(core.count(c) for c in "?&=%#~"),
        "has_at_symbol": int("@" in parsed.netloc),
        "has_ip_host": int(is_ip),
        "uses_https": int(raw.lower().startswith("https://")),
        "num_subdomains": num_subdomains,
        "tld_length": len(tld),
        "suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "suspicious_word_count": sum(w in lower for w in SUSPICIOUS_WORDS),
        "is_shortener": int(host.removeprefix("www.") in SHORTENERS),
        "has_port": int(port is not None and port not in (80, 443)),
        "has_punycode": int(any(p.startswith("xn--") for p in parts)),
        "path_depth": len([s for s in path.split("/") if s]),
        "num_params": len([s for s in query.split("&") if s]),
        "double_slash_in_path": int("//" in path),
        "url_entropy": round(_entropy(core), 4),
        "host_entropy": round(_entropy(host), 4),
    }


FEATURE_NAMES = list(extract_features("http://example.com").keys())


def features_dataframe(urls):
    import pandas as pd
    return pd.DataFrame([extract_features(u) for u in urls])[FEATURE_NAMES]


def explain(url, features=None) -> list:
    """Plain-English red flags (rule-based) shown next to the ML verdict."""
    f = features or extract_features(url)
    flags = []
    if f["has_ip_host"]:
        flags.append("Uses an IP address instead of a domain name")
    if f["has_at_symbol"]:
        flags.append("Text before @ is user information. Check the host after it.")
    if f["url_length"] > 75:
        flags.append(f"Very long URL ({f['url_length']} characters)")
    if f["num_subdomains"] >= 3:
        flags.append(f"Many subdomains ({f['num_subdomains']})")
    if f["num_hyphens_host"] >= 2:
        flags.append("Several hyphens in the domain name")
    if f["suspicious_word_count"] >= 2:
        flags.append("Several sensitive words (login, verify, account, ...)")
    if f["suspicious_tld"]:
        flags.append("Domain ending matches the project's watch list")
    if f["is_shortener"]:
        flags.append("Shortened link hides the real destination")
    if f["has_punycode"]:
        flags.append("Punycode (xn--) domain, possible look-alike characters")
    if f["has_port"]:
        flags.append("Uses an unusual port number")
    if str(url).strip().lower().startswith("http://"):
        flags.append("Plain HTTP (not encrypted)")
    return flags
