"""Use normalized hosts so the classifier cannot learn PhiUSIIL's URL formatting."""
from itertools import groupby
import re

from features import SUSPICIOUS_TLDS, SUSPICIOUS_WORDS, _entropy, parse_url

UCI_HASH = "a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6"
UCI_NAME = "PhiUSIIL_Phishing_URL_Dataset.csv"
PROFILE = "normalized-host-v1"


def host_features(url):
    _, _, _, host, _, is_ip = parse_url(url)
    host = host.removeprefix("www.")
    parts = host.split(".")
    stem = ".".join(parts[:-1]) if not is_ip else host
    tld = parts[-1] if not is_ip else ""
    base = parts[-2] if not is_ip else host
    digits = sum(c.isdigit() for c in stem)
    letters = sum(c.isalpha() for c in stem)
    return {
        "normalized_host_length": len(host),
        "longest_label": max(map(len, parts)),
        "base_label_length": len(base),
        "label_count": len(parts),
        "hyphens": host.count("-"),
        "digits_in_stem": digits,
        "digit_ratio": round(digits / max(len(stem), 1), 4),
        "longest_digit_run": max(map(len, re.findall("[0-9]+", stem)), default=0),
        "unique_fraction": round(len(set(stem)) / max(len(stem), 1), 4),
        "vowel_ratio": round(sum(c in "aeiou" for c in stem) / max(letters, 1), 4),
        "longest_consonant_run": max(map(len, re.findall("[b-df-hj-np-tv-z]+", stem)), default=0),
        "longest_repetition": max((sum(1 for _ in g) for _, g in groupby(stem)), default=0),
        "letter_digit_transitions": len(re.findall("(?=[a-z][0-9]|[0-9][a-z])", stem)),
        "domain_ending_length": len(tld),
        "ending_on_watchlist": int(tld in SUSPICIOUS_TLDS),
        "common_ending": int(tld in {"com", "org", "net", "gov", "edu"}),
        "sensitive_words_in_host": sum(w in host for w in SUSPICIOUS_WORDS),
        "internationalized": int(any(p.startswith("xn--") for p in parts)),
        "ip_address": int(is_ip),
        "stem_entropy": round(_entropy(stem), 4),
        "base_entropy": round(_entropy(base), 4),
    }


HOST_NAMES = list(host_features("example.org"))
