"""Fetch one fixed, public threat feed. The checked address never leaves Phishing-URL-Detector-Project."""
import ipaddress
from email.utils import parsedate_to_datetime
import re
import threading
import time
import urllib.request
from http.client import HTTPException
from pathlib import Path
from tempfile import NamedTemporaryFile

from features import LABEL

FEED = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.mini-onlydomains.txt"
MIRROR = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt"
CACHE = Path(__file__).resolve().parent / "data" / "threats.cache"
MAX_BYTES = 12_000_000
REFRESH = 8 * 3600
MAX_AGE = 7 * 86400


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch():
    request = urllib.request.Request(FEED, headers={"User-Agent": "Phishing-URL-Detector-Project/1.0"})
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=10) as r:
        if r.status != 200 or r.geturl() != FEED:
            raise ValueError("Unexpected feed response")
        return r.read(MAX_BYTES + 1)


def published_at(data):
    header = data[:2048].decode("utf-8-sig", errors="replace")
    value = re.search(r"^# Last modified: (.+)$", header, re.M)
    if not value:
        raise ValueError("Missing publication time")
    try:
        stamp = parsedate_to_datetime(value[1].strip())
        if stamp.tzinfo is None:
            raise ValueError("Missing timezone")
        epoch = stamp.timestamp()
    except (TypeError, ValueError, OverflowError, OSError) as exc:
        raise ValueError("Invalid publication time") from exc
    if not -1800 <= time.time() - epoch < MAX_AGE:
        raise ValueError("Expired list or incorrect device clock")
    return epoch


def parse_feed(data):
    if len(data) > MAX_BYTES:
        raise ValueError("Too large")
    text = data.decode("utf-8-sig")
    count = re.search(r"^# Number of entries:\s*([0-9,]+)", text, re.M)
    if not count or "HaGeZi" not in text[:400]:
        raise ValueError("Unexpected feed")
    entries = [s.strip().lower() for s in text.splitlines() if s.strip() and not s.startswith("#")]
    if len(entries) != int(count[1].replace(",", "")) or len(entries) < 1000:
        raise ValueError("Incomplete feed")
    valid = frozenset(s for s in entries if "." in s and len(s) <= 253 and
                      all(LABEL.fullmatch(v) for v in s.split(".")))
    if len(valid) < .95 * len(entries):
        raise ValueError("Unexpected format")
    return valid


def match(host, domains):
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    labels = host.split(".")
    return any(".".join(labels[i:]) in domains for i in range(len(labels)-1))


class ThreatFeed:
    def __init__(self, cache=CACHE, offline=False):
        self.cache = Path(cache)
        self.offline = offline
        self.snapshot = (0, frozenset())
        self.lock = threading.Lock()
        self.last_attempt = 0
        self.message = ""
        self.source = ""
        self.published = 0
        try:
            modified = self.cache.stat().st_mtime
            if 0 <= time.time() - modified < MAX_AGE:
                with self.cache.open("rb") as fh:
                    data = fh.read(MAX_BYTES + 1)
                    self.published = published_at(data)
                    self.snapshot = (modified, parse_feed(data))
                    self.source = "Disk cache"
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            self.message = "Cache unavailable."

    def current(self):
        stamp, domains = self.snapshot
        if not 0 <= time.time() - stamp < MAX_AGE or (self.published and time.time()-self.published >= MAX_AGE):
            return 0, frozenset()
        return stamp, domains

    def status(self):
        stamp, domains = self.current()
        return dict(count=len(domains), updated=stamp, refreshing=self.lock.locked(),
                    published=self.published if stamp else 0, source=self.source if stamp else "",
                    offline=self.offline, message=self.message,
                    retry_after=max(0, int(self.last_attempt + 31 - time.time())),
                    stale=bool(stamp and time.time()-min(stamp,self.published or stamp) >= REFRESH))

    def refresh(self, manual=False):
        now = time.time()
        if self.offline or (not manual and now - self.current()[0] < REFRESH):
            return
        if now - self.last_attempt < (30 if manual else 900) or not self.lock.acquire(False):
            return
        self.last_attempt = now
        self.message = ""
        threading.Thread(target=self._update, daemon=True).start()

    def _install(self, data, source):
        published = published_at(data)
        if published < self.published and self.current()[0]:
            raise ValueError("A newer list is already installed")
        domains = parse_feed(data)
        self.snapshot = (time.time(), domains)
        self.source = source
        self.published = published
        self.message = ""
        temp = None
        try:
            self.cache.parent.mkdir(parents=True,exist_ok=True)
            with NamedTemporaryFile(dir=self.cache.parent, delete=False) as f:
                temp = Path(f.name)
                f.write(data)
            temp.replace(self.cache)
        except OSError:
            self.message = "Updated in memory only."
        finally:
            if temp:
                try:
                    temp.unlink(missing_ok=True)
                except OSError:
                    pass

    def import_mirror(self, data):
        if self.offline or not self.lock.acquire(False):
            raise ValueError("Updates disabled or in progress")
        try:
            self._install(data, "GitHub mirror")
        finally:
            self.lock.release()

    def _update(self):
        try:
            self._install(fetch(), "jsDelivr")
        except (ValueError, OSError, HTTPException):
            self.message = "Primary update failed. Local checks remain available."
        finally:
            self.lock.release()
