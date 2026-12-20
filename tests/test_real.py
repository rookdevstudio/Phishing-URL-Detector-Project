"""Offline regression coverage for the UCI model, enrichment and failure paths."""
import json
import os
import tempfile
import time
from email.utils import formatdate
import unittest
from http.client import HTTPConnection
from pathlib import Path
from threading import Thread
from unittest.mock import patch

from app import create_server, analyze
from host_model import UCI_HASH, HOST_NAMES, host_features
from predict import load_model, predict_url
from real_data import verify
from reputation import ThreatFeed, MAX_AGE, parse_feed, match, fetch, FEED


STAMP = formatdate(time.time()-600,usegmt=True)


def fixture():
    lines = ["# Title: HaGeZi's Threat Intelligence Feeds - mini version",
             "# Last modified: "+STAMP,
             "# Number of entries: 1000", "#"]
    return ("\n".join(lines + [f"risk{i}.example" for i in range(1000)])+"\n").encode()


class RealModel(unittest.TestCase):
    def setUp(self):
        self.model = load_model()

    def test_model_metadata(self):
        self.assertEqual(self.model["source_sha256"], UCI_HASH)
        self.assertEqual(self.model["feature_names"], HOST_NAMES)
        self.assertEqual(self.model["numeric_phishing_label"], 0)
        self.assertEqual(sum(map(sum,self.model["matrix"])),self.model["splits"]["test"]["rows"])

    def test_modified_source_rejected(self):
        with self.assertRaises(ValueError):
            verify(b"unverified CSV")

    def test_no_format_leak(self):
        a = "https://www.example.org"
        b = "http://example.org/login?key=private"
        self.assertEqual(host_features(a), host_features(b))
        x,y = [predict_url(self.model,u) for u in [a,b]]
        self.assertEqual(x["phishing_probability"], y["phishing_probability"])
        self.assertNotEqual(x["red_flags"], y["red_flags"])
        self.assertNotIn("private",json.dumps(y))

    def test_rule_warning_below_threshold(self):
        result = predict_url(self.model,"http://www.example.org/help")
        self.assertEqual(result["verdict"], "Review advised")
        self.assertTrue(result["decision_path"])
        self.assertEqual(len(result["url_features"]),26)

    def test_list_override_batch_without_changing_ml(self):
        raw = ["https://www.example.org","bad"]
        before = analyze(self.model,raw)
        after = analyze(self.model,raw,{"example.org"})
        self.assertEqual(after[0]["verdict"],"Threat listed")
        self.assertEqual(before[0]["phishing_probability"],after[0]["phishing_probability"])
        self.assertEqual(before[1],after[1])


class Updates(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/"cache"

    def test_domain_boundaries(self):
        domains = parse_feed(fixture())
        self.assertTrue(match("risk1.example",domains))
        self.assertTrue(match("a.b.risk1.example",domains))
        self.assertFalse(match("notrisk1.example",domains))
        self.assertFalse(match("risk1.example.org",domains))
        self.assertFalse(match("192.0.2.1",{"2.1"}))

    def test_corrupt_data_rejected(self):
        for data in (b"",b"<html>error</html>",fixture()[:-250], b"\xff"):
            with self.assertRaises(ValueError):
                parse_feed(data)

    def test_fixed_https_destination(self):
        with patch("reputation.urllib.request.build_opener") as factory:
            stream = factory.return_value.open.return_value.__enter__.return_value
            stream.status=200
            stream.read.return_value=fixture()
            stream.geturl.return_value=FEED
            self.assertEqual(fetch(),fixture())
            request=factory.return_value.open.call_args.args[0]
            self.assertEqual(request.full_url,FEED)
            self.assertIsNone(request.data)
            stream.status=404
            with self.assertRaises(ValueError):
                fetch()

    def wait(self,feed):
        self.assertTrue(feed.lock.acquire(timeout=5))
        feed.lock.release()

    def test_success_and_offline_reload(self):
        with patch("reputation.fetch",return_value=fixture()) as get:
            feed = ThreatFeed(self.path)
            feed.refresh()
            self.wait(feed)
            self.assertEqual(feed.status()["count"],1000)
            feed.refresh()
            cached=ThreatFeed(self.path,offline=True)
            cached.refresh(manual=True)
            get.assert_called_once()
            self.assertEqual(feed.current()[1],cached.current()[1])

    def test_timeout_preserves_old_cache(self):
        self.path.write_bytes(fixture())
        with patch("reputation.fetch",side_effect=TimeoutError):
            feed = ThreatFeed(self.path)
            feed.refresh(manual=True)
            self.wait(feed)
            self.assertIn("failed",feed.message)
            self.assertEqual(feed.status()["count"],1000)
            self.assertEqual(self.path.read_bytes(),fixture())

    def test_expiry(self):
        self.path.write_bytes(fixture())
        past = time.time()-MAX_AGE-1
        os.utime(self.path,(past,past))
        self.assertEqual(ThreatFeed(self.path).status()["count"],0)

    def test_http_enrichment(self):
        with create_server(load_model()) as server:
            server.feed = ThreatFeed(self.path, offline=True)
            server.feed.snapshot = (time.time(),parse_feed(fixture()))
            t=Thread(target=server.serve_forever,daemon=True)
            t.start()
            try:
                conn=HTTPConnection(*server.server_address,timeout=3)
                conn.request("GET","/feed")
                self.assertEqual(json.loads(conn.getresponse().read())["count"],1000)
                conn.request("POST","/scan",json.dumps({"urls":["sub.risk5.example"]}),
                             {"Content-Type":"application/json"})
                self.assertEqual(json.loads(conn.getresponse().read())[0]["reputation"],"Listed")
                conn.close()
            finally:
                server.shutdown()
                t.join(2)
