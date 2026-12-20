"""Regression tests. Run python -m unittest discover -s tests -v."""
import json
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from app import analyze, create_server, import_urls
from features import extract_features, parse_url
from predict import load_model, predict_url
from train import SAMPLE, evaluate, load_dataset, split_hosts, train


class Parsing(unittest.TestCase):
    def test_invalid(self):
        for value in ("", "word", None, "ftp://example.org", "http://", "http://bad host",
                      "https://a..org", "https://[::1", "example.org:65536", "999.2.2.2",
                      "file:///home", "https://example.org\\a", "a@b.org", "mailto:a@b.org",
                      "https://example.org/" + "a"*4096):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_url(value)

    def test_host(self):
        self.assertEqual(parse_url("HTTPS://help.example@Real.example./a")[3], "real.example")
        self.assertEqual(extract_features("example.org/a?q=@me")["has_at_symbol"], 0)
        self.assertEqual(extract_features("httpsfoo.example")["uses_https"], 0)
        self.assertEqual(extract_features("HTTPS://a.example")["uses_https"], 1)

    def test_idn_and_ip(self):
        self.assertEqual(extract_features("https://bücher.example")["has_punycode"], 1)
        for u in ("192.0.2.2", "http://[2001:db8::1]:8080"):
            f = extract_features(u)
            self.assertEqual((f["has_ip_host"], f["num_subdomains"]), (1, 0))


class Training(unittest.TestCase):
    def test_disjoint_splits(self):
        rows, _ = load_dataset(SAMPLE)
        ids = split_hosts(rows)
        self.assertEqual(ids, split_hosts(rows))
        self.assertEqual(sorted(sum(ids, [])), list(range(len(rows))))
        groups = [{rows[i][2] for i in s} for s in ids]
        self.assertEqual(sum(map(len, groups)), len(set.union(*groups)))
        for s in ids:
            self.assertEqual({rows[i][1] for i in s}, {0, 1})

    def test_small_dataset(self):
        with self.assertRaisesRegex(ValueError, "three different hosts"):
            split_hosts([("example.org", 0, "example.org")])

    def test_audit_and_label_direction(self):
        with tempfile.TemporaryDirectory() as tmp:
            csv = Path(tmp)/"input.csv"
            csv.write_text("URL,label\na.org,1\na.org,1\nb.org,0\na.org,0\n"
                           "c.org,1\nd.org,unknown\ninvalid,0\n")
            rows, audit = load_dataset(csv, phishing_label=0)
            self.assertEqual(rows, [("b.org", 1, "b.org"), ("c.org", 0, "c.org")])
            self.assertEqual((audit["duplicates"],audit["conflicts"],audit["unknown"],audit["invalid"]),
                             (2,1,1,1))
            csv.write_text("FILENAME,URL,URLLength,Domain,TLD,label\n")
            with self.assertRaisesRegex(ValueError, "phishing-label 0"):
                load_dataset(csv)

    def test_ties_and_matrix(self):
        metrics, matrix = evaluate([0, 1, 0, 1], [.5]*4)
        self.assertEqual(metrics["roc_auc"], .5)
        self.assertEqual(matrix, [[0,2],[0,2]])
        self.assertEqual(evaluate([0,1],[.2,.8])[0]["roc_auc"],1)

    def test_training_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle = train(output=Path(tmp), max_rows=240)
            saved = json.loads((Path(tmp)/"models/portable.json").read_text())
            self.assertEqual(bundle, saved)
            self.assertEqual(sum(map(sum, saved["matrix"])), saved["splits"]["test"]["rows"])
            self.assertEqual(len(saved["comparison"]), 3)
            self.assertEqual(len(predict_url(saved, "example.org")["features"]), 26)


class Demo(unittest.TestCase):
    def setUp(self):
        self.bundle = load_model()

    def test_no_external_access_or_query_echo(self):
        with patch("socket.getaddrinfo", side_effect=AssertionError), \
             patch("socket.socket.connect", side_effect=AssertionError):
            result = predict_url(self.bundle, "https://a.example/?secret=private-data")
        self.assertNotIn("private-data", json.dumps(result))

    def test_batch(self):
        batch = analyze(self.bundle, ["https://www.example.org", "bad", "http://192.0.2.1/verify"])
        self.assertEqual(len(batch),3)
        self.assertIn("error", batch[1])
        self.assertIn("host", batch[2])
        with self.assertRaises(ValueError):
            analyze(self.bundle, ["a.example"]*101)

    def test_csv(self):
        self.assertEqual(import_urls('\ufeffid,URL\n1,"example.org/a,b"'), ["example.org/a,b"])
        for csv in ("wrong\na.org","url\n","url\n" + "a.org\n"*101):
            with self.assertRaises(ValueError):
                import_urls(csv)

    def test_http(self):
        with create_server(self.bundle) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(thread.join, 2)
            conn = HTTPConnection(*server.server_address, timeout=4)

            def call(path, body=None, **headers):
                conn.request("POST" if body else "GET", path, body,
                             {"Content-Type":"application/json", **headers})
                response = conn.getresponse()
                return response.status, response.read()
            try:
                self.assertEqual(call("/")[0], 200)
                self.assertNotIn("model",json.loads(call("/report")[1]))
                self.assertEqual(call("/models/portable.json")[0],404)
                self.assertEqual(call("/",Host="untrusted.invalid")[0],403)
                self.assertEqual(call("/scan","{}",Origin="https://outside.example")[0],403)
                self.assertEqual(call("/scan","{")[0],400)
                self.assertEqual(call("/scan",'{"urls":["example.org"]}')[0],200)
            finally:
                conn.close()
                server.shutdown()
