"""Integration coverage of the browser mirror path without external network calls."""
import json
import tempfile
import threading
import time
import unittest
from email.utils import formatdate
from http.client import HTTPConnection
from pathlib import Path
from app import create_server
from predict import load_model
from reputation import ThreatFeed, MAX_AGE


def sample(age=600):
    return ("# Title: HaGeZi's Threat Intelligence Feeds - mini version\n"
            "# Last modified: "+formatdate(time.time()-age,usegmt=True)+"\n"
            "# Number of entries: 1000\n" +
            "\n".join(f"block{n}.example" for n in range(1000))).encode()


class Mirror(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.feed=ThreatFeed(Path(directory.name)/"list.cache")

    def test_offline(self):
        self.feed.offline=True
        with self.assertRaises(ValueError):
            self.feed.import_mirror(sample())

    def test_expired_and_future(self):
        for age in (MAX_AGE+120,-7200):
            with self.assertRaises(ValueError):
                self.feed.import_mirror(sample(age))

    def test_rollback(self):
        self.feed.import_mirror(sample())
        previous=self.feed.current()
        with self.assertRaises(ValueError):
            self.feed.import_mirror(sample(3600))
        self.assertEqual(previous,self.feed.current())

    def test_whole_flow(self):
        with create_server(load_model()) as server:
            server.feed=self.feed
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            def post(route,data,origin,content):
                con=HTTPConnection(*server.server_address,timeout=5)
                try:
                    con.request("POST",route,data,{"Origin":origin,"Content-Type":content})
                    r=con.getresponse()
                    return r.status,json.loads(r.read())
                finally:
                    con.close()
            try:
                origin=f"http://127.0.0.1:{server.server_port}"
                kind="application/octet-stream"
                self.assertEqual(post("/mirror",sample(),"https://unrelated.example",kind)[0],403)
                self.assertEqual(post("/mirror",b"invalid",origin,kind)[0],400)
                code,info=post("/mirror",sample(),origin,kind)
                self.assertEqual((code,info["count"],info["source"]),(200,1000,"GitHub mirror"))
                _,results=post("/scan",b'{"urls":["https://block2.example/"]}',origin,"application/json")
                self.assertEqual(results[0]["verdict"],"Threat listed")
            finally:
                server.shutdown()
                thread.join(2)
