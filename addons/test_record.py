#!/usr/bin/env python3
"""Tests for the moxxy recorder. Run: python3 addons/test_record.py"""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path

import moxxy_record as rec


class Message:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class Flow:
    def __init__(self, request, response):
        self.request = request
        self.response = response


class RecordTests(unittest.TestCase):
    def test_text_and_binary_bodies(self):
        request = Message(
            method="POST",
            host="api.example.com",
            pretty_url="https://api.example.com/v1/items?q=1",
            http_version="HTTP/2.0",
            timestamp_start=1_700_000_000.0,
            headers={"Content-Type": "application/json"},
            content=b'{"ok":true}',
        )
        response = Message(
            status_code=201,
            timestamp_end=1_700_000_000.125,
            headers=[(b"Content-Type", b"application/octet-stream")],
            content=b"\x00\x01",
        )
        record = rec.flow_to_record(Flow(request, response), 42, 256)
        self.assertEqual(record["id"], "00042")
        self.assertEqual(record["status"], 201)
        self.assertEqual(record["duration_ms"], 125)
        self.assertEqual(record["http_version"], "HTTP/2.0")
        self.assertEqual(record["request"]["body_text"], '{"ok":true}')
        self.assertIn("body_b64", record["request"])
        self.assertNotIn("body_text", record["response"])
        self.assertEqual(record["response"]["body_b64"], "AAE=")
        self.assertFalse(record["request"]["truncated"])

    def test_truncation_and_duplicate_headers(self):
        headers = Message(
            fields=[
                (b"Content-Type", b"text/plain"),
                (b"X-Test", b"a"),
                (b"X-Test", b"b"),
            ]
        )
        body = b"hello world"
        encoded = rec.part(headers, body, 5)
        self.assertTrue(encoded["truncated"])
        self.assertEqual(encoded["headers"]["X-Test"], "a, b")
        self.assertEqual(encoded["body_text"], "hello")

    def test_skips_connect(self):
        flow = Flow(Message(method="CONNECT"), Message(status_code=200, content=b""))
        self.assertFalse(rec.should_record(flow))

    def test_session_writes_ndjson_and_har(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = rec.Session.load(Path(tmp), 100)
            request = Message(
                method="GET",
                host="api.example.com",
                pretty_url="https://api.example.com/v1/pets",
                http_version="HTTP/1.1",
                timestamp_start=10,
                headers={"Accept": "application/json"},
                content=b"",
            )
            response = Message(
                status_code=200,
                timestamp_end=10.05,
                headers={"Content-Type": "application/json"},
                content=b'{"pets":[]}',
            )
            session.append_flow(Flow(request, response))
            lines = (Path(tmp) / "capture.ndjson").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            saved = json.loads(lines[0])
            self.assertEqual(saved["id"], "00001")
            har = json.loads((Path(tmp) / "capture.har").read_text(encoding="utf-8"))
            entry = har["log"]["entries"][0]
            self.assertEqual(entry["_id"], "00001")
            self.assertEqual(entry["request"]["url"], "https://api.example.com/v1/pets")
            self.assertEqual(entry["response"]["content"]["text"], '{"pets":[]}')
            self.assertEqual(har["log"]["version"], "1.2")

            again = rec.Session.load(Path(tmp), 100)
            again.append_flow(Flow(request, response))
            self.assertEqual(again.records[-1]["id"], "00002")

    def test_rewrite_status_and_body(self):
        request = Message(
            method="GET",
            host="api.example.com",
            pretty_url="https://api.example.com/v1/items/1",
        )
        response = Message(status_code=200, headers={}, content=b"ok")
        flow = Flow(request, response)
        rules = rec.default_rules()
        rules["rewrite"] = [
            {
                "host": "*.example.com",
                "path": "/v1",
                "method": "get",
                "status": 503,
                "body": '{"down":true}',
                "content_type": "application/json",
            }
        ]
        self.assertTrue(rec.apply_rewrite(flow, rules))
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.content, b'{"down":true}')
        self.assertEqual(response.headers["Content-Type"], "application/json")
        flow.moxxy_rewritten = True
        record = rec.flow_to_record(flow, 1, 100)
        self.assertEqual(record["status"], 503)
        self.assertTrue(record["rewritten"])

    def test_rewrite_skips_other_path(self):
        request = Message(method="GET", host="api.example.com", pretty_url="https://api.example.com/v2")
        response = Message(status_code=200, headers={}, content=b"ok")
        rules = rec.default_rules()
        rules["rewrite"] = [{"host": "api.example.com", "path": "/v1", "status": 500}]
        self.assertFalse(rec.apply_rewrite(Flow(request, response), rules))
        self.assertEqual(response.status_code, 200)

    def test_binary_rewrite_body(self):
        request = Message(method="POST", host="api.example.com", pretty_url="https://api.example.com/v1")
        response = Message(status_code=200, headers={}, content=b"ok")
        rules = rec.default_rules()
        rules["rewrite"] = [{"host": "api.example.com", "body_b64": "AAE="}]
        self.assertTrue(rec.apply_rewrite(Flow(request, response), rules))
        self.assertEqual(response.content, b"\x00\x01")

    def test_passthrough_google_and_allowlist(self):
        rules = rec.default_rules()
        self.assertTrue(rec.should_passthrough("play.googleapis.com", rules))
        self.assertTrue(rec.should_passthrough("www.google.com", rules))
        self.assertFalse(rec.should_passthrough("api.example.com", rules))
        self.assertFalse(rec.should_passthrough("www.google-analytics.com", rules))
        rules["ignore"] = ["cdn.example.com"]
        self.assertTrue(rec.should_passthrough("cdn.example.com", rules))
        rules["allow"] = ["*.example.test"]
        self.assertFalse(rec.should_passthrough("qa.example.test", rules))
        self.assertTrue(rec.should_passthrough("play.googleapis.com", rules))
        self.assertTrue(rec.should_passthrough("api.example.com", rules))
        rules["passthrough_google"] = False
        rules["allow"] = []
        rules["ignore"] = []
        self.assertFalse(rec.should_passthrough("play.googleapis.com", rules))

    def test_rules_reload_when_the_file_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.json"
            path.write_text('{"allow":["api.example.com"]}', encoding="utf-8")
            previous = os.environ.get("MOXXY_RULES_FILE")
            os.environ["MOXXY_RULES_FILE"] = str(path)
            rec._RULES_CACHE["path"] = ""
            rec._RULES_CACHE["mtime_ns"] = None
            rec._RULES_CACHE["rules"] = None
            try:
                first = rec.load_rules()
                self.assertIs(first, rec.load_rules())
                path.write_text('{"allow":["other.example.com"]}', encoding="utf-8")
                later = time.time() + 2
                os.utime(path, (later, later))
                third = rec.load_rules()
                self.assertEqual(third["allow"], ["other.example.com"])
                self.assertIsNot(first, third)
            finally:
                if previous is None:
                    os.environ.pop("MOXXY_RULES_FILE", None)
                else:
                    os.environ["MOXXY_RULES_FILE"] = previous
                rec._RULES_CACHE["path"] = ""
                rec._RULES_CACHE["mtime_ns"] = None
                rec._RULES_CACHE["rules"] = None


if __name__ == "__main__":
    unittest.main()
