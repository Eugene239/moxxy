#!/usr/bin/env python3
"""Tests for capture_inspect.py. Run: python3 scripts/test_capture_inspect.py"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import capture_inspect as inspect


def record(exchange_id, method, url, status):
    host = url.split("/")[2]
    return {
        "id": exchange_id,
        "method": method,
        "url": url,
        "host": host,
        "status": status,
        "request": {"headers": {}, "truncated": False},
        "response": {"headers": {}, "truncated": False},
    }


class InspectTests(unittest.TestCase):
    def test_filters_ndjson(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "capture.ndjson"
            rows = [
                record("00001", "GET", "https://api.example.com/v1/pets", 200),
                record("00002", "POST", "https://other.example/v1/pets", 500),
                record("00003", "GET", "https://api.example.com/v1/orders", 404),
            ]
            path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
            loaded = inspect.load_records(path)
            matched = [
                row["id"]
                for row in loaded
                if inspect.matches(row, "api.example.com", "/v1/pets", 200, "GET")
            ]
            self.assertEqual(matched, ["00001"])
            self.assertEqual(
                inspect.main(
                    [
                        "--file",
                        str(path),
                        "list",
                        "--host",
                        "api.example.com",
                        "--last",
                        "1",
                    ]
                ),
                0,
            )

    def test_show_and_har(self):
        with tempfile.TemporaryDirectory() as tmp:
            ndjson = Path(tmp) / "capture.ndjson"
            ndjson.write_text(
                json.dumps(record("00007", "GET", "https://api.example.com/x", 204)) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(inspect.main(["--file", str(ndjson), "show", "00007"]), 0)
            self.assertEqual(inspect.main(["--file", str(ndjson), "show", "00008"]), 1)

            har = Path(tmp) / "capture.har"
            har.write_text(
                json.dumps(
                    {
                        "log": {
                            "version": "1.2",
                            "entries": [
                                {
                                    "_id": "00009",
                                    "time": 15,
                                    "startedDateTime": "2026-11-30T12:00:00Z",
                                    "request": {
                                        "method": "GET",
                                        "url": "https://api.example.com/v1/pets?x=1",
                                        "httpVersion": "HTTP/1.1",
                                        "headers": [{"name": "Accept", "value": "application/json"}],
                                    },
                                    "response": {
                                        "status": 200,
                                        "headers": [],
                                        "content": {"mimeType": "application/json", "text": "{}"},
                                    },
                                }
                            ],
                        }
                    }
                ),
                encoding="utf-8",
            )
            records = inspect.load_records(har)
            self.assertEqual(records[0]["id"], "00009")
            self.assertEqual(records[0]["host"], "api.example.com")
            self.assertTrue(inspect.matches(records[0], "api.example.com", "/v1/pets", 200, "GET"))
            self.assertFalse(inspect.matches(records[0], "api.example.com", "/missing", None, None))


if __name__ == "__main__":
    unittest.main()
