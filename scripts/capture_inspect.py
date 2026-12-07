#!/usr/bin/env python3
"""List and show moxxy NDJSON or HAR captures."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Filter moxxy captures by host, path, and status.")
    parser.add_argument(
        "--file",
        help="capture.ndjson or capture.har. Default: $MOXXY_HOME/captures/latest/capture.ndjson",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON on stdout.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    list_cmd = sub.add_parser("list", help="Print matching exchanges.")
    list_cmd.add_argument("--host", help="Substring of the host or URL.")
    list_cmd.add_argument("--path", help="Substring of the URL path.")
    list_cmd.add_argument("--status", type=int, help="Exact response status.")
    list_cmd.add_argument("--method", help="HTTP method.")
    list_cmd.add_argument("--last", type=int, help="Keep only the last N matches.")

    show_cmd = sub.add_parser("show", help="Print one exchange by id.")
    show_cmd.add_argument("id")

    args = parser.parse_args(argv)
    try:
        path = resolve_file(args.file)
        records = load_records(path)
    except (OSError, ValueError) as exc:
        print("error: {0}".format(exc), file=sys.stderr)
        return 1

    if args.cmd == "list":
        matched = [
            record
            for record in records
            if matches(record, args.host, args.path, args.status, args.method)
        ]
        if args.last is not None:
            matched = matched[-args.last :]
        if args.json:
            print(json.dumps(matched, ensure_ascii=False))
        elif not matched:
            print("no exchanges")
        else:
            for record in matched:
                print(format_line(record))
        return 0

    found = None
    for record in records:
        if str(record.get("id")) == args.id:
            found = record
            break
    if found is None:
        print("error: no exchange with id {0} in {1}".format(args.id, path), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(found, ensure_ascii=False, separators=(",", ":")))
    else:
        print(json.dumps(found, ensure_ascii=False, indent=2))
    return 0


def resolve_file(flag: str | None) -> Path:
    if flag:
        path = Path(flag)
        if not path.is_file():
            raise OSError("capture not found: {0}".format(path))
        return path
    home = Path(os.environ.get("MOXXY_HOME") or Path.cwd() / ".moxxy")
    latest = home / "captures" / "latest"
    ndjson = latest / "capture.ndjson"
    har = latest / "capture.har"
    if ndjson.is_file():
        return ndjson
    if har.is_file():
        return har
    raise OSError("capture not found: {0}".format(ndjson))


def load_records(path: Path) -> list:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".har":
        payload = json.loads(text)
        entries = ((payload.get("log") or {}).get("entries")) or []
        return [har_entry_to_record(entry, index + 1) for index, entry in enumerate(entries)]
    records = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def matches(record: dict, host, path, status, method) -> bool:
    url = str(record.get("url") or "")
    record_host = str(record.get("host") or "")
    if host:
        needle = host.lower()
        if needle not in record_host.lower() and needle not in url.lower():
            return False
    if path:
        if path not in (urlsplit(url).path or ""):
            return False
    if status is not None and int(record.get("status") or 0) != status:
        return False
    if method and str(record.get("method") or "").upper() != method.upper():
        return False
    return True


def format_line(record: dict) -> str:
    return "{id:<5}  {status:>3}  {method:<7}  {url}".format(
        id=record.get("id") or "-",
        status=record.get("status") if record.get("status") is not None else 0,
        method=record.get("method") or "-",
        url=record.get("url") or "",
    )


def har_entry_to_record(entry: dict, index: int) -> dict:
    request = entry.get("request") or {}
    response = entry.get("response") or {}
    url = request.get("url") or ""
    record = {
        "id": str(entry.get("_id") or "{0:05d}".format(index)),
        "ts": entry.get("startedDateTime") or "",
        "method": request.get("method") or "",
        "url": url,
        "host": urlsplit(url).hostname or "",
        "status": response.get("status") or 0,
        "duration_ms": int(entry.get("time") or 0),
        "http_version": request.get("httpVersion") or "",
        "request": har_message(request.get("headers"), request.get("postData"), None),
        "response": har_message(response.get("headers"), None, response.get("content")),
    }
    return record


def har_message(headers, post, content) -> dict:
    part = {"headers": header_map(headers), "truncated": False}
    source = content if content is not None else post
    if isinstance(source, dict):
        if source.get("encoding") == "base64" and source.get("text"):
            part["body_b64"] = source["text"]
        elif "text" in source:
            part["body_text"] = source["text"]
        if source.get("comment") == "truncated":
            part["truncated"] = True
    return part


def header_map(headers) -> dict:
    mapping = {}
    for item in headers or []:
        key = str(item.get("name") or "")
        value = str(item.get("value") or "")
        if not key:
            continue
        if key in mapping:
            mapping[key] = mapping[key] + ", " + value
        else:
            mapping[key] = value
    return mapping


if __name__ == "__main__":
    sys.exit(main())
