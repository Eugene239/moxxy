"""Record completed HTTP exchanges as NDJSON and HAR.

CONNECT tunnels are skipped. MOXXY_RULES_FILE supplies response rewrites and
the host allowlist. Google hosts pass through unless that file disables it.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

VERSION = "0.1.0"
DEFAULT_MAX_BODY_BYTES = 262144

TEXTUAL_MIME = {
    "application/json",
    "application/xml",
    "application/javascript",
    "application/x-www-form-urlencoded",
    "application/xhtml+xml",
    "application/graphql",
}


class Session:
    def __init__(self, capture_dir: Path, max_bytes: int):
        self.capture_dir = capture_dir
        self.max_bytes = max_bytes
        self.ndjson_path = capture_dir / "capture.ndjson"
        self.har_path = capture_dir / "capture.har"
        self.records = []
        self.seq = 0

    @classmethod
    def load(cls, capture_dir: Path, max_bytes: int) -> "Session":
        capture_dir.mkdir(parents=True, exist_ok=True)
        session = cls(capture_dir, max_bytes)
        if session.ndjson_path.is_file():
            for line in session.ndjson_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    session.records.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
            session.seq = max_id(session.records)
        session.write_har()
        return session

    def append_flow(self, flow) -> None:
        if not should_record(flow):
            return
        self.seq += 1
        record = flow_to_record(flow, self.seq, self.max_bytes)
        self.records.append(record)
        with self.ndjson_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")))
            handle.write("\n")
            handle.flush()
        self.write_har()

    def write_har(self) -> None:
        payload = json.dumps(records_to_har(self.records), ensure_ascii=False, indent=2)
        tmp = self.har_path.with_suffix(".har.tmp")
        tmp.write_text(payload + "\n", encoding="utf-8")
        tmp.replace(self.har_path)


SESSION: Session | None = None


def running() -> None:
    global SESSION
    raw = os.environ.get("MOXXY_CAPTURE_DIR", "").strip()
    if not raw:
        raise RuntimeError("MOXXY_CAPTURE_DIR is not set")
    SESSION = Session.load(Path(raw), max_body_bytes())


def response(flow) -> None:
    try:
        apply_rules(flow)
        if SESSION is None:
            running()
        SESSION.append_flow(flow)
    except Exception as exc:  # noqa: BLE001 - keep the proxy up if recording fails
        sys.stderr.write("moxxy record error: {0}\n".format(exc))


def tls_clienthello(data) -> None:
    try:
        host = client_hello_host(data)
        if should_passthrough(host, load_rules()):
            data.ignore_connection = True
    except Exception as exc:  # noqa: BLE001 - a bad rules file must not drop the connection
        sys.stderr.write("moxxy passthrough error: {0}\n".format(exc))


def done() -> None:
    if SESSION is not None:
        try:
            SESSION.write_har()
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write("moxxy har error: {0}\n".format(exc))


GOOGLE_SUFFIXES = (
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "gvt1.com",
    "ggpht.com",
)


def default_rules() -> dict:
    return {
        "allow": [],
        "ignore": [],
        "passthrough_google": True,
        "rewrite": [],
    }


_RULES_CACHE = {"path": "", "mtime_ns": None, "rules": None}


def load_rules() -> dict:
    path = os.environ.get("MOXXY_RULES_FILE", "").strip()
    if not path:
        return default_rules()
    file = Path(path)
    try:
        mtime_ns = file.stat().st_mtime_ns
    except OSError:
        _RULES_CACHE["path"] = ""
        _RULES_CACHE["mtime_ns"] = None
        _RULES_CACHE["rules"] = None
        return default_rules()
    if (
        _RULES_CACHE["path"] == path
        and _RULES_CACHE["mtime_ns"] == mtime_ns
        and _RULES_CACHE["rules"] is not None
    ):
        return _RULES_CACHE["rules"]
    try:
        payload = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        sys.stderr.write("moxxy rules ignored: {0}\n".format(exc))
        return default_rules()
    if not isinstance(payload, dict):
        return default_rules()
    rules = normalize_rules(payload)
    _RULES_CACHE["path"] = path
    _RULES_CACHE["mtime_ns"] = mtime_ns
    _RULES_CACHE["rules"] = rules
    return rules


def normalize_rules(payload: dict) -> dict:
    rules = default_rules()
    rules["allow"] = string_list(payload.get("allow"))
    rules["ignore"] = string_list(payload.get("ignore"))
    if "passthrough_google" in payload:
        rules["passthrough_google"] = bool(payload.get("passthrough_google"))
    rewrite = payload.get("rewrite") or []
    if isinstance(rewrite, list):
        rules["rewrite"] = [item for item in rewrite if isinstance(item, dict)]
    return rules


def string_list(value) -> list:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if str(item).strip()]


def apply_rules(flow) -> None:
    if apply_rewrite(flow, load_rules()):
        flow.moxxy_rewritten = True


def apply_rewrite(flow, rules: dict) -> bool:
    request = getattr(flow, "request", None)
    response_message = getattr(flow, "response", None)
    if request is None or response_message is None:
        return False
    host = str(getattr(request, "host", "") or "")
    method = str(getattr(request, "method", "") or "")
    path = request_path(request)
    for rule in rules.get("rewrite") or []:
        if not host_matches(host, str(rule.get("host") or "")):
            continue
        rule_method = rule.get("method")
        if rule_method and str(rule_method).upper() != method.upper():
            continue
        rule_path = rule.get("path")
        if rule_path and not path_matches(path, str(rule_path)):
            continue
        if rule.get("status") is not None:
            response_message.status_code = int(rule["status"])
        body = rule_body(rule)
        if body is not None:
            response_message.content = body
        content_type = rule.get("content_type")
        if content_type:
            set_header(response_message, "Content-Type", str(content_type))
        return True
    return False


def rule_body(rule: dict):
    encoded = rule.get("body_b64")
    if encoded:
        return base64.b64decode(encoded)
    if "body" in rule and rule.get("body") is not None:
        return str(rule["body"]).encode("utf-8")
    return None


def should_passthrough(host: str, rules: dict) -> bool:
    if rules.get("allow"):
        return not any(host_matches(host, pattern) for pattern in rules["allow"])
    if rules.get("passthrough_google", True) and is_google_host(host):
        return True
    return any(host_matches(host, pattern) for pattern in rules.get("ignore") or [])


def is_google_host(host: str) -> bool:
    return any(host_matches(host, suffix) or host_matches(host, "*." + suffix) for suffix in GOOGLE_SUFFIXES)


def host_matches(host: str, pattern: str) -> bool:
    host = host.lower().strip().rstrip(".")
    pattern = pattern.lower().strip().rstrip(".")
    if not host or not pattern:
        return False
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host == suffix or host.endswith("." + suffix)
    return host == pattern


def path_matches(path: str, rule_path: str) -> bool:
    path = "/" + path.lstrip("/")
    rule_path = "/" + rule_path.lstrip("/")
    if path == rule_path:
        return True
    prefix = rule_path if rule_path.endswith("/") else rule_path + "/"
    return path.startswith(prefix)


def request_path(request) -> str:
    url = getattr(request, "pretty_url", None) or getattr(request, "url", "") or ""
    path = urlsplit(str(url)).path
    if path:
        return path
    raw = getattr(request, "path", "") or "/"
    return str(raw).split("?", 1)[0] or "/"


def client_hello_host(data) -> str:
    hello = getattr(data, "client_hello", None)
    sni = getattr(hello, "sni", None) if hello is not None else None
    if sni:
        return str(sni)
    context = getattr(data, "context", None)
    server = getattr(context, "server", None) if context is not None else None
    address = getattr(server, "address", None) if server is not None else None
    if address:
        return str(address[0])
    return ""


def set_header(message, name: str, value: str) -> None:
    headers = getattr(message, "headers", None)
    if isinstance(headers, dict):
        headers[name] = value
        return
    if headers is not None and hasattr(headers, "__setitem__"):
        headers[name] = value
        return
    message.headers = {name: value}


def max_body_bytes() -> int:
    raw = os.environ.get("MOXXY_MAX_BODY_BYTES", "").strip()
    if not raw:
        return DEFAULT_MAX_BODY_BYTES
    try:
        return max(0, int(raw))
    except ValueError:
        return DEFAULT_MAX_BODY_BYTES


def should_record(flow) -> bool:
    request = getattr(flow, "request", None)
    response_message = getattr(flow, "response", None)
    if request is None or response_message is None:
        return False
    method = str(getattr(request, "method", "") or "")
    return method.upper() != "CONNECT"


def flow_to_record(flow, seq: int, max_bytes: int) -> dict:
    request = flow.request
    response_message = flow.response
    start = getattr(request, "timestamp_start", None)
    end = None
    if response_message is not None:
        end = getattr(response_message, "timestamp_end", None)
        if end is None:
            end = getattr(response_message, "timestamp_start", None)
    url = getattr(request, "pretty_url", None) or getattr(request, "url", "") or ""
    host = getattr(request, "host", "") or ""
    method = getattr(request, "method", "") or ""
    status = getattr(response_message, "status_code", 0) if response_message is not None else 0
    http_version = str(getattr(request, "http_version", "") or "HTTP/1.1")
    record = {
        "id": format_id(seq),
        "ts": iso_utc(start),
        "method": str(method),
        "url": str(url),
        "host": str(host),
        "status": int(status or 0),
        "duration_ms": duration_ms(start, end),
        "http_version": http_version,
        "request": part(getattr(request, "headers", None), message_body(request), max_bytes),
        "response": part(
            getattr(response_message, "headers", None) if response_message is not None else None,
            message_body(response_message),
            max_bytes,
        ),
    }
    if getattr(flow, "moxxy_rewritten", False):
        record["rewritten"] = True
    return record


def part(headers, body: bytes, max_bytes: int) -> dict:
    header_map, _mime = normalize_headers(headers)
    chunk, truncated = clip(body or b"", max_bytes)
    out = {"headers": header_map, "truncated": truncated}
    if chunk:
        out["body_b64"] = base64.standard_b64encode(chunk).decode("ascii")
        text = maybe_text(chunk, _mime, truncated)
        if text is not None:
            out["body_text"] = text
    return out


def clip(body: bytes, max_bytes: int) -> tuple:
    if len(body) <= max_bytes:
        return body, False
    return body[:max_bytes], True


def maybe_text(chunk: bytes, mime: str, truncated: bool):
    if not is_textual(mime):
        return None
    try:
        return chunk.decode("utf-8")
    except UnicodeDecodeError:
        if not truncated:
            return None
        return chunk.decode("utf-8", "replace")


def is_textual(mime: str) -> bool:
    base = mime.split(";", 1)[0].strip().lower()
    if base.startswith("text/"):
        return True
    if base in TEXTUAL_MIME:
        return True
    return base.endswith("+json") or base.endswith("+xml")


def normalize_headers(headers) -> tuple:
    mapping = {}
    order = []
    for key, value in header_items(headers):
        existing = None
        for current in order:
            if current.lower() == key.lower():
                existing = current
                break
        if existing is None:
            order.append(key)
            mapping[key] = value
        else:
            mapping[existing] = mapping[existing] + ", " + value
    mime = ""
    for key, value in mapping.items():
        if key.lower() == "content-type":
            mime = value
            break
    return mapping, mime


def header_items(headers) -> list:
    if headers is None:
        return []
    fields = getattr(headers, "fields", None)
    if fields is not None:
        return [(as_text(item[0]), as_text(item[1])) for item in fields]
    if isinstance(headers, dict):
        return [(str(key), str(value)) for key, value in headers.items()]
    return [(as_text(item[0]), as_text(item[1])) for item in headers]


def as_text(value) -> str:
    if isinstance(value, bytes):
        return value.decode("latin1")
    return str(value)


def message_body(message) -> bytes:
    if message is None:
        return b""
    content = getattr(message, "content", None)
    if content is None:
        return b""
    if isinstance(content, str):
        return content.encode("utf-8")
    return bytes(content)


def format_id(number: int) -> str:
    return "{0:05d}".format(number)


def iso_utc(timestamp) -> str:
    if timestamp is None:
        moment = datetime.now(timezone.utc)
    else:
        moment = datetime.fromtimestamp(float(timestamp), timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def duration_ms(start, end) -> int:
    if start is None or end is None:
        return 0
    return int(max(0.0, (float(end) - float(start)) * 1000))


def max_id(records: list) -> int:
    best = 0
    for record in records:
        try:
            best = max(best, int(record.get("id")))
        except (TypeError, ValueError):
            continue
    return best


def records_to_har(records: list) -> dict:
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "moxxy", "version": VERSION},
            "entries": [record_to_har_entry(record) for record in records],
        }
    }


def record_to_har_entry(record: dict) -> dict:
    request = record.get("request") or {}
    response_part = record.get("response") or {}
    duration = int(record.get("duration_ms") or 0)
    entry = {
        "_id": record.get("id"),
        "startedDateTime": record.get("ts") or "",
        "time": duration,
        "request": har_request(record, request),
        "response": har_response(record, response_part),
        "cache": {},
        "timings": {"send": 0, "wait": duration, "receive": 0},
    }
    return entry


def har_request(record: dict, part_value: dict) -> dict:
    url = record.get("url") or ""
    headers = part_value.get("headers") or {}
    payload = {
        "method": record.get("method") or "",
        "url": url,
        "httpVersion": record.get("http_version") or "HTTP/1.1",
        "headers": har_headers(headers),
        "queryString": query_pairs(url),
        "cookies": [],
        "headersSize": -1,
        "bodySize": body_size(part_value),
    }
    post = har_post(part_value)
    if post is not None:
        payload["postData"] = post
    return payload


def har_response(record: dict, part_value: dict) -> dict:
    return {
        "status": int(record.get("status") or 0),
        "statusText": "",
        "httpVersion": record.get("http_version") or "HTTP/1.1",
        "headers": har_headers(part_value.get("headers") or {}),
        "cookies": [],
        "content": har_content(part_value),
        "redirectURL": "",
        "headersSize": -1,
        "bodySize": body_size(part_value),
    }


def har_headers(header_map: dict) -> list:
    return [{"name": str(key), "value": str(value)} for key, value in header_map.items()]


def query_pairs(url: str) -> list:
    return [
        {"name": key, "value": value}
        for key, value in parse_qsl(urlsplit(url).query, keep_blank_values=True)
    ]


def har_content(part_value: dict) -> dict:
    _headers, mime = normalize_headers(part_value.get("headers") or {})
    content = {"mimeType": mime, "size": body_size(part_value)}
    if "body_text" in part_value:
        content["text"] = part_value["body_text"]
    elif part_value.get("body_b64"):
        content["text"] = part_value["body_b64"]
        content["encoding"] = "base64"
    if part_value.get("truncated"):
        content["comment"] = "truncated"
    return content


def har_post(part_value: dict):
    if "body_text" not in part_value and not part_value.get("body_b64"):
        return None
    _headers, mime = normalize_headers(part_value.get("headers") or {})
    post = {"mimeType": mime}
    if "body_text" in part_value:
        post["text"] = part_value["body_text"]
    else:
        post["text"] = part_value.get("body_b64") or ""
        post["comment"] = "base64"
    return post


def body_size(part_value: dict) -> int:
    raw = part_value.get("body_b64")
    if not raw:
        return 0
    try:
        return len(base64.b64decode(raw))
    except (ValueError, TypeError):
        return 0


