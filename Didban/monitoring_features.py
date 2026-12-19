"""Display-side event de-duplication and browser-upload telemetry helpers.

This module deliberately does not delete or rewrite raw events.  It provides
small, SQLite-compatible building blocks for the Didban API/UI integration.
Browser telemetry is evidence of an upload attempt unless a server-side
integration independently confirms the outcome.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from urllib.parse import urlsplit, urlunsplit

ALLOWED_BROWSERS = {
    "chrome", "edge", "firefox", "safari", "opera", "brave",
    "vivaldi", "unknown",
}
ALLOWED_UPLOAD_STATES = {"observed", "confirmed", "failed", "unknown"}
MAX_URL_LENGTH = 2048
MAX_NAME_LENGTH = 512


def ensure_monitoring_schema(db):
    """Create the additive browser telemetry table; existing event data is untouched."""
    db.execute(
        """
        CREATE TABLE IF NOT EXISTS browser_uploads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_key TEXT NOT NULL UNIQUE,
            ts REAL NOT NULL,
            host TEXT NOT NULL,
            user TEXT NOT NULL DEFAULT '',
            browser TEXT NOT NULL,
            file_name TEXT NOT NULL DEFAULT '',
            file_size INTEGER,
            destination_url TEXT NOT NULL DEFAULT '',
            page_url TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'observed',
            source TEXT NOT NULL DEFAULT 'browser-extension',
            details TEXT NOT NULL DEFAULT ''
        )
        """
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS browser_uploads_time ON browser_uploads(ts)"
    )
    db.execute(
        "CREATE INDEX IF NOT EXISTS browser_uploads_host_time ON browser_uploads(host, ts)"
    )


def _safe_url(value):
    """Keep scheme/host/path; drop query and fragment because they may contain secrets."""
    value = str(value or "").strip()[:MAX_URL_LENGTH]
    if not value:
        return ""
    try:
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return ""
        host = parts.hostname.encode("idna").decode("ascii").lower()
        port = (":" + str(parts.port)) if parts.port else ""
        netloc = host + port
        return urlunsplit((parts.scheme.lower(), netloc, parts.path[:1024], "", ""))
    except (ValueError, UnicodeError):
        return ""


def normalize_browser_upload(payload, trusted_confirmation=False):
    """Validate a browser extension event without accepting file contents or credentials."""
    if not isinstance(payload, dict):
        raise ValueError("event must be an object")

    browser = str(payload.get("browser") or "unknown").strip().lower()
    if browser not in ALLOWED_BROWSERS:
        browser = "unknown"

    host = str(payload.get("host") or "").strip()[:255]
    if not host or not re.fullmatch(r"[A-Za-z0-9._-]+", host):
        raise ValueError("host is missing or invalid")

    file_name = str(payload.get("file_name") or "").replace("\\x00", "")[:MAX_NAME_LENGTH]
    try:
        file_size = payload.get("file_size")
        file_size = None if file_size in (None, "") else int(file_size)
        if file_size is not None and file_size < 0:
            raise ValueError
    except (TypeError, ValueError):
        raise ValueError("file_size must be a non-negative integer")

    status = str(payload.get("status") or "observed").lower()
    if status not in ALLOWED_UPLOAD_STATES:
        status = "unknown"
    # Browser-side observation alone cannot claim server-confirmed success.
    if not trusted_confirmation and status == "confirmed":
        status = "observed"

    ts = payload.get("ts")
    try:
        ts = float(ts) if ts not in (None, "") else time.time()
    except (TypeError, ValueError):
        raise ValueError("ts must be a Unix timestamp")

    destination_url = _safe_url(payload.get("destination_url"))
    page_url = _safe_url(payload.get("page_url"))
    user = str(payload.get("user") or "")[:255]
    source = str(payload.get("source") or "browser-extension")[:64]
    details = str(payload.get("details") or "")[:1000]

    supplied_key = str(payload.get("event_key") or "").strip()
    if supplied_key:
        event_key = supplied_key[:128]
    else:
        identity = {
            "ts": round(ts, 3), "host": host.lower(), "user": user.lower(),
            "browser": browser, "file_name": file_name,
            "destination_url": destination_url,
        }
        event_key = hashlib.sha256(
            json.dumps(identity, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()

    return {
        "event_key": event_key, "ts": ts, "host": host, "user": user,
        "browser": browser, "file_name": file_name, "file_size": file_size,
        "destination_url": destination_url, "page_url": page_url,
        "status": status, "source": source, "details": details,
    }


def record_browser_upload(db, payload, trusted_confirmation=False):
    """Store one normalized telemetry event. Returns True for a new event."""
    ensure_monitoring_schema(db)
    event = normalize_browser_upload(payload, trusted_confirmation=trusted_confirmation)
    cur = db.execute(
        """
        INSERT OR IGNORE INTO browser_uploads
        (event_key, ts, host, user, browser, file_name, file_size,
         destination_url, page_url, status, source, details)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event["event_key"], event["ts"], event["host"], event["user"],
            event["browser"], event["file_name"], event["file_size"],
            event["destination_url"], event["page_url"], event["status"],
            event["source"], event["details"],
        ),
    )
    return cur.rowcount == 1


def list_browser_uploads(db, limit=500, host=None, since=None):
    """Return recent browser upload observations. Never returns file content."""
    ensure_monitoring_schema(db)
    limit = max(1, min(int(limit), 5000))
    sql = (
        "SELECT id,event_key,ts,host,user,browser,file_name,file_size,"
        "destination_url,page_url,status,source,details "
        "FROM browser_uploads WHERE 1=1"
    )
    params = []
    if host:
        sql += " AND host = ?"
        params.append(str(host))
    if since is not None:
        sql += " AND ts >= ?"
        params.append(float(since))
    sql += " ORDER BY ts DESC LIMIT ?"
    params.append(limit)
    rows = db.execute(sql, params).fetchall()
    return [dict(row) if hasattr(row, "keys") else row for row in rows]


def _event_fingerprint(event):
    """Only collapse events with the same Windows event ID and same core context."""
    fields = ("host", "user", "id", "kind", "path", "detail", "ip", "sid")
    return tuple(str(event.get(field) or "").strip().casefold() for field in fields)


def collapse_repeated_events(events, window_seconds=120):
    """Group near-identical rows for display only; input rows are never modified.

    Output groups contain the latest representative event, first/last timestamps,
    and count. Event IDs remain part of the fingerprint, so 5140 and 5145 are
    never merged into one another.
    """
    window_seconds = max(1, min(int(window_seconds), 3600))
    ordered = sorted(
        (dict(event) for event in events),
        key=lambda item: float(item.get("ts") or 0),
    )
    groups = []
    active = {}

    for event in ordered:
        try:
            ts = float(event.get("ts") or 0)
        except (TypeError, ValueError):
            ts = 0.0
        fingerprint = _event_fingerprint(event)
        group = active.get(fingerprint)

        if group is None or ts - group["last_ts"] > window_seconds:
            group = {
                "event": event,
                "first_ts": ts,
                "last_ts": ts,
                "count": 1,
            }
            groups.append(group)
            active[fingerprint] = group
        else:
            group["event"] = event
            group["last_ts"] = ts
            group["count"] += 1

    groups.sort(key=lambda group: group["last_ts"], reverse=True)
    return groups
