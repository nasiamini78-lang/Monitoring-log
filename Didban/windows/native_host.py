"""Didban Native Messaging host. Receives metadata only and forwards it over HTTPS."""
import json
import os
import struct
import sys
import urllib.error
import urllib.request
from pathlib import Path

CONFIG = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "DidbanSender" / "browser-monitor.json"
MAX_MESSAGE = 1024 * 1024


def read_message():
    header = sys.stdin.buffer.read(4)
    if not header:
        return None
    if len(header) != 4:
        raise ValueError("invalid native messaging frame")
    size = struct.unpack("<I", header)[0]
    if size <= 0 or size > MAX_MESSAGE:
        raise ValueError("native message too large")
    body = sys.stdin.buffer.read(size)
    if len(body) != size:
        raise ValueError("truncated native message")
    return json.loads(body.decode("utf-8"))


def send_message(value):
    body = json.dumps(value, separators=(",", ":")).encode("utf-8")
    sys.stdout.buffer.write(struct.pack("<I", len(body)) + body)
    sys.stdout.buffer.flush()


def main():
    if not CONFIG.is_file():
        raise RuntimeError("Didban browser-monitor.json is missing")
    cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    endpoint = str(cfg.get("endpoint", ""))
    token = str(cfg.get("device_token", ""))
    if not endpoint.startswith("https://") or not token:
        raise RuntimeError("HTTPS endpoint and device token are required")

    while True:
        event = read_message()
        if event is None:
            break
        if not isinstance(event, dict) or event.get("type") != "upload_observed":
            continue

        # Endpoint identity is supplied by the enrolled sender, never by page JS.
        payload = {
            "event_key": str(event.get("event_key", ""))[:128],
            "host": os.environ.get("COMPUTERNAME", "unknown"),
            "user": os.environ.get("USERNAME", "unknown"),
            "browser": str(event.get("browser", "unknown"))[:32],
            "file_name": str(event.get("file_name", ""))[:512],
            "file_size": event.get("file_size"),
            "destination_url": str(event.get("destination_url", ""))[:2048],
            "page_url": str(event.get("page_url", ""))[:2048],
            "status": "observed",
            "source": "browser-extension"
        }
        request = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + token},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                if response.status not in (200, 201, 202, 204):
                    raise RuntimeError("server rejected event")
            send_message({"ok": True})
        except (urllib.error.URLError, TimeoutError, RuntimeError) as exc:
            # Do not echo secrets or response bodies to the browser.
            print("Didban upload telemetry forwarding failed: " + type(exc).__name__, file=sys.stderr)
            send_message({"ok": False})


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("Didban native host error: " + type(exc).__name__, file=sys.stderr)
        sys.exit(1)
