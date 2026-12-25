
import json
from pathlib import Path
from datetime import datetime, timezone
from .db import insert_events

def normalize(raw):
    eventid = raw.get("eventid", "unknown")
    return {
        "timestamp": str(raw.get("timestamp") or datetime.now(timezone.utc).isoformat()),
        "eventid": str(eventid),
        "src_ip": str(raw.get("src_ip") or raw.get("srcip") or "unknown"),
        "session": str(raw.get("session") or raw.get("session_id") or ""),
        "username": str(raw.get("username") or ""),
        "password": str(raw.get("password") or ""),
        "input": str(raw.get("input") or raw.get("command") or ""),
        "url": str(raw.get("url") or ""),
        "raw_json": json.dumps(raw, ensure_ascii=False),
    }

def read_jsonl(path):
    events, errors = [], []
    path = Path(path)
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    events.append(normalize(obj))
            except json.JSONDecodeError as exc:
                errors.append(f"Line {line_no}: {exc}")
    return events, errors

def ingest_file(path):
    events, errors = read_jsonl(path)
    inserted = insert_events(events)
    return inserted, errors
