
import sqlite3
from config import DB_PATH, DATA_DIR

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 timestamp TEXT, eventid TEXT, src_ip TEXT, session TEXT,
 username TEXT, password TEXT, input TEXT, url TEXT, raw_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);
"""

def connect():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn

def insert_events(events):
    if not events:
        return 0

    with connect() as conn:
        existing = {
            row[0]
            for row in conn.execute("SELECT raw_json FROM events")
        }

        inserted = 0

        for event in events:
            raw_json = event["raw_json"]

            if raw_json not in existing:
                conn.execute("""
                INSERT INTO events(
                    timestamp, eventid, src_ip, session,
                    username, password, input, url, raw_json
                )
                VALUES(
                    :timestamp, :eventid, :src_ip, :session,
                    :username, :password, :input, :url, :raw_json
                )
                """, event)

                existing.add(raw_json)
                inserted += 1

        return inserted
def get_events():
    with connect() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY timestamp DESC")]

def clear_events():
    with connect() as conn:
        conn.execute("DELETE FROM events")
