from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"
DB_PATH = DATA_DIR / "threat_intelligence.db"
SAMPLE_PATH = BASE_DIR / "examples" / "demo.jsonl"
