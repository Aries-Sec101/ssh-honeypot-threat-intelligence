import json

from cti import db
from cti.analyzer import analyze_events
from cti.ingest import ingest_file
from cti.ioc import build_ioc_report
from cti.mitre import map_mitre_events
from cti.pdf_report import generate_pdf
from config import SAMPLE_PATH
from main import demo, export


def test_demo(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "demo.db")
    monkeypatch.setattr(db, "DATA_DIR", tmp_path)
    demo()
    assert ingest_file(SAMPLE_PATH) == (0, [])
    rows = db.get_events()
    assert len(rows) == 19
    assert [p["risk_score"] for p in analyze_events(rows)] == [34, 32, 20]
    assert len(build_ioc_report()) == 9
    assert {m["Technique ID"] for m in map_mitre_events(rows)} == {"T1033", "T1082", "T1105"}
    pdf = tmp_path / "demo.pdf"
    generate_pdf(str(pdf))
    assert pdf.read_bytes().startswith(b"%PDF")
    extra = tmp_path / "test.jsonl"
    extra.write_text(json.dumps(dict(password="test-marker", username="=1+2")))
    assert ingest_file(extra) == (1, [])
    demo()
    assert len(db.get_events()) == 20
    for fmt in ("json", "csv"):
        path = tmp_path / ("events." + fmt)
        export(fmt, path)
        data = path.read_text()
        assert "test-marker" not in data and "raw_json" not in data
        if fmt == "csv":
            assert "'=1+2" in data
