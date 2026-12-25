
import argparse, csv, json
from pathlib import Path
from cti.ingest import ingest_file
from cti.db import get_events
from cti.exports import FIELDS, select_fields, csv_cell
from cti.report import write_report
from config import SAMPLE_PATH, REPORTS_DIR

def demo():
    if get_events():
        print('Database already contains events. No changes made.')
        return
    count, errors = ingest_file(SAMPLE_PATH)
    print(f"Loaded {count} sample events.")
    if errors:
        print(f"Skipped {len(errors)} malformed lines.")

def export(fmt, output):
    rows = [select_fields(row) for row in get_events()]
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        with open(output, "w", encoding="utf-8") as f:
            json.dump(rows, f, indent=2)
    else:
        fields = FIELDS
        with open(output, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            for row in rows:
                writer.writerow({k: csv_cell(row[k]) for k in fields})
    print(f"Exported {len(rows)} records to {output}")

def main():
    parser = argparse.ArgumentParser(description="SSH Honeypot Threat Intelligence Platform")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="Load bundled sample Cowrie events")
    p_ingest = sub.add_parser("ingest", help="Import Cowrie JSON-lines log")
    p_ingest.add_argument("path")
    p_export = sub.add_parser("export", help="Export normalized events")
    p_export.add_argument("--format", choices=["csv","json"], default="csv")
    p_export.add_argument("--output", default="reports/events.csv")
    p_report = sub.add_parser("report", help="Generate threat report JSON")
    p_report.add_argument("--output", default="reports/threat_report.json")
    args = parser.parse_args()

    if args.command == "demo":
        demo()
    elif args.command == "ingest":
        count, errors = ingest_file(args.path)
        print(f"Imported {count} events; {len(errors)} malformed lines.")
        for error in errors[:5]:
            print(error)
    elif args.command == "export":
        export(args.format, args.output)
    elif args.command == "report":
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        report = write_report(args.output)
        print(json.dumps(report["summary"], indent=2))
        print(f"Report saved to {args.output}")

if __name__ == "__main__":
    main()
