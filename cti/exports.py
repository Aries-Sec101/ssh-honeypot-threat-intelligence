"""Select export fields and guard spreadsheet cells in CSV files."""

FIELDS = ("timestamp", "eventid", "src_ip", "session", "username", "input", "url")


def select_fields(row):
    return {field: row.get(field, "") for field in FIELDS}


def csv_cell(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value
