"""Small, dependency-free readers for public SOC telemetry dataset files."""

import csv
import json
from pathlib import Path
from typing import Any, Dict, List


def load_dataset_records(
    path: Path,
    input_format: str = "auto",
) -> List[Dict[str, Any]]:
    """Load a JSON array/object, JSON Lines, or CSV file as telemetry records."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Dataset file does not exist: {file_path}")

    fmt = input_format.lower()
    if fmt == "auto":
        suffix = file_path.suffix.lower()
        if suffix in {".jsonl", ".ndjson"}:
            fmt = "jsonl"
        elif suffix == ".csv":
            fmt = "csv"
        else:
            fmt = "json"

    if fmt == "csv":
        with file_path.open("r", encoding="utf-8-sig", newline="") as handle:
            records = list(csv.DictReader(handle))
    elif fmt == "json":
        with file_path.open("r", encoding="utf-8-sig") as handle:
            payload = json.load(handle)
        if isinstance(payload, list):
            records = payload
        elif isinstance(payload, dict) and isinstance(payload.get("events"), list):
            records = payload["events"]
        elif isinstance(payload, dict):
            records = [payload]
        else:
            raise ValueError("JSON dataset must contain an object, an object list, or an 'events' list.")
    elif fmt == "jsonl":
        records = []
        with file_path.open("r", encoding="utf-8-sig") as handle:
            for line_number, line in enumerate(handle, start=1):
                if not line.strip():
                    continue
                try:
                    value = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Invalid JSON on line {line_number}: {exc.msg}") from exc
                if not isinstance(value, dict):
                    raise ValueError(f"JSON Lines record on line {line_number} must be an object.")
                records.append(value)
    else:
        raise ValueError(f"Unsupported input format '{input_format}'. Choose auto, csv, json, or jsonl.")

    invalid_rows = [i for i, record in enumerate(records, start=1) if not isinstance(record, dict)]
    if invalid_rows:
        raise ValueError(f"Dataset records must be objects; invalid record indexes: {invalid_rows[:10]}")
    if not records:
        raise ValueError(f"Dataset file contains no records: {file_path}")
    return records
