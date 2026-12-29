"""
CSV parser for storage inventory files.

Reads and validates storage_inventory.csv, returning a list of BucketRecord
objects.  Performs schema validation (required columns) and row-level
validation (no empty required fields) with clear error messages.
"""

from __future__ import annotations

import csv
import os
from typing import List

from models.findings import BucketRecord


# Columns that MUST be present in every storage inventory CSV
REQUIRED_COLUMNS: frozenset[str] = frozenset(
    {"resource", "type", "public_access", "owner", "comment"}
)


def parse_storage_inventory(file_path: str) -> List[BucketRecord]:
    """
    Parse a storage inventory CSV into validated BucketRecord objects.

    Args:
        file_path: Absolute or relative path to the CSV file.

    Returns:
        A list of BucketRecord instances — one per data row.

    Raises:
        FileNotFoundError: If the file does not exist.
        ValueError:        If the header is missing required columns,
                           any required cell is empty, or the file
                           contains a header but zero data rows.
    """
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"Storage inventory file not found: {file_path}")

    records: List[BucketRecord] = []

    with open(file_path, "r", newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)

        # ── Header validation ────────────────────────────────────────────
        if reader.fieldnames is None:
            raise ValueError(f"CSV file is empty or has no header row: {file_path}")

        actual_columns = set(reader.fieldnames)
        missing = REQUIRED_COLUMNS - actual_columns
        if missing:
            raise ValueError(
                f"CSV is missing required column(s): {sorted(missing)}. "
                f"Found columns: {sorted(actual_columns)}"
            )

        # ── Row-level validation & parsing ───────────────────────────────
        for row_num, row in enumerate(reader, start=2):   # row 1 = header
            for col in REQUIRED_COLUMNS:
                value = row.get(col, "")
                if not value or not value.strip():
                    raise ValueError(
                        f"Row {row_num}: column '{col}' is empty or missing "
                        f"in {file_path}"
                    )

            records.append(
                BucketRecord(
                    resource=row["resource"].strip(),
                    type=row["type"].strip(),
                    public_access=row["public_access"].strip(),
                    owner=row["owner"].strip(),
                    comment=row["comment"].strip(),
                )
            )

    if not records:
        raise ValueError(
            f"CSV file contains a header but no data rows: {file_path}"
        )

    return records
