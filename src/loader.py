"""Dataset loading utilities for the SOC Agent project.

The investigation code expects a clean list of event dictionaries. This module
keeps that responsibility separate: it loads JSON or newline-delimited JSON,
checks the structure, and raises clear errors before any analysis begins.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _load_ndjson(dataset_path: Path) -> list[dict[str, Any]]:
    """Load newline-delimited JSON where each non-empty line is one event."""

    events: list[dict[str, Any]] = []

    with dataset_path.open("r", encoding="utf-8") as dataset_file:
        for line_number, line in enumerate(dataset_file, start=1):
            stripped_line = line.strip()

            if not stripped_line:
                continue

            try:
                event = json.loads(stripped_line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    "Dataset file is not valid JSON or NDJSON: "
                    f"{dataset_path}. Invalid JSON on line {line_number}."
                ) from exc

            events.append(event)

    return events


def _validate_events(events: Any) -> list[dict[str, Any]]:
    """Validate that parsed data is a list of event dictionaries."""

    if not isinstance(events, list):
        raise ValueError(
            f"Dataset must contain a list of events, got {type(events).__name__}."
        )

    if not all(isinstance(event, dict) for event in events):
        raise ValueError("Dataset events must be JSON objects.")

    return events


def load_dataset(filepath: str | Path) -> list[dict[str, Any]]:
    """Load and validate a Mordor-style JSON or NDJSON event dataset.

    Args:
        filepath: Path to a JSON file containing a list of event objects, or an
            NDJSON file containing one event object per line.

    Returns:
        The validated list of event dictionaries.

    Raises:
        FileNotFoundError: If the dataset file does not exist.
        ValueError: If the file is not valid JSON or does not contain a valid
            list of event objects.
    """

    dataset_path = Path(filepath)

    if not dataset_path.is_file():
        raise FileNotFoundError(f"Dataset file not found: {dataset_path}")

    try:
        with dataset_path.open("r", encoding="utf-8") as dataset_file:
            events = json.load(dataset_file)
    except json.JSONDecodeError:
        events = _load_ndjson(dataset_path)

    return _validate_events(events)
