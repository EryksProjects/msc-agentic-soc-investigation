"""Command-line entry point for the baseline SOC Agent workflow.

This script loads one dataset from the data folder, runs the deterministic
evidence extractor, and saves a Markdown summary. It is useful as a simple
project milestone and as a sanity check separate from the LangGraph agent.
"""

from pathlib import Path
import sys

from src.extractors import extract_evidence
from src.loader import load_dataset
from src.report_writer import save_evidence_summary


USAGE_MESSAGE = "Usage: python main.py <dataset_filename>"


def build_dataset_path(dataset_filename: str) -> Path:
    """Return the path to a dataset stored in the project's data folder."""

    project_root = Path(__file__).resolve().parent
    return project_root / "data" / dataset_filename


def print_dataset_summary(dataset_path: Path, events: list[dict[str, object]]) -> None:
    """Print a concise dataset ingestion summary."""

    first_event_keys = list(events[0].keys()) if events else []

    print(f"Dataset filename: {dataset_path.name}")
    print(f"Number of events: {len(events)}")
    print(f"First event keys: {first_event_keys}")
    print("Dataset loaded successfully.")


def main() -> None:
    """Load the requested dataset, extract evidence, and save a summary."""

    if len(sys.argv) < 2:
        print(USAGE_MESSAGE)
        print("Example: python main.py D_01.json")
        return

    dataset_path = build_dataset_path(sys.argv[1])
    events = load_dataset(dataset_path)
    evidence = extract_evidence(events)
    report_path = save_evidence_summary(dataset_path.name, evidence)

    print_dataset_summary(dataset_path, events)
    print(f"Evidence summary saved to: {report_path}")


if __name__ == "__main__":
    main()
