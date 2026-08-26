"""Small manual test for get_event_id_counts using D_01.json."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.loader import load_dataset
from src.tools import get_event_id_counts


def main() -> None:
    """Load D_01.json and print the top Event IDs."""

    dataset_path = PROJECT_ROOT / "data" / "D_01.json"

    events = load_dataset(dataset_path)
    top_event_ids = get_event_id_counts(events)

    print("Top Event IDs for D_01.json:")
    for item in top_event_ids:
        print(f"- Event ID {item['value']}: {item['count']}")

    print("get_event_id_counts() ran without errors.")


if __name__ == "__main__":
    main()
