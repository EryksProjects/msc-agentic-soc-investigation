"""Small manual test for find_process_events using D_01.json."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.loader import load_dataset
from src.tools import find_process_events


def main() -> None:
    """Load D_01.json and print a small process-event sample."""

    dataset_path = PROJECT_ROOT / "data" / "D_01.json"

    events = load_dataset(dataset_path)
    process_events = find_process_events(events)

    print(f"find_process_events() returned {len(process_events)} results.")
    print("Sample process events for D_01.json:")
    for event in process_events[:5]:
        print(
            "- "
            f"index={event.get('event_index')}, "
            f"event_id={event.get('event_id')}, "
            f"hostname={event.get('hostname', 'unknown')}, "
            f"user={event.get('user', 'unknown')}, "
            f"image={event.get('Image') or event.get('ProcessName') or event.get('NewProcessName') or event.get('Application') or 'unknown'}"
        )

    print("find_process_events() ran without errors.")


if __name__ == "__main__":
    main()
