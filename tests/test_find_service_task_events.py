"""Small manual test for find_service_task_events using D_01.json."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.loader import load_dataset
from src.tools import find_service_task_events


def main() -> None:
    """Load D_01.json and print five service or task samples."""

    dataset_path = PROJECT_ROOT / "data" / "D_01.json"

    events = load_dataset(dataset_path)
    service_task_events = find_service_task_events(events)

    print(f"find_service_task_events() returned {len(service_task_events)} results.")
    print("Sample service or task events for D_01.json:")
    for event in service_task_events[:5]:
        service_or_task = event.get("ServiceName") or event.get("TaskName") or "unknown"

        print(
            "- "
            f"index={event.get('event_index')}, "
            f"event_id={event.get('event_id')}, "
            f"hostname={event.get('hostname', 'unknown')}, "
            f"user={event.get('user', 'unknown')}, "
            f"name={service_or_task}"
        )

    print("find_service_task_events() ran without errors.")


if __name__ == "__main__":
    main()
