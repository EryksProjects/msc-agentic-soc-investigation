"""Small manual test for find_registry_events using D_01.json."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.loader import load_dataset
from src.tools import find_registry_events


def main() -> None:
    """Load D_01.json and print five registry-event samples."""

    dataset_path = PROJECT_ROOT / "data" / "D_01.json"

    events = load_dataset(dataset_path)
    registry_events = find_registry_events(events)

    print(f"find_registry_events() returned {len(registry_events)} results.")
    print("Sample registry events for D_01.json:")
    for event in registry_events[:5]:
        registry_key = event.get("TargetObject", "unknown")
        action = event.get("Details", "unknown")

        print(
            "- "
            f"index={event.get('event_index')}, "
            f"event_id={event.get('event_id')}, "
            f"hostname={event.get('hostname', 'unknown')}, "
            f"user={event.get('user', 'unknown')}, "
            f"key={registry_key}, "
            f"action={action}"
        )

    print("find_registry_events() ran without errors.")


if __name__ == "__main__":
    main()
