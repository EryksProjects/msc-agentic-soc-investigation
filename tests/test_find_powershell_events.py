"""Small manual test for find_powershell_events using D_01.json."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.loader import load_dataset
from src.tools import find_powershell_events


POWERSHELL_SAMPLE_KEYS = (
    "ScriptBlockText",
    "HostApplication",
    "CommandLine",
    "Image",
    "param1",
    "param2",
)


def main() -> None:
    """Load D_01.json and print five PowerShell-related samples."""

    dataset_path = PROJECT_ROOT / "data" / "D_01.json"

    events = load_dataset(dataset_path)
    powershell_events = find_powershell_events(events)

    print(f"find_powershell_events() returned {len(powershell_events)} results.")
    print("Sample PowerShell events for D_01.json:")
    for event in powershell_events[:5]:
        detail = next(
            (event[key] for key in POWERSHELL_SAMPLE_KEYS if event.get(key)),
            "unknown",
        )
        print(
            "- "
            f"index={event.get('event_index')}, "
            f"event_id={event.get('event_id')}, "
            f"hostname={event.get('hostname', 'unknown')}, "
            f"user={event.get('user', 'unknown')}, "
            f"detail={detail}"
        )

    print("find_powershell_events() ran without errors.")


if __name__ == "__main__":
    main()
