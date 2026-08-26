"""Small manual test for find_network_events using D_01.json."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.loader import load_dataset
from src.tools import find_network_events


def first_available(event: dict[str, str], keys: tuple[str, ...]) -> str:
    """Return the first available value from a list of possible field names."""

    return next((event[key] for key in keys if event.get(key)), "unknown")


def main() -> None:
    """Load D_01.json and print five network-event samples."""

    dataset_path = PROJECT_ROOT / "data" / "D_01.json"

    events = load_dataset(dataset_path)
    network_events = find_network_events(events)

    print(f"find_network_events() returned {len(network_events)} results.")
    print("Sample network events for D_01.json:")
    for event in network_events[:5]:
        source_ip = first_available(event, ("SourceIp", "SourceIP", "SourceAddress"))
        destination_ip = first_available(
            event,
            ("DestinationIp", "DestinationIP", "DestinationAddress", "DestAddress"),
        )
        source_port = first_available(event, ("SourcePort",))
        destination_port = first_available(event, ("DestinationPort", "DestPort"))
        protocol = first_available(event, ("Protocol",))
        application = first_available(event, ("Application", "Image"))

        print(
            "- "
            f"index={event.get('event_index')}, "
            f"event_id={event.get('event_id')}, "
            f"source={source_ip}:{source_port}, "
            f"destination={destination_ip}:{destination_port}, "
            f"protocol={protocol}, "
            f"application={application}"
        )

    print("find_network_events() ran without errors.")


if __name__ == "__main__":
    main()
