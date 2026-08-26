"""Small manual test for search_events_by_keyword using D_01.json."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.loader import load_dataset
from src.tools import search_events_by_keyword


PREVIEW_KEYS = (
    "CommandLine",
    "ParentCommandLine",
    "Message",
    "Payload",
    "ContextInfo",
)


def main() -> None:
    """Load D_01.json, search for net user, and print five samples."""

    dataset_path = PROJECT_ROOT / "data" / "D_01.json"
    keyword = "net user"

    events = load_dataset(dataset_path)
    matches = search_events_by_keyword(events, keyword)

    print(f"search_events_by_keyword() found {len(matches)} matches for {keyword!r}.")
    print("Sample keyword matches for D_01.json:")
    for match in matches[:5]:
        raw_event = events[match["event_index"] - 1]
        preview = next(
            (raw_event[key] for key in PREVIEW_KEYS if raw_event.get(key)),
            "unknown",
        )
        preview = str(preview).replace("\r", " ").replace("\n", " ")[:180]

        print(
            "- "
            f"index={match.get('event_index')}, "
            f"event_id={match.get('event_id')}, "
            f"hostname={match.get('hostname', 'unknown')}, "
            f"user={match.get('user', 'unknown')}, "
            f"preview={preview}"
        )

    print("search_events_by_keyword() ran without errors.")


if __name__ == "__main__":
    main()
