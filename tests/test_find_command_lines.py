"""Small manual test for find_command_lines using D_01.json."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.loader import load_dataset
from src.tools import find_command_lines


COMMAND_LINE_KEYS = (
    "CommandLine",
    "ProcessCommandLine",
    "ParentCommandLine",
    "HostApplication",
    "param1",
)


def main() -> None:
    """Load D_01.json and print five sample command lines."""

    dataset_path = PROJECT_ROOT / "data" / "D_01.json"

    events = load_dataset(dataset_path)
    command_line_events = find_command_lines(events)

    print(f"find_command_lines() returned {len(command_line_events)} results.")
    print("Sample command lines for D_01.json:")
    for event in command_line_events[:5]:
        command_line = next(
            (event[key] for key in COMMAND_LINE_KEYS if event.get(key)),
            "unknown",
        )
        print(f"- {command_line}")

    print("find_command_lines() ran without errors.")


if __name__ == "__main__":
    main()
