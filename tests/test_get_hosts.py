"""Small manual test for get_hosts using D_01.json."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.loader import load_dataset
from src.tools import get_hosts


def main() -> None:
    """Load D_01.json and print all unique hostnames."""

    dataset_path = PROJECT_ROOT / "data" / "D_01.json"

    events = load_dataset(dataset_path)
    hostnames = get_hosts(events)

    print("Unique hostnames for D_01.json:")
    for hostname in hostnames:
        print(f"- {hostname}")

    print("get_hosts() ran without errors.")


if __name__ == "__main__":
    main()
