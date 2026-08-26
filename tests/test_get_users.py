"""Small manual test for get_users using D_01.json."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.loader import load_dataset
from src.tools import get_users


def main() -> None:
    """Load D_01.json and print all unique users."""

    dataset_path = PROJECT_ROOT / "data" / "D_01.json"

    events = load_dataset(dataset_path)
    users = get_users(events)

    print("Unique users for D_01.json:")
    for user in users:
        print(f"- {user}")

    print("get_users() ran without errors.")


if __name__ == "__main__":
    main()
