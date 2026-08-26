"""Small manual test for the configured LLM client."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.llm import get_llm


def main() -> None:
    """Send a simple readiness prompt and print the response."""

    llm = get_llm()
    response = llm.invoke("Reply with only the word READY.")

    print(response.content)


if __name__ == "__main__":
    main()
