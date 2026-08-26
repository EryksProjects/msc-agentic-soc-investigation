"""Small manual test for graph investigation iterations using D_01.json."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from langgraph.errors import GraphRecursionError

from src.agent_state import InvestigationState
from src.graph import build_graph
from src.loader import load_dataset


def main() -> None:
    """Run the current graph and print each investigation loop iteration."""

    dataset_path = PROJECT_ROOT / "data" / "D_01.json"

    initial_state: InvestigationState = {
        "loaded_events": load_dataset(dataset_path),
        "investigation_findings": {},
        "evidence_memory": {},
        "tool_outputs": {},
        "investigation_notes": [],
        "reasoning_summary": "",
        "next_tool": "",
        "completed_tools": [],
        "investigation_complete": False,
        "final_report": "",
    }

    graph = build_graph()
    last_state = initial_state
    iteration = 0

    try:
        for update in graph.stream(
            initial_state,
            {"recursion_limit": 60},
            stream_mode="updates",
        ):
            if "review_evidence" not in update:
                continue

            iteration += 1
            last_state = update["review_evidence"]

            print(f"Iteration {iteration}:")
            print(f"- selected tool: {last_state['next_tool']}")
            print(f"- reasoning summary: {last_state['reasoning_summary']}")
            print(f"- completed tools: {last_state['completed_tools']}")
            print(f"- investigation complete: {last_state['investigation_complete']}")

            if last_state["investigation_complete"]:
                break
    except GraphRecursionError:
        print("Graph stopped before completion because the recursion limit was reached.")

    print("Final observed status:")
    print(f"- completed tools: {last_state['completed_tools']}")
    print(f"- investigation complete: {last_state['investigation_complete']}")


if __name__ == "__main__":
    main()
