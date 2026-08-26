"""Small manual test for LLM-assisted tool selection."""

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.agent_state import InvestigationState
from src.llm_reasoning import choose_next_tool


def main() -> None:
    """Create a minimal state and print the selected tool and reason."""

    state: InvestigationState = {
        "loaded_events": [],
        "investigation_findings": {},
        "tool_outputs": {
            "event_summary": [
                {"value": 4103, "count": 4},
                {"value": 4688, "count": 2},
            ]
        },
        "investigation_notes": [],
        "reasoning_summary": "",
        "next_tool": "",
        "completed_tools": [],
        "investigation_complete": False,
        "final_report": "",
    }

    selected_tool, reason = choose_next_tool(state)
    print(f"Selected tool: {selected_tool}")
    print(f"Reason: {reason}")


if __name__ == "__main__":
    main()
