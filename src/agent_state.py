"""State shared by every step in the LangGraph investigation agent.

The graph passes this dictionary from node to node. Keeping the fields explicit
makes it easier to see what the agent has observed, what it has already tried,
and what still needs to be reported.
"""

from __future__ import annotations

from typing import Any, TypedDict


class InvestigationState(TypedDict):
    """Single source of investigation context as the graph moves forward."""

    # Raw events loaded from the selected dataset.
    loaded_events: list[dict[str, Any]]
    # Reserved for higher-level findings that may be added as the agent grows.
    investigation_findings: dict[str, Any]
    # Curated evidence that the LLM should rely on first when reasoning.
    evidence_memory: dict[str, Any]
    # Raw tool results, kept as fallback detail and for debugging.
    tool_outputs: dict[str, Any]
    # Human-readable notes produced during each investigation loop.
    investigation_notes: list[str]
    # Short explanation for why the current tool was selected.
    reasoning_summary: str
    # Name of the next deterministic investigation tool to run.
    next_tool: str
    # Ordered list of tools already executed during this investigation.
    completed_tools: list[str]
    # Controls whether the graph should stop or continue investigating.
    investigation_complete: bool
    # Final SOC report generated from the collected evidence memory.
    final_report: str
