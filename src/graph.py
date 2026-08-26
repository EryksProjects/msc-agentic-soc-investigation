"""LangGraph wiring for the SOC investigation loop.

This file keeps the workflow structure separate from the individual node logic.
The graph starts with a basic event summary, repeatedly selects and executes
tools, asks for an investigation update, and stops once the state says the
investigation is complete.
"""

from __future__ import annotations

from langgraph.graph import END, START, StateGraph

from src.agent_nodes import (
    collect_event_summary_node,
    execute_selected_tool_node,
    planning_node,
    reasoning_node,
    review_evidence_node,
)
from src.agent_state import InvestigationState
from src.investigation_reasoning import investigation_update_node


def route_after_review(state: InvestigationState) -> str:
    """Decide whether the graph should continue or finish."""

    return "end" if state["investigation_complete"] else "reasoning"


def build_graph():
    """Build and return the compiled investigation workflow."""

    graph = StateGraph(InvestigationState)
    graph.add_node("planning", planning_node)
    graph.add_node("collect_event_summary", collect_event_summary_node)
    graph.add_node("reasoning", reasoning_node)
    graph.add_node("execute_selected_tool", execute_selected_tool_node)
    graph.add_node("investigation_update", investigation_update_node)
    graph.add_node("review_evidence", review_evidence_node)
    graph.add_edge(START, "planning")
    graph.add_edge("planning", "collect_event_summary")
    graph.add_edge("collect_event_summary", "reasoning")
    graph.add_edge("reasoning", "execute_selected_tool")
    graph.add_edge("execute_selected_tool", "investigation_update")
    graph.add_edge("investigation_update", "review_evidence")
    # The loop is intentionally simple: review the latest evidence, then either
    # ask for another tool or end when the reasoning node has marked completion.
    graph.add_conditional_edges(
        "review_evidence",
        route_after_review,
        {
            "reasoning": "reasoning",
            "end": END,
        },
    )

    return graph.compile()
