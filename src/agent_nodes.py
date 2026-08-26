"""LangGraph nodes that perform each step of the SOC investigation.

Each node receives the shared InvestigationState and returns an updated copy.
The node layer is deliberately practical: one node chooses the next step, one
executes the selected tool, and another records that the evidence was reviewed.
"""

from __future__ import annotations

from src.agent_state import InvestigationState
from src.llm import get_llm
from src.llm_reasoning import choose_next_tool
from src.tools import (
    find_command_lines,
    find_network_events,
    find_powershell_events,
    find_process_events,
    find_registry_events,
    find_service_task_events,
    get_event_id_counts,
    get_hosts,
    get_users,
)


def planning_node(state: InvestigationState) -> InvestigationState:
    """Mark the start of a graph run in the investigation notes."""

    notes = [*state.get("investigation_notes", []), "Investigation started"]
    return {**state, "investigation_notes": notes}


def collect_event_summary_node(state: InvestigationState) -> InvestigationState:
    """Collect Event ID counts so later reasoning has a dataset overview."""

    event_summary = get_event_id_counts(state["loaded_events"])
    tool_outputs = {**state.get("tool_outputs", {}), "event_summary": event_summary}

    return {**state, "tool_outputs": tool_outputs}


def reasoning_node(state: InvestigationState) -> InvestigationState:
    """Choose the next investigation tool and record the reason."""

    selected_tool, reason = choose_next_tool(state)
    investigation_complete = selected_tool == "COMPLETE"
    next_tool = "" if investigation_complete else selected_tool
    reasoning_summary = reason
    notes = [*state.get("investigation_notes", []), "Reasoning step completed"]

    return {
        **state,
        "investigation_notes": notes,
        "reasoning_summary": reasoning_summary,
        "next_tool": next_tool,
        "investigation_complete": investigation_complete,
    }


def execute_selected_tool_node(state: InvestigationState) -> InvestigationState:
    """Run the selected deterministic tool and store its evidence.

    Raw outputs are kept in tool_outputs for transparency. Where useful, the
    same evidence is also condensed into evidence_memory so later LLM reasoning
    has a cleaner, analyst-style view of what has been found.
    """

    tool_outputs = dict(state.get("tool_outputs", {}))
    evidence_memory = dict(state.get("evidence_memory", {}))
    next_tool = state["next_tool"]
    tool_executed = False

    # PowerShell, command-line, and process evidence can be verbose, so these
    # paths keep the raw events and ask the LLM for a compact evidence memory.
    if next_tool == "find_powershell_events":
        powershell_events = find_powershell_events(state["loaded_events"])
        tool_outputs["powershell"] = powershell_events
        prompt = (
            "Create a short structured SOC evidence summary from these "
            "PowerShell-related events.\n\n"
            f"PowerShell events: {powershell_events}\n\n"
            "Include only these sections: host, user, commands, key findings. "
            "Keep it concise."
        )
        response = get_llm().invoke(prompt)
        evidence_memory["powershell"] = str(response.content).strip()
        tool_executed = True
    elif next_tool == "find_command_lines":
        command_lines = find_command_lines(state["loaded_events"])
        tool_outputs["command_lines"] = command_lines
        prompt = (
            "Create a short structured SOC evidence summary from these "
            "command-line events.\n\n"
            f"Command-line events: {command_lines}\n\n"
            "Include only these sections: host, user, commands, key findings. "
            "Keep it concise."
        )
        response = get_llm().invoke(prompt)
        evidence_memory["command_lines"] = str(response.content).strip()
        tool_executed = True
    elif next_tool == "find_process_events":
        process_events = find_process_events(state["loaded_events"])
        tool_outputs["process_events"] = process_events
        tool_outputs["processes"] = process_events
        prompt = (
            "Create a short structured SOC evidence summary from these "
            "process events.\n\n"
            f"Process events: {process_events}\n\n"
            "Include only these sections: host, user, processes, key findings. "
            "Keep it concise."
        )
        response = get_llm().invoke(prompt)
        evidence_memory["processes"] = str(response.content).strip()
        tool_executed = True
    elif next_tool == "find_network_events":
        # Structured list outputs stay readable enough to store directly.
        network_events = find_network_events(state["loaded_events"])
        tool_outputs["network_events"] = network_events
        evidence_memory["network"] = network_events
        tool_executed = True
    elif next_tool == "find_registry_events":
        registry_events = find_registry_events(state["loaded_events"])
        tool_outputs["registry_events"] = registry_events
        evidence_memory["registry"] = registry_events
        tool_executed = True
    elif next_tool == "find_service_task_events":
        service_task_events = find_service_task_events(state["loaded_events"])
        tool_outputs["service_task_events"] = service_task_events
        evidence_memory["services_tasks"] = service_task_events
        tool_executed = True
    elif next_tool == "get_users":
        users = get_users(state["loaded_events"])
        tool_outputs["users"] = users
        evidence_memory["users"] = users
        tool_executed = True
    elif next_tool == "get_hosts":
        hosts = get_hosts(state["loaded_events"])
        tool_outputs["hosts"] = hosts
        evidence_memory["hosts"] = hosts
        tool_executed = True

    completed_tools = list(state.get("completed_tools", []))
    # The completed list gives the reasoning step memory, preventing repeated
    # tool calls unless the workflow is deliberately changed later.
    if tool_executed and next_tool not in completed_tools:
        completed_tools.append(next_tool)

    return {
        **state,
        "evidence_memory": evidence_memory,
        "tool_outputs": tool_outputs,
        "completed_tools": completed_tools,
    }


def review_evidence_node(state: InvestigationState) -> InvestigationState:
    """Record that one investigation loop has finished reviewing evidence."""

    notes = [*state.get("investigation_notes", []), "Evidence reviewed"]

    return {**state, "investigation_notes": notes}
